//! Follows the control groups of the applications while they start.
use super::curve::{Curve, Launch};
use super::units::{self, Units};
use super::{Cost, WINDOW_MS};
use crate::app_network::unescape;
use crate::config::AegisConfig;
use crate::env::SystemEnv;
use rustix::fs::inotify;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const STEP: Duration = Duration::from_millis(100);
/// Entries that keep appearing do not prolong a measurement beyond this.
const LONGEST_MS: u64 = 3 * WINDOW_MS;
/// The clock starts here, so that what appeared a little before has a time too.
const CLOCK_START_MS: u64 = 10_000;
/// A group is seen at once. If its date says otherwise, the clock was changed.
const LATE_MS: u64 = 1_000;

/// A control group and its inode, because a unit that starts again uses the same name.
type GroupId = (String, u64);

struct Group {
    /// Name of the login entry or identifier of the Flatpak.
    app: String,
    autostart: bool,
    born: u64,
    pids: BTreeSet<u32>,
    curve: Curve,
    disk_known: bool,
    present: bool,
}

pub struct Monitor<'a> {
    env: &'a dyn SystemEnv,
    /// The first one is where the login entries start. A Flatpak out of the VPN goes to the other.
    slices: [PathBuf; 2],
    known: BTreeSet<GroupId>,
    units: Units,
    events: Option<OwnedFd>,
    physical: HashMap<String, bool>,
}

/// The login entry that a unit starts.
fn entry_of(unit: &str) -> Option<String> {
    unit.strip_prefix("app-")?
        .strip_suffix("@autostart.service")
        .map(unescape)
}

/// The Flatpak that a unit holds. The number at the end changes every time.
fn flatpak_of(unit: &str) -> Option<String> {
    unit.strip_prefix("app-flatpak-")?
        .strip_suffix(".scope")?
        .rsplit_once('-')
        .map(|(id, _)| unescape(id))
}

impl<'a> Monitor<'a> {
    /// What is already open is not measured, because its start was not seen.
    pub fn new(cfg: &AegisConfig, env: &'a dyn SystemEnv) -> Self {
        let uid = env.uid();
        let user = PathBuf::from(format!(
            "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service"
        ));
        let mut monitor = Self {
            env,
            slices: [user.join("app.slice"), user.join(&cfg.bypass_slice)],
            known: BTreeSet::new(),
            units: Units::new(),
            events: None,
            physical: HashMap::new(),
        };
        monitor.listen();
        monitor.settle();
        monitor
    }

    fn listen(&mut self) {
        let path = self.env.resolve_path(&self.slices[0]);
        self.events = inotify::init(inotify::CreateFlags::CLOEXEC)
            .and_then(|fd| {
                inotify::add_watch(
                    &fd,
                    &path,
                    inotify::WatchFlags::CREATE | inotify::WatchFlags::ONLYDIR,
                )?;
                Ok(fd)
            })
            .map_err(|e| eprintln!("Aegis: {}: {e}", path.display()))
            .ok();
    }

    /// From now on, only what appears later is new.
    fn settle(&mut self) {
        self.known = self.list().into_iter().map(|(id, _)| id).collect();
        self.units = units::read(self.env);
    }

    fn list(&self) -> Vec<(GroupId, PathBuf)> {
        let mut found = Vec::new();
        for slice in &self.slices {
            for path in self.env.list_dir(slice).unwrap_or_default() {
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if entry_of(name).or_else(|| flatpak_of(name)).is_none() {
                    continue;
                }
                if let Ok(meta) = std::fs::metadata(self.env.resolve_path(&path)) {
                    found.push(((name.to_owned(), meta.ino()), path));
                }
            }
        }
        found
    }

    /// Sleeps until a login entry starts.
    pub fn wait(&mut self) {
        loop {
            let started = self
                .list()
                .iter()
                .any(|(id, _)| entry_of(&id.0).is_some() && !self.known.contains(id));
            if started {
                return;
            }
            let mut buffer = [MaybeUninit::uninit(); 4096];
            let awake = self.events.as_ref().is_some_and(|fd| {
                inotify::Reader::new(fd, &mut buffer)
                    .next()
                    .is_ok_and(|event| !event.events().contains(inotify::ReadFlags::IGNORED))
            });
            if !awake {
                thread::sleep(Duration::from_secs(1));
                self.listen();
            }
        }
    }

    /// Follows for a minute what has just started. Call it after `wait`.
    pub fn measure(&mut self) -> BTreeMap<String, Cost> {
        let clock = Instant::now();
        let mut groups = BTreeMap::new();
        loop {
            let now = CLOCK_START_MS + clock.elapsed().as_millis() as u64;
            self.sample(&mut groups, now);
            let last = groups
                .values()
                .filter(|g| g.autostart)
                .map(|g| g.born)
                .max();
            if last.is_none_or(|born| now >= born + WINDOW_MS) || now >= CLOCK_START_MS + LONGEST_MS
            {
                break;
            }
            thread::sleep(STEP);
        }
        let before = std::mem::take(&mut self.units);
        self.settle();
        costs(
            &groups,
            &before,
            &self.units,
            chrono::Utc::now().timestamp(),
        )
    }

    fn sample(&mut self, groups: &mut BTreeMap<GroupId, Group>, now: u64) {
        // Read once, or what is looked at last would seem to have appeared first.
        let clock = SystemTime::now();
        for group in groups.values_mut() {
            group.present = false;
        }
        for (id, path) in self.list() {
            if self.known.contains(&id) {
                continue;
            }
            let Some(usage) = self
                .env
                .read_file(&path.join("cpu.stat"))
                .ok()
                .and_then(|text| cpu_us(&text))
            else {
                continue;
            };
            let disk = self.env.read_file(&path.join("io.stat")).ok();
            let disk_known = disk.is_some();
            let disk = disk.map_or(0, |text| self.disk_bytes(&text));
            if !groups.contains_key(&id) {
                let entry = entry_of(&id.0);
                let autostart = entry.is_some();
                let Some(app) = entry.or_else(|| flatpak_of(&id.0)) else {
                    continue;
                };
                groups.insert(
                    id.clone(),
                    Group {
                        app,
                        autostart,
                        born: now.saturating_sub(self.age_ms(&path, clock)),
                        pids: BTreeSet::new(),
                        curve: Curve::default(),
                        disk_known,
                        present: true,
                    },
                );
            }
            if let Some(group) = groups.get_mut(&id) {
                group.present = true;
                if !group.autostart && group.pids.is_empty() {
                    group.pids = self
                        .env
                        .read_file(&path.join("cgroup.procs"))
                        .unwrap_or_default()
                        .lines()
                        .filter_map(|pid| pid.parse().ok())
                        .collect();
                }
                group.curve.push(now.max(group.born + 1), usage, disk);
            }
        }
    }

    fn age_ms(&self, path: &Path, clock: SystemTime) -> u64 {
        let created = std::fs::metadata(self.env.resolve_path(path))
            .ok()
            .and_then(|meta| {
                let since = Duration::new(
                    meta.ctime().try_into().ok()?,
                    meta.ctime_nsec().try_into().ok()?,
                );
                UNIX_EPOCH.checked_add(since)
            });
        created
            .and_then(|at| clock.duration_since(at).ok())
            .map(|age| age.as_millis() as u64)
            .filter(|ms| *ms <= LATE_MS)
            .unwrap_or(0)
    }

    /// Encrypted or joined disks report again what their own disks already count.
    fn disk_bytes(&mut self, stat: &str) -> u64 {
        let mut total = 0;
        for line in stat.lines() {
            let mut fields = line.split_whitespace();
            let Some(device) = fields.next() else {
                continue;
            };
            let env = self.env;
            let physical = *self.physical.entry(device.to_owned()).or_insert_with(|| {
                env.read_link(&Path::new("/sys/dev/block").join(device))
                    .map_or(true, |link| !link.iter().any(|part| part == "virtual"))
            });
            if !physical {
                continue;
            }
            total += fields
                .filter_map(|field| field.split_once('='))
                .filter(|(key, _)| matches!(*key, "rbytes" | "wbytes"))
                .filter_map(|(_, value)| value.parse::<u64>().ok())
                .sum::<u64>();
        }
        total
    }
}

fn cpu_us(stat: &str) -> Option<u64> {
    stat.lines()
        .find_map(|line| line.strip_prefix("usage_usec "))?
        .trim()
        .parse()
        .ok()
}

/// Joins what was seen with what systemd said before and after.
fn costs(
    groups: &BTreeMap<GroupId, Group>,
    before: &Units,
    after: &Units,
    measured: i64,
) -> BTreeMap<String, Cost> {
    let mut costs = BTreeMap::new();
    for (name, unit) in after {
        let old = before.get(name).map_or(0, |u| u.started);
        if unit.exited <= unit.started || unit.started == old {
            continue;
        }
        // It may have ended between two looks. If it was seen, the loop below knows more.
        if let Some(app) = entry_of(name) {
            costs.insert(
                app,
                Cost {
                    measured,
                    cpu_ms: unit.cpu_us / 1000,
                    disk_bytes: None,
                    ready_ms: ((unit.exited - unit.started) / 1000).min(WINDOW_MS),
                },
            );
        }
    }
    // The last start of each one, if there were several.
    let mut entries: Vec<_> = groups.iter().filter(|(_, g)| g.autostart).collect();
    entries.sort_by_key(|(_, g)| g.born);
    for ((name, _), entry) in entries {
        let unit = after.get(name).copied().unwrap_or_default();
        let end = entry.born + WINDOW_MS;
        let opened: BTreeSet<&str> = groups
            .values()
            .filter(|g| !g.autostart && (g.app == entry.app || g.pids.contains(&unit.pid)))
            .map(|g| g.app.as_str())
            .collect();
        let parts: Vec<&Group> = groups
            .values()
            .filter(|g| {
                !g.autostart
                    && opened.contains(g.app.as_str())
                    && (entry.born..end).contains(&g.born)
            })
            .collect();
        let launched = parts.iter().map(|g| g.born).min();
        let all: Vec<&Group> = std::iter::once(entry).chain(parts).collect();
        let curves: Vec<&Curve> = all.iter().map(|g| &g.curve).collect();
        let launch = Launch::new(&curves, entry.born, end);
        let ended = all.iter().all(|g| !g.present);
        // systemd is exact with those that ended, also with what they did between two looks.
        let (exact_cpu, lived) = if ended && launched.is_none() {
            let lived = unit.exited.saturating_sub(unit.started) / 1000;
            (unit.cpu_us / 1000, lived.min(STEP.as_millis() as u64))
        } else {
            (0, 0)
        };
        costs.insert(
            entry.app.clone(),
            Cost {
                measured,
                cpu_ms: launch.cpu_ms.max(exact_cpu),
                disk_bytes: all.iter().all(|g| g.disk_known).then_some(launch.disk),
                ready_ms: launch
                    .ready_ms(launched, ended)
                    .unwrap_or(WINDOW_MS)
                    .max(lived),
            },
        );
    }
    costs
}

#[cfg(test)]
mod tests {
    use super::super::units::Unit;
    use super::*;
    use crate::env::ChrootFsEnv;
    use std::fs;

    const APP: &str = "sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice";

    struct Computer {
        dir: tempfile::TempDir,
        env: ChrootFsEnv,
    }

    impl Computer {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            fs::create_dir_all(dir.path().join(APP)).unwrap();
            let blocks = dir.path().join("sys/dev/block");
            fs::create_dir_all(&blocks).unwrap();
            for (name, target) in [
                ("259:3", "../../devices/pci0000:00/nvme1n1"),
                ("253:0", "../../devices/virtual/block/dm-0"),
            ] {
                std::os::unix::fs::symlink(target, blocks.join(name)).unwrap();
            }
            let env = ChrootFsEnv::new(dir.path().into(), true, Some("me"));
            Self { dir, env }
        }

        fn group(&self, slice: &str, unit: &str, cpu_us: u64, disk: u64, pids: &str) {
            let path = self.dir.path().join(APP).join("..").join(slice).join(unit);
            fs::create_dir_all(&path).unwrap();
            fs::write(
                path.join("cpu.stat"),
                format!("usage_usec {cpu_us}\nuser_usec 1\n"),
            )
            .unwrap();
            fs::write(
                path.join("io.stat"),
                format!(
                    "253:0 rbytes={disk} wbytes=0 rios=1\n259:3 rbytes={disk} wbytes=5 rios=1\n"
                ),
            )
            .unwrap();
            fs::write(path.join("cgroup.procs"), pids).unwrap();
        }
    }

    fn started(pid: u32) -> Unit {
        Unit {
            pid,
            started: 100,
            exited: 0,
            cpu_us: 0,
        }
    }

    #[test]
    fn follows_only_what_starts_later_and_joins_its_flatpak() {
        let pc = Computer::new();
        pc.group("app.slice", "app-old@autostart.service", 9_000_000, 0, "1");
        pc.group(
            "app.slice",
            "app-flatpak-org.b.Open-1.scope",
            9_000_000,
            0,
            "2",
        );
        let mut monitor = Monitor::new(&AegisConfig::default(), &pc.env);
        let mut groups = BTreeMap::new();

        let entry = r"app-my\x2dentry@autostart.service";
        for step in 0..=40u64 {
            let cpu = 100_000 * step.min(5);
            pc.group("app.slice", entry, cpu, 1000, "50");
            pc.group("app.slice", "app-old@autostart.service", 9_900_000, 0, "1");
            // Out of the VPN, and with a name that is not that of the entry.
            pc.group(
                "vpnbypass.slice",
                "app-flatpak-org.a.App-7.scope",
                cpu,
                2000,
                "77\n78",
            );
            pc.group(
                "app.slice",
                "app-flatpak-org.a.App-8.scope",
                10_000,
                0,
                "79",
            );
            pc.group(
                "app.slice",
                "app-flatpak-org.other.App-9.scope",
                cpu,
                0,
                "80",
            );
            pc.group("app.slice", "app-konsole@1234.service", cpu, 0, "81");
            monitor.sample(&mut groups, 10_100 + step * 100);
        }
        let after = Units::from([(entry.to_owned(), started(77))]);
        let costs = costs(&groups, &Units::new(), &after, 5);
        assert_eq!(costs.keys().collect::<Vec<_>>(), ["my-entry"]);
        let cost = &costs["my-entry"];
        assert_eq!(cost.cpu_ms, 500 + 500 + 10);
        // Only the real disk, with what each group wrote.
        assert_eq!(cost.disk_bytes, Some(1005 + 2005 + 5));
        assert!((500..1700).contains(&cost.ready_ms), "{}", cost.ready_ms);
    }

    #[test]
    fn what_ends_at_once_is_completed_by_systemd() {
        let unit = |started, exited, cpu_us| Unit {
            pid: 1,
            started,
            exited,
            cpu_us,
        };
        let name = |id: &str| format!("app-{id}@autostart.service");
        let before = Units::from([(name("earlier"), unit(100, 200, 5000))]);
        let after = Units::from([
            (name("earlier"), unit(100, 200, 5000)),
            (name("brief"), unit(1_000_000, 1_017_000, 7270)),
            (name("open"), unit(1_000_000, 0, 9000)),
            (name("never"), Unit::default()),
        ]);
        let costs = costs(&BTreeMap::new(), &before, &after, 5);
        assert_eq!(
            costs,
            BTreeMap::from([(
                "brief".into(),
                Cost {
                    measured: 5,
                    cpu_ms: 7,
                    disk_bytes: None,
                    ready_ms: 17
                }
            )])
        );
    }

    #[test]
    fn what_was_seen_only_once_lasted_what_systemd_says() {
        let pc = Computer::new();
        let mut monitor = Monitor::new(&AegisConfig::default(), &pc.env);
        let mut groups = BTreeMap::new();
        let name = "app-a@autostart.service";
        pc.group("app.slice", name, 1000, 0, "5");
        monitor.sample(&mut groups, 10_100);
        fs::remove_dir_all(pc.dir.path().join(APP).join(name)).unwrap();
        monitor.sample(&mut groups, 10_200);
        let ended = Unit {
            exited: 14_100,
            cpu_us: 5554,
            ..started(5)
        };
        let costs = costs(
            &groups,
            &Units::new(),
            &Units::from([(name.to_owned(), ended)]),
            5,
        );
        assert_eq!((costs["a"].cpu_ms, costs["a"].ready_ms), (5, 14));
    }

    #[test]
    fn a_disk_that_nobody_counts_is_unknown() {
        let pc = Computer::new();
        let mut monitor = Monitor::new(&AegisConfig::default(), &pc.env);
        let mut groups = BTreeMap::new();
        pc.group("app.slice", "app-a@autostart.service", 1000, 0, "5");
        fs::remove_file(
            pc.dir
                .path()
                .join(APP)
                .join("app-a@autostart.service/io.stat"),
        )
        .unwrap();
        monitor.sample(&mut groups, 10_100);
        let costs = costs(&groups, &Units::new(), &Units::new(), 5);
        assert_eq!(costs["a"].disk_bytes, None);
        // It was still busy when it was last seen.
        assert_eq!(costs["a"].ready_ms, WINDOW_MS);
    }

    #[test]
    fn waiting_ends_when_an_entry_starts() {
        let pc = Computer::new();
        let mut monitor = Monitor::new(&AegisConfig::default(), &pc.env);
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(50));
                pc.group("app.slice", "app-konsole@1.service", 0, 0, "4");
                thread::sleep(Duration::from_millis(50));
                pc.group("app.slice", "app-a@autostart.service", 1000, 0, "5");
            });
            let clock = Instant::now();
            monitor.wait();
            assert!(clock.elapsed() >= Duration::from_millis(90));
        });
    }
}
