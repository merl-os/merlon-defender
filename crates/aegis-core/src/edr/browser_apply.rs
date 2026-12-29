//! Puts the policy of the browsers in Tetragon. Runs in the administration helper.
use super::browser::{NAME, POLICY, Shield};
use super::templates::TETRAGON_IMAGE;
use crate::env::SystemEnv;
use crate::l10n::tr;
use crate::system::{Caller, Plan, checked};
use anyhow::{Result, ensure};
use std::path::Path;
use std::time::Duration;

const UNIT: &str = "aegis-tetragon.service";
const CONTAINER: &str = "aegis-tetragon";
/// Older versions of Security asked for the same image by its name.
const OLD_IMAGE: &str = "quay.io/cilium/tetragon:v1.8.0";
const LOAD_SECS: u32 = 18;

/// Only if the policy is still the one that the user was looking at. If Tetragon does not take the
/// new one, the previous one comes back.
pub(crate) fn apply(
    env: &dyn SystemEnv,
    caller: &Caller,
    before: &Shield,
    after: &Shield,
) -> Result<()> {
    let render = |shield: &Shield| shield.render(&caller.home).map_err(anyhow::Error::msg);
    let (old, new) = (render(before)?, render(after)?);
    ensure!(
        env.service_is_active(UNIT, false),
        tr("Start the Security sensor first.")
    );
    if !new.is_empty() {
        // That the image can tell who opens a file has only been tested with this one.
        let args = ["inspect", "-f", "{{.ImageName}}", CONTAINER];
        let image = env.run_cmd("podman", &args)?;
        ensure!(
            image.success && [TETRAGON_IMAGE, OLD_IMAGE].contains(&image.stdout.trim()),
            tr("This version of Tetragon has not been validated.")
        );
    }
    let unchanged = env.read_file(Path::new(POLICY)).unwrap_or_default() == new;
    let mut plan = Plan::new(env);
    plan.update(POLICY, 0o644, |current| {
        ensure!(
            Shield::parse_written(current.unwrap_or_default(), &caller.home).as_ref()
                == Some(before),
            tr("The policy changed. Open Security again.")
        );
        Ok((!new.is_empty()).then(|| new.clone()))
    })?;
    if unchanged {
        return verify(env, !new.is_empty());
    }
    let restart = |expected| {
        checked(env, "systemctl", &["restart", UNIT])?;
        verify(env, expected)
    };
    plan.apply(|| restart(!new.is_empty()), || restart(!old.is_empty()))
}

/// Tetragon loads its policies a while after starting.
fn verify(env: &dyn SystemEnv, expected: bool) -> Result<()> {
    for attempt in 0..LOAD_SECS {
        if attempt > 0 {
            std::thread::sleep(Duration::from_secs(1));
        }
        let args = ["exec", CONTAINER, "tetra", "tracingpolicy", "list"];
        if let Ok(list) = env.run_cmd("podman", &args)
            && list.success
            && is_loaded(&list.stdout, expected)
        {
            return Ok(());
        }
    }
    ensure!(
        false,
        tr("Tetragon has not loaded the policy. Check aegis-tetragon.")
    );
    Ok(())
}

/// The policy of the sensor always has to be there. That of the browsers, only if it is expected.
fn is_loaded(list: &str, expected: bool) -> bool {
    let row = |name: &str| {
        list.lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .find(|columns| columns.get(1) == Some(&name))
    };
    let enabled = |columns: &Vec<&str>| columns.get(3) == Some(&"enabled");
    let browsers = row(NAME);
    row("aegis-vault-edr").as_ref().is_some_and(enabled)
        && if expected {
            browsers.is_some_and(|columns| enabled(&columns) && columns.contains(&"enforce"))
        } else {
            browsers.is_none()
        }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edr::browser::Mode;
    use crate::env::ChrootFsEnv;
    use crate::sys::CmdOutput;
    use std::path::PathBuf;
    use std::sync::Mutex;

    const HEADER: &str =
        "ID   NAME   STATE   FILTERID   NAMESPACE   SENSORS   KERNELMEMORY   MODE\n";
    const SENSOR: &str = "1 aegis-vault-edr (global) enabled 0 generic_kprobe 2.1 MB enforce\n";

    /// With Tetragon running, which takes the policies in `accepts`.
    struct Tetragon {
        files: ChrootFsEnv,
        image: &'static str,
        accepts: fn(&str) -> bool,
        restarts: Mutex<u32>,
    }

    impl SystemEnv for Tetragon {
        fn root(&self) -> &Path {
            self.files.root()
        }
        fn home_dir(&self) -> PathBuf {
            self.files.home_dir()
        }
        fn uid(&self) -> u32 {
            self.files.uid()
        }
        fn env_var(&self, key: &str) -> Option<String> {
            self.files.env_var(key)
        }
        fn command_exists(&self, _: &str) -> bool {
            true
        }
        fn service_is_active(&self, unit: &str, _: bool) -> bool {
            unit == UNIT
        }
        fn http_request(&self, _: &str, _: &str, _: &str) -> Result<(u16, String)> {
            unreachable!("it does not use the network")
        }
        fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput> {
            let policy = self.read_file(Path::new(POLICY)).unwrap_or_default();
            let (success, stdout) = match (program, args[0]) {
                ("podman", "inspect") => (true, format!("{}\n", self.image)),
                ("podman", _) if policy.is_empty() => (true, format!("{HEADER}{SENSOR}")),
                ("podman", _) => (
                    true,
                    format!("{HEADER}{SENSOR}2 {NAME} (global) enabled 0 lsm 1 MB enforce\n"),
                ),
                _ => {
                    *self.restarts.lock().unwrap() += 1;
                    ((self.accepts)(&policy), String::new())
                }
            };
            Ok(CmdOutput {
                success,
                code: i32::from(!success),
                stdout,
                stderr: String::new(),
            })
        }
    }

    #[test]
    fn a_policy_that_does_not_load_leaves_the_previous_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = Tetragon {
            files: ChrootFsEnv::new(dir.path().into(), true, None),
            image: TETRAGON_IMAGE,
            accepts: |_| true,
            restarts: Mutex::new(0),
        };
        let caller = Caller {
            uid: 1000,
            gid: 1000,
            home: "/home/tester".into(),
            name: "tester".into(),
        };
        let off = Shield::default();
        let with = |program: &str| {
            let mut shield = Shield {
                mode: Mode::Strict,
                ..Default::default()
            };
            shield
                .readers
                .insert("firefox".into(), vec![program.into()]);
            shield
        };
        let first = with("/usr/lib64/firefox/firefox");
        let second = with("/opt/other/firefox");
        let policy = |env: &Tetragon| env.read_file(Path::new(POLICY)).ok();
        let first_text = first.render(&caller.home).unwrap();

        apply(&env, &caller, &off, &first).unwrap();
        assert_eq!(policy(&env).unwrap(), first_text);
        // Somebody else changed it in the meantime.
        assert!(apply(&env, &caller, &off, &second).is_err());
        assert_eq!(*env.restarts.lock().unwrap(), 1);

        env.accepts = |policy| !policy.contains("/opt/other");
        assert!(apply(&env, &caller, &first, &second).is_err());
        assert_eq!(policy(&env).unwrap(), first_text);
        assert_eq!(*env.restarts.lock().unwrap(), 3);

        env.image = "quay.io/cilium/tetragon:v9";
        assert!(apply(&env, &caller, &first, &second).is_err());
        // It can always be turned off.
        apply(&env, &caller, &first, &off).unwrap();
        assert_eq!(policy(&env), None);
    }

    #[test]
    fn one_written_with_the_link_to_the_personal_folder_can_be_changed() {
        let dir = tempfile::tempdir().unwrap();
        let env = Tetragon {
            files: ChrootFsEnv::new(dir.path().into(), true, None),
            image: TETRAGON_IMAGE,
            accepts: |_| true,
            restarts: Mutex::new(0),
        };
        let caller = Caller {
            uid: 1000,
            gid: 1000,
            home: "/var/home/tester".into(),
            name: "tester".into(),
        };
        let mut shield = Shield {
            mode: Mode::Strict,
            ..Default::default()
        };
        let program = "/usr/lib64/firefox/firefox".to_owned();
        shield.readers.insert("firefox".into(), vec![program]);
        let write = |home: &str| {
            let text = shield.render(Path::new(home)).unwrap();
            env.write_file(Path::new(POLICY), &text, 0o644).unwrap();
        };
        write("/home/other");
        assert!(apply(&env, &caller, &shield, &shield).is_err());
        write("/home/tester");
        apply(&env, &caller, &shield, &shield).unwrap();
        let written = env.read_file(Path::new(POLICY)).unwrap();
        assert_eq!(written, shield.render(&caller.home).unwrap());
        assert_eq!(*env.restarts.lock().unwrap(), 1);
    }

    #[test]
    fn a_policy_that_only_watches_is_not_the_shield() {
        let list = |mode| format!("{HEADER}{SENSOR}2 {NAME} (global) enabled 0 lsm 1 MB {mode}\n");
        assert!(is_loaded(&list("enforce"), true));
        assert!(!is_loaded(&list("monitor"), true));
        assert!(!is_loaded(&list("enforce"), false));
        assert!(is_loaded(SENSOR, false));
        assert!(!is_loaded(HEADER, false));
    }
}
