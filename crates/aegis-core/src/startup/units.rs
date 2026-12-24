//! What systemd remembers of the login entries, also after they end.
use crate::env::SystemEnv;
use std::collections::BTreeMap;

/// Times are in µs of the monotonic clock. 0 if it did not happen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Unit {
    pub(super) pid: u32,
    pub(super) started: u64,
    pub(super) exited: u64,
    pub(super) cpu_us: u64,
}

pub(super) type Units = BTreeMap<String, Unit>;

pub(super) fn read(env: &dyn SystemEnv) -> Units {
    env.run_cmd(
        "systemctl",
        &[
            "--user",
            "--all",
            "show",
            "app-*@autostart.service",
            "--property=Id,ExecMainPID,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic,CPUUsageNSec",
        ],
    )
    .ok()
    .filter(|out| out.success)
    .map(|out| parse(&out.stdout))
    .unwrap_or_default()
}

fn parse(text: &str) -> Units {
    let mut units = Units::new();
    for block in text.split("\n\n") {
        let mut id = None;
        let mut unit = Unit::default();
        for (key, value) in block.lines().filter_map(|line| line.split_once('=')) {
            // "[not set]" if it is not known.
            let number = value.parse::<u64>().ok().filter(|n| *n < u64::MAX);
            match key {
                "Id" => id = Some(value.to_owned()),
                "ExecMainPID" => unit.pid = value.parse().unwrap_or(0),
                "ExecMainStartTimestampMonotonic" => unit.started = number.unwrap_or(0),
                "ExecMainExitTimestampMonotonic" => unit.exited = number.unwrap_or(0),
                "CPUUsageNSec" => unit.cpu_us = number.unwrap_or(0) / 1000,
                _ => {}
            }
        }
        if let Some(id) = id {
            units.insert(id, unit);
        }
    }
    units
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_systemd_answers() {
        let units = parse(
            "ExecMainPID=3327\nExecMainStartTimestampMonotonic=38205978\nExecMainExitTimestampMonotonic=0\nCPUUsageNSec=1774116000\nId=app-org.example.App@autostart.service\n\n\
             Id=app-off@autostart.service\nCPUUsageNSec=[not set]\nExecMainPID=0\n",
        );
        assert_eq!(
            units["app-org.example.App@autostart.service"],
            Unit {
                pid: 3327,
                started: 38_205_978,
                exited: 0,
                cpu_us: 1_774_116
            }
        );
        assert_eq!(units["app-off@autostart.service"], Unit::default());
    }
}
