//! When an application finished loading, from what its control groups had used at each moment.

/// Longest silence that still belongs to the same start.
const QUIET_MS: u64 = 3_000;
/// Below this share of a processor, an application that finished loading is at rest.
const QUIET_LOAD: f64 = 0.05;
/// A step above this load means that it is still loading.
const HEAVY_LOAD: f64 = 0.2;
/// No heavy step can come this soon after it finished.
const CALM_MS: u64 = 500;
/// Reading or writing this much counts as a processor in full use: 20 MB/s.
const DISK_BYTES_PER_MS: f64 = 20_000.0;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Point {
    at: u64,
    cpu_us: u64,
    disk: u64,
}

/// What one control group had used at each moment, in ms of the monitor's clock.
#[derive(Clone, Debug, Default)]
pub(super) struct Curve {
    points: Vec<Point>,
}

impl Curve {
    pub(super) fn push(&mut self, at: u64, cpu_us: u64, disk: u64) {
        self.points.push(Point { at, cpu_us, disk });
    }

    fn until(&self, at: u64) -> Point {
        let next = self.points.partition_point(|p| p.at <= at);
        next.checked_sub(1)
            .map(|i| self.points[i])
            .unwrap_or_default()
    }
}

/// The time between two looks and how busy the application was meanwhile, from 0 to 1.
#[derive(Clone, Copy, Debug)]
struct Step {
    from: u64,
    to: u64,
    load: f64,
}

impl Step {
    fn busy_ms(&self) -> f64 {
        self.load * (self.to - self.from) as f64
    }
}

/// The groups of one application, seen together from `start` to `end`.
pub(super) struct Launch {
    start: u64,
    steps: Vec<Step>,
    pub(super) cpu_ms: u64,
    pub(super) disk: u64,
}

impl Launch {
    pub(super) fn new(curves: &[&Curve], start: u64, end: u64) -> Self {
        let mut times: Vec<u64> = curves
            .iter()
            .flat_map(|c| c.points.iter().map(|p| p.at))
            .filter(|at| (start + 1..=end).contains(at))
            .collect();
        times.sort_unstable();
        times.dedup();
        let used = |at: u64| {
            curves.iter().fold((0, 0), |(cpu, disk), curve| {
                let point = curve.until(at);
                (cpu + point.cpu_us, disk + point.disk)
            })
        };
        let mut steps = Vec::with_capacity(times.len());
        let (mut from, mut before) = (start, (0, 0));
        for to in times {
            let now = used(to);
            let span = (to - from) as f64;
            let cpu = now.0.saturating_sub(before.0) as f64 / 1000.0 / span;
            let disk = now.1.saturating_sub(before.1) as f64 / DISK_BYTES_PER_MS / span;
            steps.push(Step {
                from,
                to,
                load: cpu.max(disk).min(1.0),
            });
            (from, before) = (to, now);
        }
        let (cpu, disk) = used(end);
        Self {
            start,
            steps,
            cpu_ms: cpu / 1000,
            disk,
        }
    }

    /// The first moment from `after` on at which it was at rest.
    /// `ended` says that it did nothing else after the last step.
    fn rest(steps: &[Step], after: u64, ended: bool) -> Option<u64> {
        let last = steps.last()?.to;
        steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.to >= after)
            .find(|(i, step)| {
                let next = &steps[i + 1..];
                let within = |ms: u64| next.iter().take_while(move |s| s.from < step.to + ms);
                (ended || step.to + QUIET_MS <= last)
                    && within(CALM_MS).all(|s| s.load < HEAVY_LOAD)
                    && within(QUIET_MS).map(Step::busy_ms).sum::<f64>()
                        < QUIET_LOAD * QUIET_MS as f64
            })
            .map(|(_, step)| step.to)
    }

    /// How long it took to load, in ms. `None` if it did not finish.
    ///
    /// `launched` is when the application itself appeared, if something else opened it. What that
    /// something waited before, such as for the password of a vault, is not the application's.
    pub(super) fn ready_ms(&self, launched: Option<u64>, ended: bool) -> Option<u64> {
        let launched = launched.unwrap_or(self.start);
        let ready = Self::rest(&self.steps, launched, ended)?;
        let before = self.steps.partition_point(|s| s.to <= launched);
        let waited = Self::rest(&self.steps[..before], self.start, true)
            .map(|rest| launched - rest)
            .filter(|ms| *ms >= QUIET_MS)
            .unwrap_or(0);
        Some(ready - self.start - waited)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A look every 100 ms from `start`. Each part lasts some ms with a load in % of a processor.
    fn curve(start: u64, parts: &[(u64, u64)]) -> Curve {
        let mut curve = Curve::default();
        let (mut at, mut cpu) = (start, 0);
        for &(ms, load) in parts {
            for _ in 0..ms / 100 {
                at += 100;
                cpu += load * 1000;
                curve.push(at, cpu, 0);
            }
        }
        curve
    }

    fn ready(parts: &[(u64, u64)]) -> Option<u64> {
        Launch::new(&[&curve(1000, parts)], 1000, 61_000).ready_ms(None, false)
    }

    #[test]
    fn it_is_ready_when_it_stops_working() {
        assert_eq!(ready(&[(1500, 90), (20_000, 0)]), Some(1500));
        // Waiting a little for something is part of the start.
        assert_eq!(
            ready(&[(500, 90), (2000, 0), (700, 90), (20_000, 0)]),
            Some(3200)
        );
        // What it does much later is not.
        assert_eq!(ready(&[(400, 90), (20_000, 0), (9000, 100)]), Some(400));
        // Nor is what it always uses.
        assert_eq!(ready(&[(800, 100), (20_000, 2)]), Some(800));
        // A light one is ready at once, although it uses less than others at rest.
        assert_eq!(ready(&[(100, 60), (20_000, 0)]), Some(100));
        assert_eq!(ready(&[(20_000, 0)]), Some(100));
    }

    #[test]
    fn it_may_not_finish() {
        assert_eq!(ready(&[(60_000, 50)]), None);
        // The end of what was seen is not a rest, unless the application is gone.
        let cut = curve(0, &[(1000, 90)]);
        let launch = Launch::new(&[&cut], 0, 60_000);
        assert_eq!(launch.ready_ms(None, false), None);
        assert_eq!(launch.ready_ms(None, true), Some(1000));
        assert_eq!(Launch::new(&[], 0, 60_000).ready_ms(None, true), None);
    }

    #[test]
    fn the_disk_counts_too() {
        let mut reading = Curve::default();
        for i in 1..=200u64 {
            // 50 MB/s for two seconds, with almost no processor.
            reading.push(i * 100, i * 100, i.min(20) * 5_000_000);
        }
        let launch = Launch::new(&[&reading], 0, 60_000);
        assert_eq!(launch.ready_ms(None, false), Some(2000));
        assert_eq!((launch.cpu_ms, launch.disk), (20, 100_000_000));
    }

    #[test]
    fn a_flatpak_is_added_to_what_opened_it() {
        let opener = curve(0, &[(300, 100), (20_000, 0)]);
        let app = curve(300, &[(1200, 100), (20_000, 0)]);
        let launch = Launch::new(&[&opener, &app], 0, 60_000);
        assert_eq!(launch.ready_ms(Some(400), false), Some(1500));
        assert_eq!(launch.cpu_ms, 1500);
    }

    #[test]
    fn waiting_for_a_password_is_not_time_of_the_application() {
        let opener = curve(0, &[(300, 100), (40_000, 0)]);
        let app = curve(20_300, &[(1200, 100), (10_000, 0)]);
        let launch = Launch::new(&[&opener, &app], 0, 60_000);
        // 20 s of waiting between both.
        assert_eq!(launch.ready_ms(Some(20_300), false), Some(1500));
    }

    #[test]
    fn only_the_first_minute_counts() {
        let app = curve(0, &[(90_000, 10)]);
        assert_eq!(Launch::new(&[&app], 0, 60_000).cpu_ms, 6000);
    }
}
