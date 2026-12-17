use std::collections::HashMap;
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(5);

#[derive(Hash, Eq, PartialEq, Clone, Copy)]
pub enum View {
    Overview,
    Plan,
    Dns,
    Vpn,
    OpenSnitch,
    Vaults,
    System,
    Badges,
}

type Render<T> = Box<dyn FnOnce(T)>;

pub enum Request<T> {
    Hit(T, Render<T>),
    Start,
    Waiting,
}

/// Owned by the GTK main thread. A pending view only needs its latest render.
pub struct AuditCache<T> {
    ready: Option<(Instant, T)>,
    pending: HashMap<View, Render<T>>,
    stale: bool,
}

impl<T: Clone> AuditCache<T> {
    pub fn new() -> Self {
        Self {
            ready: None,
            pending: HashMap::new(),
            stale: false,
        }
    }

    pub fn invalidate(&mut self) {
        self.ready = None;
        self.stale = !self.pending.is_empty();
    }

    pub fn request(&mut self, view: View, now: Instant, render: Render<T>) -> Request<T> {
        if let Some((at, value)) = &self.ready
            && now.duration_since(*at) < TTL
        {
            return Request::Hit(value.clone(), render);
        }
        self.ready = None;
        let start = self.pending.is_empty();
        self.pending.insert(view, render);
        if start {
            Request::Start
        } else {
            Request::Waiting
        }
    }

    /// None means an invalidation raced the worker. Keep the subscribers for a retry.
    pub fn finish(&mut self, now: Instant, value: &T) -> Option<Vec<Render<T>>> {
        if std::mem::take(&mut self.stale) {
            return None;
        }
        self.ready = Some((now, value.clone()));
        Some(self.pending.drain().map(|(_, render)| render).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_pending_work_and_keeps_only_latest_renderer() {
        let now = Instant::now();
        let mut cache = AuditCache::new();
        assert!(matches!(
            cache.request(View::Overview, now, Box::new(|_| panic!())),
            Request::Start
        ));
        for view in [View::Plan, View::Overview] {
            assert!(matches!(
                cache.request(view, now, Box::new(|v| assert_eq!(v, 7))),
                Request::Waiting
            ));
        }
        let callbacks = cache.finish(now, &7).unwrap();
        assert_eq!(callbacks.len(), 2);
        for callback in callbacks {
            callback(7);
        }
        assert!(matches!(
            cache.request(View::Plan, now, Box::new(drop)),
            Request::Hit(7, _)
        ));
        assert!(matches!(
            cache.request(View::Plan, now + TTL, Box::new(drop)),
            Request::Start
        ));
    }

    #[test]
    fn invalidation_discards_ready_and_in_flight_results() {
        let now = Instant::now();
        let mut cache = AuditCache::new();
        cache.request(View::Overview, now, Box::new(drop));
        cache.invalidate();
        assert!(cache.finish(now, &1).is_none());
        assert_eq!(cache.finish(now, &2).unwrap().len(), 1);
        cache.invalidate();
        assert!(matches!(
            cache.request(View::Plan, now, Box::new(drop)),
            Request::Start
        ));
    }
}
