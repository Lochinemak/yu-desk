use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

/// Counts events per key inside a sliding window. Used to slow down password guessing and
/// repeated id changes; state is in memory only, a restart forgets it.
#[derive(Default)]
pub(crate) struct Limiter {
    hits: Mutex<HashMap<String, (u32, Instant)>>,
}

const MAX_KEYS: usize = 100_000;
const LONGEST_WINDOW: Duration = Duration::from_secs(3600);

impl Limiter {
    /// Records one event for `key` and says whether it is still within `max` per `window`.
    pub(crate) fn hit(&self, key: &str, max: u32, window: Duration) -> bool {
        let mut hits = self.hits.lock().unwrap();
        if hits.len() >= MAX_KEYS {
            hits.retain(|_, (_, since)| since.elapsed() < LONGEST_WINDOW);
            if hits.len() >= MAX_KEYS {
                return false;
            }
        }
        let entry = hits.entry(key.to_owned()).or_insert((0, Instant::now()));
        if entry.1.elapsed() >= window {
            *entry = (0, Instant::now());
        }
        entry.0 += 1;
        entry.0 <= max
    }

    /// Whether `key` has already used up its allowance, without recording anything.
    pub(crate) fn blocked(&self, key: &str, max: u32, window: Duration) -> bool {
        let hits = self.hits.lock().unwrap();
        matches!(hits.get(key), Some((n, since)) if *n >= max && since.elapsed() < window)
    }

    pub(crate) fn reset(&self, key: &str) {
        self.hits.lock().unwrap().remove(key);
    }

    pub(crate) fn purge(&self) {
        self.hits
            .lock()
            .unwrap()
            .retain(|_, (_, since)| since.elapsed() < LONGEST_WINDOW);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_and_resets() {
        let l = Limiter::default();
        let w = Duration::from_secs(60);
        assert!(l.hit("a", 2, w));
        assert!(!l.blocked("a", 2, w));
        assert!(l.hit("a", 2, w));
        assert!(l.blocked("a", 2, w));
        assert!(!l.hit("a", 2, w));
        assert!(l.hit("b", 2, w));
        l.reset("a");
        assert!(l.hit("a", 2, w));
    }
}
