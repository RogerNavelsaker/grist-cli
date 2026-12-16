//! Shared request budget for the one Grist credential. Grist enforces a monthly API quota per
//! site ("Exceeded monthly API limit for this site"), so the relay counts every upstream HTTP
//! request, shares the budget fairly between known clients and stops all traffic once Grist
//! itself reports that the quota is spent. A limit of 0 means "unlimited" for that window.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;

pub const HOUR: u64 = 3_600;
pub const DAY: u64 = 86_400;
/// Fixed 30-day windows aligned to the Unix epoch (Grist's own month boundary is not exposed).
pub const MONTH: u64 = 30 * DAY;
/// How long to stop after Grist reports an exhausted monthly quota without a `Retry-After`.
pub const QUOTA_BLOCK: u64 = HOUR;
/// How long to stop after a bare 429 without a `Retry-After`.
pub const THROTTLE_BLOCK: u64 = 60;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    pub hour: u64,
    pub day: u64,
    pub month: u64,
}

struct Window {
    name: &'static str,
    start: u64,
    len: u64,
    limit: u64,
    used: u64,
    per: HashMap<String, u64>,
}

impl Window {
    fn new(name: &'static str, len: u64, limit: u64) -> Self {
        Window {
            name,
            start: 0,
            len,
            limit,
            used: 0,
            per: HashMap::new(),
        }
    }

    fn roll(&mut self, now: u64) {
        let start = now - now % self.len;
        if start != self.start {
            self.start = start;
            self.used = 0;
            self.per.clear();
        }
    }

    fn resets_in(&self, now: u64) -> u64 {
        (self.start + self.len).saturating_sub(now).max(1)
    }

    /// Fair share: a client may always use `limit / clients`; beyond that only what the other
    /// known clients have not yet claimed of their own share.
    fn admits(&self, client: &str, known: &[String]) -> bool {
        if self.limit == 0 {
            return true;
        }
        if self.used >= self.limit {
            return false;
        }
        let n = known.len().max(1) as u64;
        let share = (self.limit / n).max(1);
        let mine = self.per.get(client).copied().unwrap_or(0);
        if mine < share {
            return true;
        }
        let reserved: u64 = known
            .iter()
            .filter(|k| k.as_str() != client)
            .map(|k| share.saturating_sub(self.per.get(k).copied().unwrap_or(0)))
            .sum();
        self.used + reserved < self.limit
    }

    fn charge(&mut self, client: &str) {
        self.used += 1;
        *self.per.entry(client.to_string()).or_default() += 1;
    }

    fn status(&self, client: &str) -> Value {
        json!({"limit": self.limit, "used": self.used,
            "used_by_you": self.per.get(client).copied().unwrap_or(0)})
    }
}

struct Inner {
    windows: [Window; 3],
    /// Grist said stop (429 / exhausted quota): nothing goes upstream until then.
    blocked_until: u64,
    blocked_reason: &'static str,
    upstream_quota_hits: u64,
}

pub struct Budget(Mutex<Inner>);

/// Why a request was not admitted.
#[derive(Debug, PartialEq, Eq)]
pub struct Denied {
    pub retry_after: u64,
    pub scope: &'static str,
}

impl Budget {
    pub fn new(l: Limits) -> Self {
        Budget(Mutex::new(Inner {
            windows: [
                Window::new("hour", HOUR, l.hour),
                Window::new("day", DAY, l.day),
                Window::new("month", MONTH, l.month),
            ],
            blocked_until: 0,
            blocked_reason: "",
            upstream_quota_hits: 0,
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reserve one upstream request for `client`, or say how long to wait.
    pub fn acquire(&self, client: &str, known: &[String], now: u64) -> Result<(), Denied> {
        let mut b = self.lock();
        b.windows.iter_mut().for_each(|w| w.roll(now));
        if now < b.blocked_until {
            return Err(Denied {
                retry_after: b.blocked_until - now,
                scope: b.blocked_reason,
            });
        }
        let mut known = known.to_vec();
        if !known.iter().any(|k| k == client) {
            known.push(client.to_string());
        }
        if let Some(w) = b.windows.iter().find(|w| !w.admits(client, &known)) {
            return Err(Denied {
                retry_after: w.resets_in(now),
                scope: w.name,
            });
        }
        b.windows.iter_mut().for_each(|w| w.charge(client));
        Ok(())
    }

    /// Grist reported a spent quota (`monthly`: stays blocked for a long while) or a 429.
    pub fn upstream_limited(&self, now: u64, retry_after: Option<u64>, monthly: bool) {
        let mut b = self.lock();
        let secs = retry_after
            .unwrap_or(if monthly { QUOTA_BLOCK } else { THROTTLE_BLOCK })
            .clamp(1, MONTH);
        b.blocked_until = b.blocked_until.max(now + secs);
        b.blocked_reason = if monthly {
            "upstream-quota"
        } else {
            "upstream-429"
        };
        b.upstream_quota_hits += 1;
    }

    pub fn status(&self, client: &str, now: u64) -> Value {
        let mut b = self.lock();
        b.windows.iter_mut().for_each(|w| w.roll(now));
        let mut o = serde_json::Map::new();
        for w in &b.windows {
            o.insert(w.name.to_string(), w.status(client));
        }
        o.insert(
            "blocked_for_seconds".into(),
            json!(b.blocked_until.saturating_sub(now)),
        );
        o.insert("blocked_reason".into(), json!(b.blocked_reason));
        o.insert("upstream_quota_hits".into(), json!(b.upstream_quota_hits));
        Value::Object(o)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn fair_share_reserves_other_clients_their_part() {
        let b = Budget::new(Limits {
            hour: 10,
            ..Limits::default()
        });
        let known = names(&["a", "b"]);
        for _ in 0..5 {
            b.acquire("a", &known, 100).unwrap();
        }
        // a used its share of 5; b's 5 are reserved
        let e = b.acquire("a", &known, 100).unwrap_err();
        assert_eq!(e.scope, "hour");
        for _ in 0..5 {
            b.acquire("b", &known, 100).unwrap();
        }
        assert!(b.acquire("b", &known, 100).is_err());
        // next hour: fresh
        b.acquire("a", &known, 100 + HOUR).unwrap();
    }

    #[test]
    fn idle_clients_share_is_lendable_once_unknown() {
        let b = Budget::new(Limits {
            day: 4,
            ..Limits::default()
        });
        for _ in 0..4 {
            b.acquire("solo", &[], 5).unwrap();
        }
        assert_eq!(b.acquire("solo", &[], 5).unwrap_err().scope, "day");
    }

    #[test]
    fn upstream_block_and_status() {
        let b = Budget::new(Limits::default());
        b.acquire("a", &[], 1000).unwrap();
        b.upstream_limited(1000, None, true);
        let e = b.acquire("a", &[], 1010).unwrap_err();
        assert_eq!(e.scope, "upstream-quota");
        assert_eq!(e.retry_after, QUOTA_BLOCK - 10);
        b.acquire("a", &[], 1000 + QUOTA_BLOCK).unwrap();
        b.upstream_limited(5000, Some(7), false);
        assert_eq!(b.acquire("a", &[], 5000).unwrap_err().scope, "upstream-429");
        let s = b.status("a", 5001);
        assert_eq!(s["upstream_quota_hits"], 2);
        assert_eq!(s["hour"]["used_by_you"], 1);
        assert_eq!(s["blocked_for_seconds"], 6);
    }
}
