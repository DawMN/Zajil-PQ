//! Per-IP anti-abuse guard with an SSH-familiar cooldown model.
//!
//! Two failure classes are tracked per source IP:
//!
//! - **failed handshakes** — unusable public keys, rejected challenge
//!   proofs, unknown usernames / wrong keys on login. `AUTH_FAILURE_LIMIT`
//!   of them inside [`AUTH_FAILURE_WINDOW`] trip a cooldown.
//! - **connection flooding** — more than [`CONN_LIMIT`] accepted
//!   connections inside [`CONN_WINDOW`] trips a cooldown.
//!
//! The cooldown starts at [`COOLDOWN_BASE`] (60 s) and **doubles** for
//! every repeat violation inside [`ESCALATION_WINDOW`] (10 min), capped
//! at [`COOLDOWN_MAX`] (15 min).
//!
//! While an IP is cooling down the server refuses *everything* from it:
//! the connection is answered with [`ServerMsg::RateLimited`] (carrying
//! the seconds left, which clients render as a countdown) and closed
//! before a single input line is read.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::warn_ln;

/// Failed handshakes allowed per IP inside [`AUTH_FAILURE_WINDOW`].
pub const AUTH_FAILURE_LIMIT: usize = 5;
/// Window that [`AUTH_FAILURE_LIMIT`] applies to (5 minutes).
pub const AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(300);
/// New connections allowed per IP inside [`CONN_WINDOW`].
pub const CONN_LIMIT: usize = 8;
/// Window that [`CONN_LIMIT`] applies to (1 minute).
pub const CONN_WINDOW: Duration = Duration::from_secs(60);
/// Length of the first cooldown.
pub const COOLDOWN_BASE: Duration = Duration::from_secs(60);
/// Repeat violations inside this window escalate the cooldown.
pub const ESCALATION_WINDOW: Duration = Duration::from_secs(600);
/// Hard cap on the cooldown length (15 minutes).
pub const COOLDOWN_MAX: Duration = Duration::from_secs(900);

#[derive(Default)]
struct IpEntry {
    auth_failures: VecDeque<Instant>,
    connections: VecDeque<Instant>,
    cooldown_until: Option<Instant>,
    last_cooldown_at: Option<Instant>,
    last_cooldown_len: Duration,
}

/// Why an IP ended up cooling down (for the console log).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CooldownReason {
    AuthFailures,
    ConnectionFlood,
}

impl CooldownReason {
    fn label(self) -> &'static str {
        match self {
            CooldownReason::AuthFailures => "failed handshakes",
            CooldownReason::ConnectionFlood => "connection flood",
        }
    }
}

/// The per-IP guard shared by all connections.
#[derive(Default)]
pub struct IpGuard {
    entries: HashMap<IpAddr, IpEntry>,
}

impl IpGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Gate every accepted connection. `Ok(())` lets it proceed;
    /// `Err(secs)` means the IP is cooling down (or just tripped the
    /// connection-flood limit) and the caller must refuse all input,
    /// reporting `secs` as the remaining cooldown.
    pub fn register_connection(&mut self, ip: IpAddr) -> Result<(), u64> {
        self.register_connection_at(ip, Instant::now())
    }

    /// Record one failed handshake (bad key, rejected proof, failed
    /// login). Enough of these inside the window trips a cooldown.
    pub fn record_auth_failure(&mut self, ip: IpAddr) {
        self.record_auth_failure_at(ip, Instant::now());
    }

    /// Seconds left in the cooldown for `ip`, if any.
    #[allow(dead_code)]
    pub fn cooldown_remaining(&mut self, ip: IpAddr) -> Option<u64> {
        let now = Instant::now();
        let entry = self.entries.get_mut(&ip)?;
        let until = entry.cooldown_until?;
        if now < until {
            Some(remaining_secs(until, now))
        } else {
            None
        }
    }

    /// Seconds left in the cooldown for `ip` at synthetic time `now`
    /// (test-only: keeps assertions free of real-clock jitter).
    #[cfg(test)]
    fn remaining_for(&self, ip: IpAddr, now: Instant) -> Option<u64> {
        let entry = self.entries.get(&ip)?;
        let until = entry.cooldown_until?;
        if now < until {
            Some(remaining_secs(until, now))
        } else {
            None
        }
    }

    /// One-line-per-IP summary for the admin console (`/ratelimit`).
    pub fn summarize(&mut self) -> Vec<String> {
        let now = Instant::now();
        let mut lines = Vec::new();
        self.entries.retain(|_ip, e| {
            let cooling = e.cooldown_until.is_some_and(|u| now < u);
            e.auth_failures
                .retain(|t| now.duration_since(*t) < AUTH_FAILURE_WINDOW);
            e.connections
                .retain(|t| now.duration_since(*t) < CONN_WINDOW);
            cooling || !e.auth_failures.is_empty() || !e.connections.is_empty()
        });
        for (ip, e) in &self.entries {
            let mut parts = Vec::new();
            if let Some(until) = e.cooldown_until {
                if now < until {
                    parts.push(format!("COOLING DOWN {}s left", remaining_secs(until, now)));
                }
            }
            if !e.auth_failures.is_empty() {
                parts.push(format!("{} failed handshakes", e.auth_failures.len()));
            }
            parts.push(format!("{} recent connections", e.connections.len()));
            lines.push(format!("  {ip}: {}", parts.join(", ")));
        }
        lines
    }

    // ---- internals (injectable clock for tests) ---------------------------

    fn register_connection_at(&mut self, ip: IpAddr, now: Instant) -> Result<(), u64> {
        let entry = self.entries.entry(ip).or_default();

        if let Some(until) = entry.cooldown_until {
            if now < until {
                return Err(remaining_secs(until, now));
            }
        }

        entry
            .connections
            .retain(|t| now.duration_since(*t) < CONN_WINDOW);
        entry.connections.push_back(now);
        if entry.connections.len() > CONN_LIMIT {
            let secs = start_cooldown(ip, entry, now, CooldownReason::ConnectionFlood);
            return Err(secs);
        }
        Ok(())
    }

    fn record_auth_failure_at(&mut self, ip: IpAddr, now: Instant) {
        let entry = self.entries.entry(ip).or_default();
        entry
            .auth_failures
            .retain(|t| now.duration_since(*t) < AUTH_FAILURE_WINDOW);
        entry.auth_failures.push_back(now);
        if entry.auth_failures.len() >= AUTH_FAILURE_LIMIT {
            start_cooldown(ip, entry, now, CooldownReason::AuthFailures);
            entry.auth_failures.clear();
        }
    }
}

/// Enter a cooldown: base length, doubling on repeat violations inside
/// the escalation window, capped at [`COOLDOWN_MAX`]. Returns the length
/// in whole seconds. Logged to the console so the admin sees an attack.
fn start_cooldown(ip: IpAddr, entry: &mut IpEntry, now: Instant, reason: CooldownReason) -> u64 {
    let len = match entry.last_cooldown_at {
        Some(at) if now.duration_since(at) < ESCALATION_WINDOW => {
            (entry.last_cooldown_len * 2).min(COOLDOWN_MAX)
        }
        _ => COOLDOWN_BASE,
    };
    entry.cooldown_until = Some(now + len);
    entry.last_cooldown_at = Some(now);
    entry.last_cooldown_len = len;
    warn_ln(&format!(
        "rate limit: {ip} cooling down for {}s ({})",
        len.as_secs(),
        reason.label()
    ));
    len.as_secs()
}

/// Whole seconds left, rounding up so a client countdown never shows 0
/// while a cooldown is still active.
fn remaining_secs(until: Instant, now: Instant) -> u64 {
    let left = until.duration_since(now);
    left.as_secs() + u64::from(left.subsec_nanos() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))
    }

    #[test]
    fn connections_below_limit_pass() {
        let mut guard = IpGuard::new();
        let t0 = Instant::now();
        for i in 0..CONN_LIMIT as u64 {
            assert!(
                guard
                    .register_connection_at(ip(), t0 + Duration::from_secs(i))
                    .is_ok()
            );
        }
    }

    #[test]
    fn connection_flood_trips_cooldown() {
        let mut guard = IpGuard::new();
        let t0 = Instant::now();
        for i in 0..CONN_LIMIT as u64 {
            assert!(
                guard
                    .register_connection_at(ip(), t0 + Duration::from_millis(i))
                    .is_ok()
            );
        }
        // one more → flood → cooldown of the base length
        let err = guard
            .register_connection_at(ip(), t0 + Duration::from_secs(1))
            .unwrap_err();
        assert_eq!(err, COOLDOWN_BASE.as_secs());

        // while cooling down everything is refused
        let err = guard
            .register_connection_at(ip(), t0 + Duration::from_secs(2))
            .unwrap_err();
        assert!(err > 0 && err <= COOLDOWN_BASE.as_secs());
    }

    #[test]
    fn auth_failures_trip_cooldown_then_clear() {
        let mut guard = IpGuard::new();
        let t0 = Instant::now();
        for i in 0..(AUTH_FAILURE_LIMIT as u64 - 1) {
            guard.record_auth_failure_at(ip(), t0 + Duration::from_secs(i));
        }
        // still below the limit → no cooldown
        assert!(guard.register_connection_at(ip(), t0).is_ok());

        // the fifth failure trips it
        guard.record_auth_failure_at(ip(), t0 + Duration::from_secs(10));
        assert_eq!(
            guard.remaining_for(ip(), t0 + Duration::from_secs(10)).unwrap(),
            COOLDOWN_BASE.as_secs()
        );
        // the failure buffer was reset, but the cooldown persists
        assert!(guard.register_connection_at(ip(), t0).is_err());
    }

    #[test]
    fn old_failures_expire_out_of_the_window() {
        let mut guard = IpGuard::new();
        let t0 = Instant::now();
        for i in 0..(AUTH_FAILURE_LIMIT as u64 - 1) {
            guard.record_auth_failure_at(ip(), t0 + Duration::from_secs(i));
        }
        // failures age out of the 5-minute window before the limit is hit
        guard.record_auth_failure_at(ip(), t0 + AUTH_FAILURE_WINDOW + Duration::from_secs(1));
        assert!(guard.register_connection_at(ip(), t0).is_ok());
    }

    #[test]
    fn cooldown_doubles_then_caps() {
        let mut guard = IpGuard::new();
        let t0 = Instant::now();

        // 1st violation: connection flood
        for _ in 0..=CONN_LIMIT {
            guard.register_connection_at(ip(), t0).ok();
        }
        assert_eq!(
            guard.remaining_for(ip(), t0).unwrap(),
            COOLDOWN_BASE.as_secs()
        );

        // 2nd violation inside the escalation window: doubled
        let t1 = t0 + COOLDOWN_BASE + Duration::from_secs(1);
        for _ in 0..AUTH_FAILURE_LIMIT {
            guard.record_auth_failure_at(ip(), t1);
        }
        assert_eq!(
            guard.remaining_for(ip(), t1).unwrap(),
            (COOLDOWN_BASE * 2).as_secs()
        );

        // keep violating (each round 1s later, i.e. inside the
        // escalation window) until the cap holds
        let mut t = t1 + Duration::from_secs(1);
        for round in 0..6u32 {
            for _ in 0..AUTH_FAILURE_LIMIT {
                guard.record_auth_failure_at(ip(), t);
            }
            let expected = (COOLDOWN_BASE * 2u32.pow(2 + round)).min(COOLDOWN_MAX);
            assert_eq!(guard.remaining_for(ip(), t).unwrap(), expected.as_secs());
            t += Duration::from_secs(1);
        }
        assert_eq!(
            guard.remaining_for(ip(), t - Duration::from_secs(1)).unwrap(),
            COOLDOWN_MAX.as_secs()
        );
    }

    #[test]
    fn cooldown_expires_and_labels_are_stable() {
        let mut guard = IpGuard::new();
        let t0 = Instant::now();
        for _ in 0..AUTH_FAILURE_LIMIT {
            guard.record_auth_failure_at(ip(), t0);
        }
        assert!(guard.cooldown_remaining(ip()).is_some());
        // far enough in the future the cooldown is over
        let later = t0 + COOLDOWN_MAX + Duration::from_secs(1);
        assert!(guard.register_connection_at(ip(), later).is_ok());
        assert_eq!(CooldownReason::AuthFailures.label(), "failed handshakes");
        assert_eq!(
            CooldownReason::ConnectionFlood.label(),
            "connection flood"
        );
    }
}
