mod nflog;
pub mod nftables;
#[cfg(feature = "xdp")]
pub mod xdp;

use crate::rule::Rule;

/// Error from a backend; each has its own error type behind this
pub type BackendError = Box<dyn std::error::Error + Send + Sync>;

/// Packet and byte counts of one rule since it was installed
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RuleStats {
    /// Rule id (`fs_<16 hex>`)
    pub rule: String,
    /// Everything the rule matched, including what it then dropped
    pub matched_packets: u64,
    pub matched_bytes: u64,
    pub dropped_packets: u64,
    pub dropped_bytes: u64,
}

/// Reads the current per-rule counters. Handed to the metrics server, which
/// calls it from its own thread on every scrape.
pub type StatsSource = Box<dyn Fn() -> Vec<RuleStats> + Send + Sync>;

/// A packet filter that enforces FlowSpec rules.
///
/// The daemon owns the desired state (the rule table) and hands the backend
/// the complete ruleset every time it changes; the backend's job is to make
/// the data plane match it. There is no incremental add/remove, so a backend
/// cannot drift from the rule table.
pub trait Backend {
    /// Check that this backend can enforce `rule` exactly, without
    /// installing anything. Rules that fail are kept out of the ruleset, so
    /// one inexpressible rule cannot block a commit.
    fn check(&self, rule: &Rule) -> Result<(), BackendError>;

    /// Replace everything installed with `rules`, atomically: packets see
    /// either the old ruleset or the new one, never a mix.
    ///
    /// `rules` is in evaluation order and the first matching rule decides.
    /// An empty slice removes all filtering.
    fn commit(&mut self, rules: &[Rule]) -> Result<(), BackendError>;

    /// Most rules a commit can hold, if the backend has a fixed capacity
    fn max_rules(&self) -> Option<usize> {
        None
    }

    /// A reader for the per-rule counters
    fn stats_source(&self) -> StatsSource;
}
