pub mod nftables;

use crate::rule::Rule;

/// A packet filter that enforces FlowSpec rules.
///
/// The daemon owns the desired state (the rule table) and hands the backend
/// the complete ruleset every time it changes; the backend's job is to make
/// the data plane match it. There is no incremental add/remove, so a backend
/// cannot drift from the rule table.
pub trait Backend {
    type Error: std::error::Error;

    /// Check that this backend can enforce `rule` exactly, without
    /// installing anything. Rules that fail are kept out of the ruleset, so
    /// one inexpressible rule cannot block a commit.
    fn check(&self, rule: &Rule) -> Result<(), Self::Error>;

    /// Replace everything installed with `rules`, atomically: packets see
    /// either the old ruleset or the new one, never a mix.
    ///
    /// `rules` is in evaluation order and the first matching rule decides.
    /// An empty slice removes all filtering.
    fn commit(&mut self, rules: &[Rule]) -> Result<(), Self::Error>;
}
