pub mod nftables;

use crate::rule::Rule;

/// Backend trait for firewall implementations
pub trait Backend {
    type Error: std::error::Error;

    /// Install a FlowSpec rule
    fn apply(&mut self, rule: &Rule) -> Result<(), Self::Error>;

    /// Remove a FlowSpec rule, identified by its id
    fn remove(&mut self, rule: &Rule) -> Result<(), Self::Error>;

    /// Clear all FlowSpec rules
    #[allow(dead_code)]
    fn clear(&mut self) -> Result<(), Self::Error>;
}
