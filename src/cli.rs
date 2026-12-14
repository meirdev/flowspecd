//! The command line.

use std::net::Ipv4Addr;

use clap::Parser;

#[derive(Parser, Debug)]
#[command(name = "flowspecd")]
#[command(about = "BGP FlowSpec daemon with nftables and (optionally) XDP backends")]
pub struct Args {
    /// Where rules are enforced
    #[arg(long, value_enum, default_value_t = BackendKind::Nftables)]
    pub backend: BackendKind,

    #[cfg(feature = "xdp")]
    /// Interface to attach the XDP program to (repeat for several)
    #[arg(long = "xdp-interface", value_name = "NAME")]
    pub xdp_interfaces: Vec<String>,

    #[cfg(feature = "xdp")]
    /// How the XDP program is attached: default lets the kernel choose
    /// (native if the driver supports it), skb is the slower generic mode
    #[arg(long, value_enum, default_value_t = XdpModeArg::Default)]
    pub xdp_mode: XdpModeArg,

    /// Local AS number (2- or 4-octet)
    #[arg(long, default_value_t = 65001)]
    pub my_as: u32,

    /// Required AS number of the peer; any AS is accepted if not set
    #[arg(long)]
    pub peer_as: Option<u32>,

    /// BGP router ID (IPv4 address as dotted decimal or hex)
    #[arg(long, default_value = "10.0.0.1", value_parser = parse_bgp_id)]
    pub bgp_id: u32,

    /// Hold time in seconds: 0 (no keepalives) or at least 3
    #[arg(long, default_value_t = 180, value_parser = parse_hold_time)]
    pub hold_time: u16,

    /// Listen address (ip:port) - mutually exclusive with --connect
    #[arg(long, default_value = "127.0.0.1:1179")]
    pub listen: String,

    /// Connect to peer (ip:port) instead of listening
    #[arg(long)]
    pub connect: Option<String>,

    /// Dry run mode - print nft commands without executing
    #[arg(long)]
    pub dry_run: bool,

    /// Prometheus metrics port (if not set, metrics are disabled)
    #[arg(long)]
    pub metrics_port: Option<u16>,

    /// Path to command pipe (FIFO) for runtime FlowSpec injection
    #[arg(long)]
    pub pipe: Option<String>,

    /// Log verbosity: off, error, warn, info, debug or trace.
    /// The RUST_LOG environment variable, if set, takes precedence.
    #[arg(long, default_value = "info")]
    pub log_level: log::LevelFilter,

    /// Address the metrics server binds to
    #[arg(long, default_value = "0.0.0.0")]
    pub metrics_address: String,

    /// Seconds between connection attempts in --connect mode
    #[arg(long, default_value_t = 120)]
    pub connect_retry: u64,

    /// Seconds to wait before starting a new session after one ends
    #[arg(long, default_value_t = 5)]
    pub restart_delay: u64,

    /// Graceful Restart: the Restart Time in seconds advertised to the
    /// peer. With Graceful Restart on, the peer's rules stay installed
    /// while a lost session is re-established. 0 turns it off.
    #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u16).range(0..=4095))]
    pub graceful_restart_time: u16,

    /// Graceful Restart: the longest that rules of a lost session are
    /// kept, in seconds, whatever Restart Time the peer advertised
    #[arg(long, default_value_t = 180, value_parser = clap::value_parser!(u64).range(0..=31_536_000))]
    pub stale_time: u64,

    /// Sampling: the most packets per second reported in the log for one
    /// rule that asks for sampling (the S bit of the traffic-action
    /// community). 0 turns sampling off.
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u32).range(0..=10_000))]
    pub sample_rate: u32,

    /// Sampling with the nftables backend: the NFLOG group the sampled
    /// packets are logged to. No other program may be listening on it.
    #[arg(long, default_value_t = 8955)]
    pub sample_nflog_group: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum BackendKind {
    Nftables,
    #[cfg(feature = "xdp")]
    Xdp,
}

#[cfg(feature = "xdp")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum XdpModeArg {
    Default,
    Skb,
    Driver,
}

/// "The Hold Time MUST be either zero or at least three seconds"
/// (RFC 4271 Section 4.2)
fn parse_hold_time(s: &str) -> Result<u16, String> {
    match s.parse::<u16>().map_err(|e| e.to_string())? {
        1 | 2 => Err("must be 0 or at least 3".to_string()),
        seconds => Ok(seconds),
    }
}

/// Parse a BGP identifier: dotted decimal (10.0.0.1), hex (0x0A000001) or
/// a plain number
fn parse_bgp_id(s: &str) -> Result<u32, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else if s.contains('.') {
        s.parse::<Ipv4Addr>()
            .map(u32::from)
            .map_err(|e| e.to_string())
    } else {
        s.parse::<u32>().map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_bgp_id() {
        assert_eq!(parse_bgp_id("10.0.0.1"), Ok(0x0A00_0001));
        assert_eq!(parse_bgp_id("0x0A000001"), Ok(0x0A00_0001));
        assert_eq!(parse_bgp_id("0X0a000001"), Ok(0x0A00_0001));
        assert_eq!(parse_bgp_id("167772161"), Ok(0x0A00_0001));
        for bad in ["10.0.0", "10.0.0.256", "0x", "0x100000000", "ten", ""] {
            assert!(parse_bgp_id(bad).is_err(), "{:?}", bad);
        }
    }

    #[test]
    fn test_parse_hold_time() {
        assert_eq!(parse_hold_time("0"), Ok(0));
        assert_eq!(parse_hold_time("3"), Ok(3));
        assert_eq!(parse_hold_time("180"), Ok(180));
        for bad in ["1", "2", "65536", "-1", "soon"] {
            assert!(parse_hold_time(bad).is_err(), "{:?}", bad);
        }
    }
}
