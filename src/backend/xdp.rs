//! XDP backend: enforces FlowSpec rules in an eBPF program attached to the
//! receive path of one or more interfaces, before the kernel network stack.
//!
//! The kernel side is `bpf/flowspec.bpf.c`, compiled by `build.rs` and
//! embedded here. This module translates each [`Rule`] into the fixed-size
//! [`FsRule`] the program scans, builds a prefix index over them so a packet
//! is only compared with rules that can match its address ([`Plan`]), and
//! replaces the ruleset by filling the inactive bank of the maps and then
//! switching to it.
//!
//! Compared with nftables: packets are judged on ingress of the attached
//! interfaces whether they are forwarded or addressed to this host; there is
//! a fixed capacity ([`MAX_RULES`]); and the program detaches when the daemon
//! exits for any reason, since the attachment is tied to the process.

use std::collections::HashMap;
use std::ffi::CString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::sync::{Arc, Mutex};

use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{Array, HashMap as BpfHashMap, MapData, PerCpuHashMap, PerCpuValues, RingBuf};
use aya::programs::{Xdp, XdpMode};
use aya::{Ebpf, Pod};
use log::{info, warn};
use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
use thiserror::Error;

use crate::rule::{AddrMatch, BitMatch, Family, RangeSet, Rule, RuleId, Verdict};
use crate::sample::{self, Sample, Sampling};

use super::{Backend, BackendError, RuleStats, StatsSource};

/// Rules one ruleset can hold (FS_MAX_RULES in the eBPF program)
pub const MAX_RULES: usize = 512;
/// Slots one ruleset's candidate lists can take (FS_MAX_CANDIDATES)
const MAX_CANDIDATES: usize = 8 * MAX_RULES;
/// Value ranges per numeric field (FS_MAX_RANGES)
const MAX_RANGES: usize = 4;
/// Alternatives per bitmask field (FS_MAX_BITS)
const MAX_BITS: usize = 4;

const VERDICT_ACCEPT: u8 = 0;
const VERDICT_DROP: u8 = 1;
const VERDICT_LIMIT_BYTES: u8 = 2;
const VERDICT_LIMIT_PACKETS: u8 = 3;

/// Highest rate the token bucket arithmetic handles without overflow
/// (units per second); anything above is not a meaningful limit anyway
const MAX_RATE: u64 = 10_000_000_000_000;
/// A byte bucket must at least admit one full-size Ethernet frame
const MIN_BYTE_BURST: u64 = 1514;

#[derive(Debug, Error)]
pub enum XdpError {
    #[error("not expressible in XDP: {0}")]
    Unsupported(String),
    #[error("{0} rules exceed the XDP capacity of {MAX_RULES}")]
    TooManyRules(usize),
    #[error("{0}")]
    Kernel(String),
}

fn kernel(context: &str, error: impl std::fmt::Display) -> XdpError {
    XdpError::Kernel(format!("{}: {}", context, error))
}

/// Inclusive range of values (`struct fs_range`)
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct FsRange {
    lo: u32,
    hi: u32,
}

/// `(field & mask) == value` (`struct fs_bits`)
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct FsBits {
    mask: u16,
    value: u16,
}

/// One compiled rule (`struct fs_rule`). The layout must match the C
/// definition field for field; the size is asserted on both sides.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct FsRule {
    id: u64,
    rate: u64,
    burst: u64,
    family: u8,
    verdict: u8,
    set_dscp: u8,
    dscp: u8,
    has_dst: u8,
    has_src: u8,
    n_proto: u8,
    n_port: u8,
    n_dport: u8,
    n_sport: u8,
    n_icmp_type: u8,
    n_icmp_code: u8,
    n_len: u8,
    n_dscp: u8,
    n_flow: u8,
    n_tcp: u8,
    n_frag: u8,
    /// T bit: evaluation continues with the following rules
    non_terminal: u8,
    pad: [u8; 2],
    /// S bit: samples per second to report; 0 for none
    sample_rate: u32,
    /// Network byte order; IPv4 in the first four bytes
    dst: [u8; 16],
    dst_mask: [u8; 16],
    src: [u8; 16],
    src_mask: [u8; 16],
    proto: [FsRange; MAX_RANGES],
    port: [FsRange; MAX_RANGES],
    dport: [FsRange; MAX_RANGES],
    sport: [FsRange; MAX_RANGES],
    icmp_type: [FsRange; MAX_RANGES],
    icmp_code: [FsRange; MAX_RANGES],
    len: [FsRange; MAX_RANGES],
    dscp_match: [FsRange; MAX_RANGES],
    flow: [FsRange; MAX_RANGES],
    tcp: [FsBits; MAX_BITS],
    frag: [FsBits; MAX_BITS],
}
const _: () = assert!(size_of::<FsRule>() == 432);

/// Per-CPU counters of one rule (`struct fs_stats`)
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct FsStats {
    matched_packets: u64,
    matched_bytes: u64,
    dropped_packets: u64,
    dropped_bytes: u64,
}

/// Token bucket of a rate-limited rule (`struct fs_bucket`)
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct FsBucket {
    last_ns: u64,
    tokens: u64,
}

/// Where one bank's candidate lists are (`struct fs_layout`)
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct FsLayout {
    wild_start: u32,
    wild_count: u32,
    index_kind: u32,
    pad: u32,
}

/// A candidate list as a span of the bank's candidates (`struct fs_span`)
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct FsSpan {
    start: u32,
    count: u32,
}

/// Data part of `struct fs_lpm_key`: bank, family, 16 address bytes, 2 pad
type LpmData = [u8; 20];
/// Bits of the LPM key before the address (bank and family)
const LPM_FIXED_BITS: u32 = 16;

// SAFETY: plain `repr(C)` structs of integers with no padding bytes
unsafe impl Pod for FsRule {}
unsafe impl Pod for FsStats {}
unsafe impl Pod for FsBucket {}
unsafe impl Pod for FsLayout {}
unsafe impl Pod for FsSpan {}

/// Which address the prefix index is keyed by (FS_INDEX_*)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndexKind {
    /// No index: every rule is tried for every packet
    None = 0,
    Destination = 1,
    Source = 2,
}

/// A prefix the LPM index can hold: plain most-significant-bits prefixes
/// only, so not an IPv6 prefix with an offset
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IndexPrefix {
    family: u8,
    /// Network byte order, IPv4 in the first four bytes
    addr: [u8; 16],
    len: u8,
}

impl IndexPrefix {
    /// The prefix a rule puts on the indexed address, if it is indexable
    fn of(rule: &FsRule, kind: IndexKind) -> Option<Self> {
        let (present, addr, mask) = match kind {
            IndexKind::None => return None,
            IndexKind::Destination => (rule.has_dst, rule.dst, rule.dst_mask),
            IndexKind::Source => (rule.has_src, rule.src, rule.src_mask),
        };
        if present == 0 {
            return None;
        }
        let mask = u128::from_be_bytes(mask);
        let len = mask.leading_ones();
        // Ones followed only by zeros, or it is not a plain prefix
        if mask.count_ones() != len {
            return None;
        }
        Some(Self {
            family: rule.family,
            addr,
            len: len as u8,
        })
    }

    /// True if every address in `other` is also in `self`
    fn covers(&self, other: &Self) -> bool {
        if self.family != other.family || self.len > other.len {
            return false;
        }
        let keep = u128::MAX.checked_shl(128 - self.len as u32).unwrap_or(0);
        u128::from_be_bytes(self.addr) & keep == u128::from_be_bytes(other.addr) & keep
    }
}

/// In a list's `start`: the list is a consecutive run of slots beginning at
/// the slot in the remaining bits, and is not stored (FS_RUN)
const RUN_FLAG: u32 = 0x8000_0000;

/// True for a non-empty list of consecutive slots
fn is_run(list: &[u32]) -> bool {
    !list.is_empty() && list.windows(2).all(|pair| pair[1] == pair[0] + 1)
}

/// How a ruleset is laid out for lookup: which rules the index finds by
/// prefix, and which have to be tried for every packet.
///
/// A packet's address is matched to the longest indexed prefix that
/// contains it. The rules that can match such a packet are those whose own
/// prefix covers that longest one, so each indexed prefix gets the list of
/// exactly those rules. Lists hold rule slots in ascending order, which is
/// evaluation order.
#[derive(Debug, PartialEq, Eq)]
struct Plan {
    kind: IndexKind,
    /// Rules with no indexable prefix
    wild: Vec<u32>,
    /// For each distinct indexed prefix, the rules whose prefix covers it
    lists: Vec<(IndexPrefix, Vec<u32>)>,
}

impl Plan {
    fn for_kind(rules: &[FsRule], kind: IndexKind) -> Self {
        let prefixes: Vec<Option<IndexPrefix>> =
            rules.iter().map(|r| IndexPrefix::of(r, kind)).collect();

        let mut wild = Vec::new();
        let mut lists: Vec<(IndexPrefix, Vec<u32>)> = Vec::new();
        for (slot, prefix) in prefixes.iter().enumerate() {
            match prefix {
                None => wild.push(slot as u32),
                Some(p) if lists.iter().all(|(known, _)| known != p) => {
                    lists.push((*p, Vec::new()))
                }
                Some(_) => {}
            }
        }
        for (target, list) in &mut lists {
            for (slot, prefix) in prefixes.iter().enumerate() {
                if prefix.is_some_and(|p| p.covers(target)) {
                    list.push(slot as u32);
                }
            }
        }

        // With nothing indexed there is no point in a lookup
        let kind = if lists.is_empty() {
            IndexKind::None
        } else {
            kind
        };
        Self { kind, wild, lists }
    }

    /// Slots the candidate lists take in the map. A list that is a
    /// consecutive run of slots is not stored.
    fn candidates(&self) -> usize {
        std::iter::once(&self.wild)
            .chain(self.lists.iter().map(|(_, list)| list))
            .filter(|list| !is_run(list))
            .map(Vec::len)
            .sum()
    }

    /// Most rules any one packet has to be compared with
    fn worst_scan(&self) -> usize {
        self.wild.len() + self.lists.iter().map(|(_, l)| l.len()).max().unwrap_or(0)
    }

    /// The layout with the shortest worst-case scan that fits the map.
    /// Indexing by destination and by source are both tried: mitigation
    /// rules usually pin one of them. Without an index every rule is in the
    /// wild list, which always fits.
    fn best(rules: &[FsRule]) -> Self {
        [IndexKind::Destination, IndexKind::Source, IndexKind::None]
            .into_iter()
            .map(|kind| Self::for_kind(rules, kind))
            .filter(|plan| plan.candidates() <= MAX_CANDIDATES)
            // min_by_key keeps the first of equals: destination, then source
            .min_by_key(Plan::worst_scan)
            .expect("the unindexed plan always fits")
    }
}

/// Translate a rule into the form the eBPF program scans
///
/// `sample_rate` is the samples per second reported for a rule that asks
/// for sampling; with 0 no rule is sampled.
fn compile(rule: &Rule, sample_rate: u32) -> Result<FsRule, XdpError> {
    let m = &rule.matches;
    let mut out = FsRule {
        id: rule.id.as_u64(),
        family: match m.family {
            Family::Ipv4 => 4,
            Family::Ipv6 => 6,
        },
        ..FsRule::default()
    };

    if let Some(addr) = &m.dst {
        out.has_dst = 1;
        (out.dst, out.dst_mask) = address(addr);
    }
    if let Some(addr) = &m.src {
        out.has_src = 1;
        (out.src, out.src_mask) = address(addr);
    }

    out.n_proto = ranges("protocol", &m.protocol, &mut out.proto)?;
    out.n_port = ranges("port", &m.port, &mut out.port)?;
    out.n_dport = ranges("destination-port", &m.dst_port, &mut out.dport)?;
    out.n_sport = ranges("source-port", &m.src_port, &mut out.sport)?;
    out.n_icmp_type = ranges("icmp-type", &m.icmp_type, &mut out.icmp_type)?;
    out.n_icmp_code = ranges("icmp-code", &m.icmp_code, &mut out.icmp_code)?;
    out.n_len = ranges("packet-length", &m.packet_len, &mut out.len)?;
    out.n_dscp = ranges("dscp", &m.dscp, &mut out.dscp_match)?;
    out.n_flow = ranges("flow-label", &m.flow_label, &mut out.flow)?;
    out.n_tcp = bits("tcp-flags", &m.tcp_flags, &mut out.tcp)?;
    out.n_frag = bits("fragment", &m.fragment, &mut out.frag)?;

    let limit = |rate: u64, min_burst: u64| {
        let rate = rate.min(MAX_RATE);
        // The bucket holds one second of traffic
        (rate, rate.max(min_burst))
    };
    match rule.action.verdict {
        Verdict::Accept => out.verdict = VERDICT_ACCEPT,
        Verdict::Drop => out.verdict = VERDICT_DROP,
        Verdict::LimitBytes(rate) => {
            out.verdict = VERDICT_LIMIT_BYTES;
            (out.rate, out.burst) = limit(rate, MIN_BYTE_BURST);
        }
        Verdict::LimitPackets(rate) => {
            out.verdict = VERDICT_LIMIT_PACKETS;
            (out.rate, out.burst) = limit(rate, 1);
        }
    }
    out.non_terminal = rule.action.continues as u8;
    if rule.action.sample {
        out.sample_rate = sample_rate;
    }
    if let Some(dscp) = rule.action.dscp {
        out.set_dscp = 1;
        out.dscp = dscp & 0x3f;
    }

    Ok(out)
}

/// Address and mask as 16 network-order bytes
fn address(addr: &AddrMatch) -> ([u8; 16], [u8; 16]) {
    let (mut value, mut mask) = ([0u8; 16], [0u8; 16]);
    match addr {
        AddrMatch::V4 { addr, len } => {
            let bits = u32::MAX.checked_shl(32 - *len as u32).unwrap_or(0);
            value[..4].copy_from_slice(&addr.octets());
            mask[..4].copy_from_slice(&bits.to_be_bytes());
        }
        AddrMatch::V6 { value: v, mask: m } => {
            value = v.octets();
            mask = m.octets();
        }
    }
    (value, mask)
}

fn ranges(
    name: &str,
    set: &Option<RangeSet>,
    out: &mut [FsRange; MAX_RANGES],
) -> Result<u8, XdpError> {
    let Some(set) = set else {
        return Ok(0);
    };
    let ranges = set.ranges();
    if ranges.len() > MAX_RANGES {
        return Err(XdpError::Unsupported(format!(
            "{} with {} separate ranges (at most {})",
            name,
            ranges.len(),
            MAX_RANGES
        )));
    }
    for (slot, &(lo, hi)) in out.iter_mut().zip(ranges) {
        *slot = FsRange { lo, hi };
    }
    Ok(ranges.len() as u8)
}

fn bits(
    name: &str,
    tests: &Option<Vec<BitMatch>>,
    out: &mut [FsBits; MAX_BITS],
) -> Result<u8, XdpError> {
    let Some(tests) = tests else {
        return Ok(0);
    };
    if tests.len() > MAX_BITS {
        return Err(XdpError::Unsupported(format!(
            "{} with {} alternatives (at most {})",
            name,
            tests.len(),
            MAX_BITS
        )));
    }
    for (slot, test) in out.iter_mut().zip(tests) {
        *slot = FsBits {
            mask: test.mask,
            value: test.value,
        };
    }
    Ok(tests.len() as u8)
}

/// One sampled packet as the program reports it (`struct fs_sample`)
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct FsSample {
    id: u64,
    /// Network byte order; IPv4 in the first four bytes
    src: [u8; 16],
    dst: [u8; 16],
    len: u32,
    sport: u16,
    dport: u16,
    tcp_flags: u16,
    family: u8,
    proto: u8,
    dscp: u8,
    frag: u8,
    has_proto: u8,
    has_ports: u8,
    has_tcp: u8,
    has_icmp: u8,
    icmp_type: u8,
    icmp_code: u8,
    pad: [u8; 4],
}
const _: () = assert!(size_of::<FsSample>() == 64);

/// `frag` bit of a packet that is a fragment but not the first
const FRAG_IS_FRAGMENT: u8 = 0x02;
/// `frag` bit of a first fragment
const FRAG_FIRST_FRAGMENT: u8 = 0x04;

impl FsSample {
    /// Read one record of the `samples` ring buffer
    fn from_bytes(record: &[u8]) -> Option<Self> {
        if record.len() < size_of::<Self>() {
            return None;
        }
        // SAFETY: the record is at least as long as the type, which is
        // plain integers with no invalid bit patterns
        Some(unsafe { std::ptr::read_unaligned(record.as_ptr().cast()) })
    }

    /// The rule the packet matched, and the packet
    fn decode(&self) -> (RuleId, Sample) {
        let address = |raw: &[u8; 16]| -> IpAddr {
            if self.family == 4 {
                Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]).into()
            } else {
                Ipv6Addr::from(*raw).into()
            }
        };
        let sample = Sample {
            src: address(&self.src),
            dst: address(&self.dst),
            protocol: (self.has_proto != 0).then_some(self.proto),
            ports: (self.has_ports != 0).then_some((self.sport, self.dport)),
            tcp_flags: (self.has_tcp != 0).then_some(self.tcp_flags),
            icmp: (self.has_icmp != 0).then_some((self.icmp_type, self.icmp_code)),
            len: self.len,
            dscp: self.dscp,
            fragment: self.frag & (FRAG_IS_FRAGMENT | FRAG_FIRST_FRAGMENT) != 0,
        };
        (RuleId::from_u64(self.id), sample)
    }
}

/// Report what the program writes to `ring`, on a thread of its own that
/// lives as long as the process
fn report_samples(mut ring: RingBuf<MapData>) -> Result<(), String> {
    std::thread::Builder::new()
        .name("xdp-samples".to_string())
        .spawn(move || loop {
            while let Some(record) = ring.next() {
                if let Some(event) = FsSample::from_bytes(&record) {
                    let (rule, sample) = event.decode();
                    sample::report(&rule.to_string(), &sample);
                }
            }
            // Sleep until the program has written more
            // SAFETY: the descriptor belongs to `ring`, which outlives this
            let fd = unsafe { BorrowedFd::borrow_raw(ring.as_raw_fd()) };
            let mut fds = [PollFd::new(fd, PollFlags::POLLIN)];
            match poll(&mut fds, PollTimeout::NONE) {
                Ok(_) | Err(nix::errno::Errno::EINTR) => {}
                Err(e) => {
                    warn!("XDP: waiting for samples failed, sampling stops: {}", e);
                    return;
                }
            }
        })
        .map(|_| ())
        .map_err(|e| format!("starting the sample thread: {}", e))
}

type StatsMap = PerCpuHashMap<MapData, u64, FsStats>;

/// The rules that have state in the maps, by id, with the (rate, burst) of
/// the rate-limited ones
type RuleState = HashMap<u64, Option<(u64, u64)>>;

/// The loaded program and its maps
struct Kernel {
    /// Owns the program and its attachments; dropping it detaches them
    ebpf: Ebpf,
    rules: Array<MapData, FsRule>,
    candidates: Array<MapData, u32>,
    prefixes: LpmTrie<MapData, LpmData, FsSpan>,
    layout: Array<MapData, FsLayout>,
    active: Array<MapData, u32>,
    /// Shared with the metrics thread
    stats: Arc<Mutex<StatsMap>>,
    buckets: BpfHashMap<MapData, u64, FsBucket>,
    /// Sampled packets from the program, until a reader takes them over
    samples: Option<RingBuf<MapData>>,
    /// The bank (0 or 1) the program reads now
    live_bank: u32,
    /// Index entries currently in the map for each bank
    prefix_keys: [Vec<LpmKey<LpmData>>; 2],
    /// Rules installed now, with the (rate, burst) of the limited ones
    installed: RuleState,
}

/// Result of one test run of the program
#[cfg(test)]
struct TestOutcome {
    verdict: u32,
    packet: Vec<u8>,
    /// Average time per run
    duration: std::time::Duration,
}

pub struct XdpBackend {
    /// `None` in dry-run mode: rules are compiled and reported, not loaded
    kernel: Option<Kernel>,
    /// Samples per second reported for a sampled rule; 0 ignores the S bit
    sample_rate: u32,
}

impl XdpBackend {
    /// A backend that validates rules but touches nothing
    pub fn dry_run(sampling: Option<Sampling>) -> Self {
        Self {
            kernel: None,
            sample_rate: sampling.map_or(0, |s| s.rate),
        }
    }

    /// Load the program and attach it to every interface in `interfaces`.
    /// With `sampling`, the packets the program samples are reported.
    pub fn attach(
        interfaces: &[String],
        mode: XdpMode,
        sampling: Option<Sampling>,
    ) -> Result<Self, XdpError> {
        if interfaces.is_empty() {
            return Err(XdpError::Kernel(
                "no interface given to attach to".to_string(),
            ));
        }

        let mut kernel_state = Kernel::load()?;
        for name in interfaces {
            let c_name = CString::new(name.as_str())
                .map_err(|e| kernel(&format!("interface name {:?}", name), e))?;
            kernel_state
                .program()?
                .attach(&c_name, mode)
                .map_err(|e| kernel(&format!("attaching to {}", name), e))?;
            info!("XDP program attached to {}", name);
        }

        let mut sample_rate = 0;
        if let (Some(config), Some(ring)) = (sampling, kernel_state.samples.take()) {
            match report_samples(ring) {
                Ok(()) => sample_rate = config.rate,
                Err(e) => warn!("Sampling is off: {}", e),
            }
        }

        Ok(Self {
            kernel: Some(kernel_state),
            sample_rate,
        })
    }

    /// Load the program without attaching it, to drive it with test packets
    #[cfg(test)]
    fn load_detached() -> Result<Self, XdpError> {
        Ok(Self {
            kernel: Some(Kernel::load()?),
            sample_rate: 0,
        })
    }

    /// Run the loaded program once on `packet` (BPF_PROG_TEST_RUN).
    /// Returns the XDP verdict and the packet as the program left it.
    #[cfg(test)]
    fn test_run(&mut self, packet: &[u8], repeat: u32) -> Result<TestOutcome, XdpError> {
        use aya::programs::{TestRun, TestRunOptions};

        let kernel_state = self.kernel.as_mut().expect("program is loaded");
        let mut out = vec![0u8; packet.len() + 256];
        let mut options = TestRunOptions::new();
        options.data_in = Some(packet);
        options.data_out = Some(&mut out);
        options.repeat = repeat;

        let result = kernel_state
            .program()?
            .test_run(options)
            .map_err(|e| kernel("BPF_PROG_TEST_RUN", e))?;
        out.truncate(result.data_size_out as usize);
        Ok(TestOutcome {
            verdict: result.return_value,
            packet: out,
            duration: result.duration,
        })
    }

    fn commit_rules(&mut self, rules: &[Rule]) -> Result<(), XdpError> {
        if rules.len() > MAX_RULES {
            return Err(XdpError::TooManyRules(rules.len()));
        }
        // Compile everything before touching the kernel
        let compiled = rules
            .iter()
            .map(|rule| compile(rule, self.sample_rate))
            .collect::<Result<Vec<_>, _>>()?;

        let Some(kernel_state) = self.kernel.as_mut() else {
            println!("  [dry-run] xdp: {} rules", compiled.len());
            for rule in &compiled {
                let sampled = match rule.sample_rate {
                    0 => String::new(),
                    rate => format!(" sample {}/second", rate),
                };
                println!("  [dry-run] xdp: {}{}", RuleId::from_u64(rule.id), sampled);
            }
            return Ok(());
        };
        kernel_state.install(&compiled)
    }
}

impl Kernel {
    /// Load the program into the kernel and take hold of its maps
    fn load() -> Result<Self, XdpError> {
        let object = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/flowspec.bpf.o"));
        let mut ebpf = Ebpf::load(object).map_err(|e| kernel("loading the XDP program", e))?;

        let mut take = |name: &str| {
            ebpf.take_map(name)
                .ok_or_else(|| XdpError::Kernel(format!("map {} missing from the object", name)))
        };
        let rules = Array::try_from(take("rules")?).map_err(|e| kernel("map rules", e))?;
        let candidates =
            Array::try_from(take("candidates")?).map_err(|e| kernel("map candidates", e))?;
        let prefixes =
            LpmTrie::try_from(take("prefixes")?).map_err(|e| kernel("map prefixes", e))?;
        let layout = Array::try_from(take("layout")?).map_err(|e| kernel("map layout", e))?;
        let active = Array::try_from(take("active")?).map_err(|e| kernel("map active", e))?;
        let stats = PerCpuHashMap::try_from(take("stats")?).map_err(|e| kernel("map stats", e))?;
        let buckets =
            BpfHashMap::try_from(take("buckets")?).map_err(|e| kernel("map buckets", e))?;
        let samples = RingBuf::try_from(take("samples")?).map_err(|e| kernel("map samples", e))?;

        let mut state = Self {
            ebpf,
            rules,
            candidates,
            prefixes,
            layout,
            active,
            stats: Arc::new(Mutex::new(stats)),
            buckets,
            samples: Some(samples),
            live_bank: 0,
            prefix_keys: [Vec::new(), Vec::new()],
            installed: HashMap::new(),
        };
        state
            .program()?
            .load()
            .map_err(|e| kernel("the kernel rejected the XDP program", e))?;
        Ok(state)
    }

    fn program(&mut self) -> Result<&mut Xdp, XdpError> {
        self.ebpf
            .program_mut("flowspec")
            .ok_or_else(|| XdpError::Kernel("XDP program missing from the object".to_string()))?
            .try_into()
            .map_err(|e| kernel("XDP program has the wrong type", e))
    }

    /// Replace the ruleset the program enforces with `compiled`
    fn install(&mut self, compiled: &[FsRule]) -> Result<(), XdpError> {
        let cpus = aya::util::nr_cpus()
            .map_err(|(what, e)| kernel(what, e))?
            .get() as usize;
        // Held throughout, so a scrape sees the counters of one ruleset
        let stats = Arc::clone(&self.stats);
        let mut stats = stats.lock().unwrap_or_else(|e| e.into_inner());

        // Build the new ruleset in the bank the program is not reading,
        // and give its rules their state
        let bank = 1 - self.live_bank;
        self.fill_bank(bank, compiled)?;
        let next = self.create_state(compiled, &mut stats, cpus)?;

        // Switch. One 32-bit write: the program sees the old ruleset or
        // the new one, never part of each.
        self.active
            .set(0, &bank, 0)
            .map_err(|e| kernel("activating the ruleset", e))?;
        self.live_bank = bank;

        self.remove_state(&next, &mut stats);
        self.installed = next;

        Ok(())
    }

    /// Write `compiled` and its index into `bank`, which the program must
    /// not be reading
    fn fill_bank(&mut self, bank: u32, compiled: &[FsRule]) -> Result<(), XdpError> {
        // Clear the index entries the bank still holds from two commits
        // ago; nothing has read them since the last switch
        for key in std::mem::take(&mut self.prefix_keys[bank as usize]) {
            if let Err(e) = self.prefixes.remove(&key) {
                warn!("XDP: could not remove a stale index entry: {}", e);
            }
        }

        let rule_base = bank * MAX_RULES as u32;
        for (slot, rule) in compiled.iter().enumerate() {
            self.rules
                .set(rule_base + slot as u32, rule, 0)
                .map_err(|e| kernel("writing a rule", e))?;
        }

        // Candidate lists: the wild list first, then one per indexed prefix
        let plan = Plan::best(compiled);
        let candidate_base = bank * MAX_CANDIDATES as u32;
        let mut next_candidate = 0u32;
        let mut write_list = |candidates: &mut Array<MapData, u32>, list: &[u32]| {
            let count = list.len() as u32;
            // Consecutive slots need no storage: the program counts
            // through them from the first
            if is_run(list) {
                return Ok(FsSpan {
                    start: list[0] | RUN_FLAG,
                    count,
                });
            }
            let span = FsSpan {
                start: next_candidate,
                count,
            };
            for slot in list {
                candidates
                    .set(candidate_base + next_candidate, slot, 0)
                    .map_err(|e| kernel("writing a candidate list", e))?;
                next_candidate += 1;
            }
            Ok::<FsSpan, XdpError>(span)
        };

        let wild = write_list(&mut self.candidates, &plan.wild)?;
        for (prefix, list) in &plan.lists {
            let span = write_list(&mut self.candidates, list)?;

            let mut data: LpmData = [0; 20];
            data[0] = bank as u8;
            data[1] = prefix.family;
            data[2..18].copy_from_slice(&prefix.addr);
            let key = LpmKey::new(LPM_FIXED_BITS + prefix.len as u32, data);
            self.prefixes
                .insert(&key, &span, 0)
                .map_err(|e| kernel("writing an index entry", e))?;
            // Remembered even if a later step fails, so it gets cleaned up
            self.prefix_keys[bank as usize].push(key);
        }

        let layout = FsLayout {
            wild_start: wild.start,
            wild_count: wild.count,
            index_kind: plan.kind as u32,
            pad: 0,
        };
        self.layout
            .set(bank, &layout, 0)
            .map_err(|e| kernel("writing the bank layout", e))?;
        Ok(())
    }

    /// Give new rules their counters and limiter state. A rule that was
    /// already installed keeps both, unless its rate changed. Returns the
    /// state the rules of `compiled` have between them.
    fn create_state(
        &mut self,
        compiled: &[FsRule],
        stats: &mut StatsMap,
        cpus: usize,
    ) -> Result<RuleState, XdpError> {
        let mut next = RuleState::new();
        for rule in compiled {
            let limit = matches!(rule.verdict, VERDICT_LIMIT_BYTES | VERDICT_LIMIT_PACKETS)
                .then_some((rule.rate, rule.burst));
            let previous = self.installed.get(&rule.id);

            if previous.is_none() {
                let zero = PerCpuValues::try_from(vec![FsStats::default(); cpus])
                    .map_err(|e| kernel("per-CPU counters", e))?;
                stats
                    .insert(&rule.id, zero, 0)
                    .map_err(|e| kernel("creating rule counters", e))?;
            }
            if let Some((_, burst)) = limit {
                if previous != Some(&limit) {
                    // Start with a full bucket
                    let bucket = FsBucket {
                        last_ns: 0,
                        tokens: burst,
                    };
                    self.buckets
                        .insert(&rule.id, &bucket, 0)
                        .map_err(|e| kernel("creating a rate limiter", e))?;
                }
            }
            next.insert(rule.id, limit);
        }
        Ok(next)
    }

    /// Drop the state of installed rules that are not in `next`. Failures
    /// here only leak a map entry until the next commit.
    fn remove_state(&mut self, next: &RuleState, stats: &mut StatsMap) {
        for (id, limit) in &self.installed {
            if !next.contains_key(id) {
                if let Err(e) = stats.remove(id) {
                    warn!(
                        "XDP: could not remove counters of {}: {}",
                        RuleId::from_u64(*id),
                        e
                    );
                }
            }
            if limit.is_some() && !matches!(next.get(id), Some(Some(_))) {
                if let Err(e) = self.buckets.remove(id) {
                    warn!(
                        "XDP: could not remove limiter of {}: {}",
                        RuleId::from_u64(*id),
                        e
                    );
                }
            }
        }
    }
}

impl Backend for XdpBackend {
    fn check(&self, rule: &Rule) -> Result<(), BackendError> {
        compile(rule, self.sample_rate)?;
        Ok(())
    }

    fn commit(&mut self, rules: &[Rule]) -> Result<(), BackendError> {
        Ok(self.commit_rules(rules)?)
    }

    fn max_rules(&self) -> Option<usize> {
        Some(MAX_RULES)
    }

    fn stats_source(&self) -> StatsSource {
        let Some(kernel_state) = &self.kernel else {
            return Box::new(Vec::new);
        };
        let stats = Arc::clone(&kernel_state.stats);

        Box::new(move || {
            let stats = stats.lock().unwrap_or_else(|e| e.into_inner());
            let mut rules: Vec<RuleStats> = stats
                .iter()
                .filter_map(Result::ok)
                .map(|(id, per_cpu)| {
                    // The total is the sum over CPUs
                    let mut total = RuleStats {
                        rule: RuleId::from_u64(id).to_string(),
                        ..RuleStats::default()
                    };
                    for cpu in per_cpu.iter() {
                        total.matched_packets += cpu.matched_packets;
                        total.matched_bytes += cpu.matched_bytes;
                        total.dropped_packets += cpu.dropped_packets;
                        total.dropped_bytes += cpu.dropped_bytes;
                    }
                    total
                })
                .collect();
            rules.sort_by(|a, b| a.rule.cmp(&b.rule));
            rules
        })
    }
}

#[cfg(test)]
#[path = "xdp_kernel_tests.rs"]
mod kernel_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::flowspec::FlowSpecNlri;
    use crate::bgp::Afi;

    const DISCARD: [u8; 8] = [0x80, 0x06, 0, 0, 0, 0, 0, 0];

    /// Compile wire-format NLRI components into a rule
    fn rule(afi: Afi, components: &[u8], communities: &[u8]) -> Rule {
        let mut nlri = vec![components.len() as u8];
        nlri.extend_from_slice(components);
        let (nlri, _) = FlowSpecNlri::parse(&nlri, afi).unwrap();
        Rule::compile(&nlri, communities).unwrap()
    }

    fn rate(type_low: u8, rate: f32) -> Vec<u8> {
        let mut c = vec![0x80, type_low, 0, 0];
        c.extend_from_slice(&rate.to_be_bytes());
        c
    }

    #[test]
    fn test_ipv4_prefix_and_ports() {
        // dest 10.1.2.0/24, protocol =6, dport >=1024 AND <=2000
        let r = compile(
            &rule(
                Afi::Ipv4,
                &[
                    0x01, 0x18, 10, 1, 2, 0x03, 0x81, 0x06, 0x05, 0x13, 0x04, 0x00, 0xd5, 0x07,
                    0xd0,
                ],
                &DISCARD,
            ),
            0,
        )
        .unwrap();

        assert_eq!((r.family, r.verdict), (4, VERDICT_DROP));
        assert_eq!((r.has_dst, r.has_src), (1, 0));
        assert_eq!(&r.dst[..4], &[10, 1, 2, 0]);
        assert_eq!(&r.dst_mask[..4], &[255, 255, 255, 0]);
        // Words 1..3 stay zero so the IPv4 compare ignores them
        assert_eq!(&r.dst_mask[4..], &[0; 12]);
        assert_eq!(r.n_proto, 1);
        assert_eq!(r.proto[0], FsRange { lo: 6, hi: 6 });
        assert_eq!(r.n_dport, 1);
        assert_eq!(r.dport[0], FsRange { lo: 1024, hi: 2000 });
        assert_eq!((r.n_sport, r.n_port, r.n_tcp, r.n_frag), (0, 0, 0, 0));
    }

    #[test]
    fn test_ipv6_offset_prefix() {
        // source bits 64..104
        let r = compile(
            &rule(
                Afi::Ipv6,
                &[0x02, 0x68, 0x40, 0x12, 0x34, 0x56, 0x78, 0x9a],
                &DISCARD,
            ),
            0,
        )
        .unwrap();
        assert_eq!(r.family, 6);
        assert_eq!(r.has_src, 1);
        assert_eq!(&r.src[8..13], &[0x12, 0x34, 0x56, 0x78, 0x9a]);
        assert_eq!(&r.src_mask[..8], &[0; 8]);
        assert_eq!(&r.src_mask[8..13], &[0xff; 5]);
        assert_eq!(&r.src_mask[13..], &[0; 3]);
    }

    #[test]
    fn test_bit_tests() {
        // tcp-flags: SYN set AND ACK clear; fragment: not last-fragment
        let r = compile(
            &rule(
                Afi::Ipv4,
                &[0x09, 0x01, 0x02, 0xc2, 0x10, 0x0c, 0x82, 0x08],
                &DISCARD,
            ),
            0,
        )
        .unwrap();
        assert_eq!(r.n_tcp, 1);
        assert_eq!(
            r.tcp[0],
            FsBits {
                mask: 0x12,
                value: 0x02
            }
        );
        // Every fragment test is expressible: the program compares the bits
        assert_eq!(r.n_frag, 1);
        assert_eq!(
            r.frag[0],
            FsBits {
                mask: 0x08,
                value: 0
            }
        );

        // A flag bit above the low 8, which nftables cannot match
        let r = compile(&rule(Afi::Ipv4, &[0x09, 0x91, 0x01, 0x00], &DISCARD), 0).unwrap();
        assert_eq!(
            r.tcp[0],
            FsBits {
                mask: 0x100,
                value: 0x100
            }
        );
    }

    #[test]
    fn test_actions() {
        let port = [0x05, 0x81, 0x50];
        let r = compile(&rule(Afi::Ipv4, &port, &[]), 0).unwrap();
        assert_eq!((r.verdict, r.set_dscp), (VERDICT_ACCEPT, 0));

        let r = compile(&rule(Afi::Ipv4, &port, &rate(0x06, 125000.0)), 0).unwrap();
        assert_eq!(
            (r.verdict, r.rate, r.burst),
            (VERDICT_LIMIT_BYTES, 125000, 125000)
        );

        // A slow byte limit still admits whole packets
        let r = compile(&rule(Afi::Ipv4, &port, &rate(0x06, 300.0)), 0).unwrap();
        assert_eq!((r.rate, r.burst), (300, MIN_BYTE_BURST));

        let r = compile(&rule(Afi::Ipv4, &port, &rate(0x0c, 50.0)), 0).unwrap();
        assert_eq!(
            (r.verdict, r.rate, r.burst),
            (VERDICT_LIMIT_PACKETS, 50, 50)
        );

        // An absurd rate is clamped rather than overflowing the bucket maths
        let r = compile(&rule(Afi::Ipv4, &port, &rate(0x06, 1e30)), 0).unwrap();
        assert_eq!(r.rate, MAX_RATE);

        let mark = [0x80, 0x09, 0, 0, 0, 0, 0, 46];
        let r = compile(&rule(Afi::Ipv4, &port, &mark), 0).unwrap();
        assert_eq!((r.verdict, r.set_dscp, r.dscp), (VERDICT_ACCEPT, 1, 46));
    }

    #[test]
    fn test_too_many_ranges_is_refused() {
        // dport =1 OR =3 OR =5 OR =7 OR =9: five separate ranges
        let five = [0x05, 0x01, 1, 0x01, 3, 0x01, 5, 0x01, 7, 0x81, 9];
        assert!(matches!(
            compile(&rule(Afi::Ipv4, &five, &DISCARD), 0),
            Err(XdpError::Unsupported(_))
        ));
        // Four are fine, and adjacent values merge into one range
        let four = [0x05, 0x01, 1, 0x01, 3, 0x01, 5, 0x81, 7];
        assert_eq!(
            compile(&rule(Afi::Ipv4, &four, &DISCARD), 0)
                .unwrap()
                .n_dport,
            4
        );
        let adjacent = [0x05, 0x01, 1, 0x01, 2, 0x01, 3, 0x01, 4, 0x81, 5];
        let r = compile(&rule(Afi::Ipv4, &adjacent, &DISCARD), 0).unwrap();
        assert_eq!((r.n_dport, r.dport[0]), (1, FsRange { lo: 1, hi: 5 }));
    }

    /// Compile rules given in the pipe syntax
    fn compiled(rules: &[&str]) -> Vec<FsRule> {
        use crate::bgp::command::parse_command;
        rules
            .iter()
            .map(|text| {
                let nlri = parse_command(&format!("announce flowspec {}", text))
                    .unwrap()
                    .flowspec;
                compile(&Rule::compile(&nlri, &DISCARD).unwrap(), 0).unwrap()
            })
            .collect()
    }

    /// The candidate list a plan gives for the prefix written as `text`
    fn list_for<'a>(plan: &'a Plan, text: &str) -> &'a [u32] {
        let (addr, len) = text.split_once('/').unwrap();
        let len: u8 = len.parse().unwrap();
        let mut bytes = [0u8; 16];
        let family = match addr.parse::<std::net::IpAddr>().unwrap() {
            std::net::IpAddr::V4(a) => {
                bytes[..4].copy_from_slice(&a.octets());
                4
            }
            std::net::IpAddr::V6(a) => {
                bytes = a.octets();
                6
            }
        };
        let wanted = IndexPrefix {
            family,
            addr: bytes,
            len,
        };
        &plan
            .lists
            .iter()
            .find(|(prefix, _)| *prefix == wanted)
            .unwrap_or_else(|| panic!("no list for {}", text))
            .1
    }

    #[test]
    fn test_plan_lists_rules_covering_each_prefix() {
        let rules = compiled(&[
            "destination 10.2.0.2/32 destination-port =1", // 0
            "destination-port =2",                         // 1: no prefix
            "destination 10.2.0.0/16",                     // 2
            "destination 10.2.0.2/32 destination-port =3", // 3
            "destination 10.0.0.0/8",                      // 4
            "destination 192.168.0.0/16",                  // 5
        ]);
        let plan = Plan::best(&rules);

        assert_eq!(plan.kind, IndexKind::Destination);
        assert_eq!(plan.wild, [1]);
        // A packet whose longest match is the /32 can match the /32 rules
        // and every rule on a prefix containing it, in slot order
        assert_eq!(list_for(&plan, "10.2.0.2/32"), [0, 2, 3, 4]);
        assert_eq!(list_for(&plan, "10.2.0.0/16"), [2, 4]);
        assert_eq!(list_for(&plan, "10.0.0.0/8"), [4]);
        assert_eq!(list_for(&plan, "192.168.0.0/16"), [5]);
        assert_eq!(plan.lists.len(), 4);
        // Stored: the two lists with gaps. The single-rule lists and the
        // wild list are runs.
        assert_eq!(plan.candidates(), 4 + 2);
        // Worst case: the wild rule plus the longest list
        assert_eq!(plan.worst_scan(), 5);
    }

    #[test]
    fn test_plan_picks_the_address_that_narrows_most() {
        // Many sources hitting one destination: index by source
        let rules = compiled(&[
            "source 198.51.100.1/32 destination 10.2.0.2/32",
            "source 198.51.100.2/32 destination 10.2.0.2/32",
            "source 198.51.100.3/32 destination 10.2.0.2/32",
        ]);
        let plan = Plan::best(&rules);
        assert_eq!(plan.kind, IndexKind::Source);
        assert_eq!(plan.worst_scan(), 1);

        // Many destinations from one source: index by destination
        let rules = compiled(&[
            "source 198.51.100.1/32 destination 10.2.0.1/32",
            "source 198.51.100.1/32 destination 10.2.0.2/32",
            "source 198.51.100.1/32 destination 10.2.0.3/32",
        ]);
        assert_eq!(Plan::best(&rules).kind, IndexKind::Destination);

        // No usable prefix: no index, every rule is tried
        let rules = compiled(&["destination-port =80", "protocol =udp"]);
        let plan = Plan::best(&rules);
        assert_eq!(plan.kind, IndexKind::None);
        assert_eq!(plan.wild, [0, 1]);
        assert!(plan.lists.is_empty());

        assert_eq!(Plan::best(&[]).kind, IndexKind::None);
    }

    #[test]
    fn test_plan_families_and_offset_prefixes() {
        let rules = compiled(&[
            "destination 2001:db8::/32",         // 0
            "destination 2001:db8:1::/48",       // 1
            "destination ::1234:5678:0:0/96/64", // 2: offset, not indexable
            "destination 32.1.13.184/32",        // 3: same leading bytes as 2001:db8::
        ]);
        let plan = Plan::best(&rules);
        assert_eq!(plan.wild, [2]);
        assert_eq!(list_for(&plan, "2001:db8:1::/48"), [0, 1]);
        assert_eq!(list_for(&plan, "2001:db8::/32"), [0]);
        // The IPv4 rule is not confused with the IPv6 prefix it resembles
        assert_eq!(list_for(&plan, "32.1.13.184/32"), [3]);
    }

    #[test]
    fn test_runs_are_not_stored() {
        assert!(is_run(&[7]));
        assert!(is_run(&[3, 4, 5]));
        assert!(!is_run(&[3, 5]));
        assert!(!is_run(&[]));

        // An unindexed ruleset is one run: slots 0, 1, 2, ...
        let plan = Plan::best(&compiled(&[
            "destination-port =80",
            "protocol =udp",
            "dscp =46",
        ]));
        assert_eq!(plan.kind, IndexKind::None);
        assert_eq!(plan.candidates(), 0);

        // Rules announced together for one prefix are a run too, and so is
        // the list of a prefix nested in it when the rules are in order
        let plan = Plan::best(&compiled(&[
            "destination 10.2.0.2/32 destination-port =1",
            "destination 10.2.0.2/32 destination-port =2",
            "destination 10.2.0.0/24 destination-port =3",
            "destination 10.2.0.0/24 destination-port =4",
        ]));
        assert_eq!(list_for(&plan, "10.2.0.2/32"), [0, 1, 2, 3]);
        assert_eq!(list_for(&plan, "10.2.0.0/24"), [2, 3]);
        assert_eq!(plan.candidates(), 0);
    }

    #[test]
    fn test_plan_falls_back_when_lists_do_not_fit() {
        // 18 nested prefixes with 28 rules each, interleaved so that the
        // list of each prefix has gaps and must be stored. The list of the
        // k-th prefix holds 28*k rules: 4284 slots for the first 17, more
        // than the map has. (The last one holds every rule and is a run.)
        const LEVELS: usize = 18;
        const PER_LEVEL: usize = 28;
        let texts: Vec<String> = (0..LEVELS * PER_LEVEL)
            .map(|i| {
                format!(
                    "destination 10.0.0.0/{} destination-port ={}",
                    8 + i % LEVELS,
                    1000 + i
                )
            })
            .collect();
        let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
        let rules = compiled(&refs);

        assert!(Plan::for_kind(&rules, IndexKind::Destination).candidates() > MAX_CANDIDATES);
        let plan = Plan::best(&rules);
        // Still correct, just unindexed: every rule in the wild list
        assert_eq!(plan.kind, IndexKind::None);
        assert_eq!(plan.wild.len(), LEVELS * PER_LEVEL);
        assert_eq!(plan.candidates(), 0);
    }

    #[test]
    fn test_dry_run_backend() {
        let mut backend = XdpBackend::dry_run(None);
        let a = rule(Afi::Ipv4, &[0x05, 0x81, 0x50], &DISCARD);
        assert!(backend.check(&a).is_ok());
        assert!(backend.commit(std::slice::from_ref(&a)).is_ok());
        assert_eq!(backend.max_rules(), Some(MAX_RULES));
        assert!(backend.stats_source()().is_empty());

        let too_many = vec![a; MAX_RULES + 1];
        assert!(backend.commit(&too_many).is_err());
    }
}
