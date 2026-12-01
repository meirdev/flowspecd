//! Tests of the XDP program itself, run in the kernel on crafted packets
//! with BPF_PROG_TEST_RUN. No interface is involved: the program is loaded,
//! rules are installed through the normal backend path, and each packet is
//! handed straight to the program.
//!
//! They need root (or CAP_BPF + CAP_NET_ADMIN) and are `#[ignore]`d so a
//! plain `cargo test` stays unprivileged. Run them with `make test-xdp`.
//!
//! Two kinds of test:
//! - directed: one rule per FlowSpec field, with packets that must and must
//!   not match;
//! - differential: random rulesets and packets, with the kernel's verdict
//!   compared to [`reference_matches`], an independent matcher written
//!   against the RFC text over the same [`Pkt`] description.

use std::net::{Ipv4Addr, Ipv6Addr};

use deku::DekuContainerWrite;

use super::*;
use crate::bgp::command::parse_command;
use crate::rule::{
    FlowMatch, FRAG_DONT_FRAGMENT, FRAG_FIRST_FRAGMENT, FRAG_IS_FRAGMENT, FRAG_LAST_FRAGMENT,
};

const XDP_DROP: u32 = 1;
const XDP_PASS: u32 = 2;

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;
const GRE: u8 = 47;

const SYN: u16 = 0x02;
const ACK: u16 = 0x10;
const FIN: u16 = 0x01;
const RST: u16 = 0x04;

// --- packets -------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Frag {
    /// Not fragmented
    Whole,
    First,
    Middle,
    Last,
}

/// A packet described by the fields FlowSpec can match on, plus the framing
/// details the parser has to cope with
#[derive(Debug, Clone)]
struct Pkt {
    v6: bool,
    /// IPv4 uses the first four bytes
    src: [u8; 16],
    dst: [u8; 16],
    proto: u8,
    sport: u16,
    dport: u16,
    /// 12 TCP flag bits
    tcp_flags: u16,
    icmp_type: u8,
    icmp_code: u8,
    dscp: u8,
    /// IPv6 flow label
    flow: u32,
    /// Bytes after the transport header (or the whole L4 part of a
    /// fragment that does not carry one)
    payload: usize,
    frag: Frag,
    /// IPv4 Don't Fragment
    df: bool,
    vlans: usize,
    /// IPv4: extra 4-byte words of IP options
    ip_options: usize,
    /// IPv6: destination-options headers before the upper layer
    ext_headers: usize,
}

fn v4(src: &str, dst: &str) -> Pkt {
    let addr = |s: &str| {
        let mut out = [0u8; 16];
        out[..4].copy_from_slice(&s.parse::<Ipv4Addr>().unwrap().octets());
        out
    };
    Pkt {
        v6: false,
        src: addr(src),
        dst: addr(dst),
        proto: TCP,
        sport: 40000,
        dport: 80,
        tcp_flags: SYN,
        icmp_type: 8,
        icmp_code: 0,
        dscp: 0,
        flow: 0,
        payload: 32,
        frag: Frag::Whole,
        df: false,
        vlans: 0,
        ip_options: 0,
        ext_headers: 0,
    }
}

fn v6(src: &str, dst: &str) -> Pkt {
    Pkt {
        v6: true,
        src: src.parse::<Ipv6Addr>().unwrap().octets(),
        dst: dst.parse::<Ipv6Addr>().unwrap().octets(),
        icmp_type: 128,
        ..v4("0.0.0.0", "0.0.0.0")
    }
}

/// A default IPv4 TCP SYN from 10.1.0.2:40000 to 10.2.0.2:80
fn tcp4() -> Pkt {
    v4("10.1.0.2", "10.2.0.2")
}

/// A default IPv6 TCP SYN from 2001:db8:1::2 to 2001:db8:2::2
fn tcp6() -> Pkt {
    v6("2001:db8:1::2", "2001:db8:2::2")
}

impl Pkt {
    fn with(mut self, change: impl FnOnce(&mut Pkt)) -> Pkt {
        change(&mut self);
        self
    }

    /// Whether the transport header is in this packet
    fn has_l4(&self) -> bool {
        matches!(self.frag, Frag::Whole | Frag::First)
    }

    fn is_icmp(&self) -> bool {
        (!self.v6 && self.proto == ICMP) || (self.v6 && self.proto == ICMPV6)
    }

    /// Transport header and payload
    fn l4_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.has_l4() {
            match self.proto {
                TCP => {
                    out.extend_from_slice(&self.sport.to_be_bytes());
                    out.extend_from_slice(&self.dport.to_be_bytes());
                    out.extend_from_slice(&[0; 8]); // seq, ack
                                                    // data offset 5, then the 12 flag bits
                    out.extend_from_slice(
                        &((5u16 << 12) | (self.tcp_flags & 0x0fff)).to_be_bytes(),
                    );
                    out.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]); // window, csum, urg
                }
                UDP => {
                    out.extend_from_slice(&self.sport.to_be_bytes());
                    out.extend_from_slice(&self.dport.to_be_bytes());
                    out.extend_from_slice(&((8 + self.payload) as u16).to_be_bytes());
                    out.extend_from_slice(&[0, 0]);
                }
                _ if self.is_icmp() => {
                    out.extend_from_slice(&[self.icmp_type, self.icmp_code, 0, 0, 0, 1, 0, 1]);
                }
                _ => {}
            }
        }
        // Payload bytes that would read as plausible ports/flags if a parser
        // wrongly looked for a transport header here
        out.extend(std::iter::repeat_n(0x50, self.payload));
        out
    }

    fn frag_offset_units(&self) -> u16 {
        match self.frag {
            Frag::Whole | Frag::First => 0,
            Frag::Middle => 185,
            Frag::Last => 370,
        }
    }

    fn more_fragments(&self) -> bool {
        matches!(self.frag, Frag::First | Frag::Middle)
    }

    /// Total IP packet length, the value FlowSpec's packet-length matches
    fn ip_len(&self) -> usize {
        let l4 = self.l4_bytes().len();
        if self.v6 {
            let frag_header = if self.frag == Frag::Whole { 0 } else { 8 };
            40 + self.ext_headers * 8 + frag_header + l4
        } else {
            20 + self.ip_options * 4 + l4
        }
    }

    /// The Ethernet frame
    fn build(&self) -> Vec<u8> {
        let mut out = vec![0x02, 0, 0, 0, 0, 0x01, 0x02, 0, 0, 0, 0, 0x02];
        for i in 0..self.vlans {
            // An outer 802.1ad tag when stacked, then 802.1Q
            let tpid: u16 = if self.vlans == 2 && i == 0 {
                0x88A8
            } else {
                0x8100
            };
            out.extend_from_slice(&tpid.to_be_bytes());
            out.extend_from_slice(&(100 + i as u16).to_be_bytes());
        }
        out.extend_from_slice(if self.v6 {
            &[0x86, 0xDD]
        } else {
            &[0x08, 0x00]
        });

        let l4 = self.l4_bytes();
        if self.v6 {
            let vtf = (6u32 << 28) | ((self.dscp as u32) << 22) | (self.flow & 0xfffff);
            let fragmented = self.frag != Frag::Whole;

            // The chain of next-header values: options..., fragment, upper
            let mut chain: Vec<u8> = vec![60; self.ext_headers];
            if fragmented {
                chain.push(44);
            }
            chain.push(self.proto);

            out.extend_from_slice(&vtf.to_be_bytes());
            out.extend_from_slice(&((self.ip_len() - 40) as u16).to_be_bytes());
            out.push(chain[0]);
            out.push(64);
            out.extend_from_slice(&self.src);
            out.extend_from_slice(&self.dst);
            for i in 0..self.ext_headers {
                // next header, length 0 (8 bytes), PadN of 4
                out.extend_from_slice(&[chain[i + 1], 0, 1, 4, 0, 0, 0, 0]);
            }
            if fragmented {
                let field = (self.frag_offset_units() << 3) | self.more_fragments() as u16;
                out.extend_from_slice(&[self.proto, 0]);
                out.extend_from_slice(&field.to_be_bytes());
                out.extend_from_slice(&[0, 0, 0, 7]);
            }
        } else {
            let start = out.len();
            let ihl = 5 + self.ip_options;
            let mut frag_field = self.frag_offset_units();
            if self.df {
                frag_field |= 0x4000;
            }
            if self.more_fragments() {
                frag_field |= 0x2000;
            }
            out.push(0x40 | ihl as u8);
            out.push(self.dscp << 2);
            out.extend_from_slice(&(self.ip_len() as u16).to_be_bytes());
            out.extend_from_slice(&[0, 7]);
            out.extend_from_slice(&frag_field.to_be_bytes());
            out.extend_from_slice(&[64, self.proto, 0, 0]);
            out.extend_from_slice(&self.src[..4]);
            out.extend_from_slice(&self.dst[..4]);
            out.extend(std::iter::repeat_n(1u8, self.ip_options * 4)); // NOPs
            let checksum = ipv4_checksum(&out[start..]);
            out[start + 10..start + 12].copy_from_slice(&checksum.to_be_bytes());
        }
        out.extend_from_slice(&l4);
        out
    }
}

/// Internet checksum of an IPv4 header whose checksum field is zero; over a
/// header that includes its checksum the result is 0
fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = header
        .chunks(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]) as u32)
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

// --- reference matcher ------------------------------------------------------

/// Whether `m` matches `p`, decided from the packet description alone
/// (RFC 8955 Section 4.2.2, RFC 8956 Section 3). Shares no code with the
/// eBPF program or with the FsRule translation.
fn reference_matches(m: &FlowMatch, p: &Pkt) -> bool {
    if (m.family == Family::Ipv6) != p.v6 {
        return false;
    }

    let addr_ok = |want: &Option<AddrMatch>, have: &[u8; 16]| match want {
        None => true,
        Some(AddrMatch::V4 { addr, len }) => {
            let have = u32::from_be_bytes([have[0], have[1], have[2], have[3]]);
            let mask = u32::MAX.checked_shl(32 - *len as u32).unwrap_or(0);
            have & mask == u32::from(*addr)
        }
        Some(AddrMatch::V6 { value, mask }) => {
            u128::from_be_bytes(*have) & u128::from(*mask) == u128::from(*value)
        }
    };
    let in_set = |set: &Option<RangeSet>, value: u32| match set {
        None => true,
        Some(set) => set.contains(value),
    };

    // An IPv6 header chain longer than the program follows (six headers)
    // leaves the upper-layer protocol, and so everything behind it, unknown.
    // Components that need those fields then cannot match; the others can.
    let fragment_header = p.v6 && p.frag != Frag::Whole;
    let proto_known = !p.v6 || p.ext_headers + fragment_header as usize <= 6;
    // The fragment header comes last in the chain; it is only seen if it
    // is among the six
    let fragment_seen = !p.v6 || p.ext_headers < 6;

    let has_l4 = proto_known && p.has_l4();
    let has_ports = has_l4 && (p.proto == TCP || p.proto == UDP);
    let has_tcp = has_l4 && p.proto == TCP;
    let has_icmp = has_l4 && p.is_icmp();
    let proto_ok = match &m.protocol {
        None => true,
        Some(set) => proto_known && set.contains(p.proto as u32),
    };

    // Port components never match without TCP/UDP ports
    let port_ok = |set: &Option<RangeSet>, value: u16| match set {
        None => true,
        Some(set) => has_ports && set.contains(value as u32),
    };
    let any_port_ok = match &m.port {
        None => true,
        Some(set) => has_ports && (set.contains(p.sport as u32) || set.contains(p.dport as u32)),
    };
    let icmp_ok = |set: &Option<RangeSet>, value: u8| match set {
        None => true,
        Some(set) => has_icmp && set.contains(value as u32),
    };
    let tcp_ok = match &m.tcp_flags {
        None => true,
        Some(tests) => has_tcp && tests.iter().any(|t| p.tcp_flags & t.mask == t.value),
    };

    let mut frag_bits = match p.frag {
        _ if !fragment_seen => 0,
        Frag::Whole => 0,
        Frag::First => FRAG_FIRST_FRAGMENT,
        Frag::Middle => FRAG_IS_FRAGMENT,
        Frag::Last => FRAG_IS_FRAGMENT | FRAG_LAST_FRAGMENT,
    };
    if !p.v6 && p.df {
        frag_bits |= FRAG_DONT_FRAGMENT;
    }
    let frag_ok = match &m.fragment {
        None => true,
        Some(tests) => tests.iter().any(|t| frag_bits & t.mask == t.value),
    };

    addr_ok(&m.dst, &p.dst)
        && addr_ok(&m.src, &p.src)
        && proto_ok
        && any_port_ok
        && port_ok(&m.dst_port, p.dport)
        && port_ok(&m.src_port, p.sport)
        && icmp_ok(&m.icmp_type, p.icmp_type)
        && icmp_ok(&m.icmp_code, p.icmp_code)
        && tcp_ok
        && in_set(&m.packet_len, p.ip_len() as u32)
        && in_set(&m.dscp, p.dscp as u32)
        && in_set(&m.flow_label, p.flow)
        && frag_ok
}

/// Verdict of an ordered ruleset. A matching rule decides, unless it has
/// the T bit and does not drop: then the rules after it are tried too
/// (RFC 8955 Section 7.3).
fn reference_verdict(rules: &[Rule], p: &Pkt) -> u32 {
    for rule in rules.iter().filter(|r| reference_matches(&r.matches, p)) {
        if rule.action.verdict == Verdict::Drop {
            return XDP_DROP;
        }
        if !rule.action.continues {
            break;
        }
    }
    XDP_PASS
}

// --- harness ------------------------------------------------------------------

/// Compile `<match fields> [then <action>]` as written on the command pipe.
/// No `then` means no action community, which is accept.
fn try_rule(text: &str) -> Result<Rule, String> {
    let command =
        parse_command(&format!("announce flowspec {}", text)).map_err(|e| e.to_string())?;
    let mut communities = Vec::new();
    for action in &command.actions {
        communities.extend(action.to_bytes().map_err(|e| e.to_string())?);
    }
    Rule::compile(&command.flowspec, &communities).map_err(|e| e.to_string())
}

fn rule(text: &str) -> Rule {
    try_rule(text).unwrap_or_else(|e| panic!("{}: {}", text, e))
}

struct Harness {
    backend: XdpBackend,
}

impl Harness {
    fn new() -> Self {
        let backend = XdpBackend::load_detached()
            .unwrap_or_else(|e| panic!("cannot load the XDP program (are you root?): {}", e));
        Self { backend }
    }

    /// Sample rules that ask for it, at up to `rate` packets per second
    fn sampling(rate: u32) -> Self {
        let mut harness = Self::new();
        harness.backend.sample_rate = rate;
        harness
    }

    /// Take the samples the program has reported so far: the rule, and the
    /// packet as it would be logged
    fn samples(&mut self) -> Vec<(RuleId, String)> {
        let kernel_state = self.backend.kernel.as_mut().expect("program is loaded");
        let ring = kernel_state
            .samples
            .as_mut()
            .expect("nothing else reads the samples");
        let mut out = Vec::new();
        while let Some(record) = ring.next() {
            let (rule, sample) = FsSample::from_bytes(&record)
                .expect("a whole record")
                .decode();
            out.push((rule, sample.to_string()));
        }
        out
    }

    fn install(&mut self, rules: &[Rule]) {
        self.backend.commit(rules).expect("commit");
    }

    fn install_text(&mut self, rules: &[&str]) {
        let rules: Vec<Rule> = rules.iter().map(|text| rule(text)).collect();
        self.install(&rules);
    }

    fn run(&mut self, packet: &[u8]) -> TestOutcome {
        self.backend.test_run(packet, 1).expect("test run")
    }

    fn verdict(&mut self, p: &Pkt) -> u32 {
        self.run(&p.build()).verdict
    }

    /// Install one rule and check each packet against the verdict given
    fn check(&mut self, rule_text: &str, cases: &[(Pkt, u32)]) {
        self.install_text(&[rule_text]);
        for (i, (packet, expected)) in cases.iter().enumerate() {
            let got = self.verdict(packet);
            assert_eq!(
                got, *expected,
                "rule `{}`, case {}: expected {}, got {} for {:?}",
                rule_text, i, expected, got, packet
            );
        }
    }

    fn stats(&self, rule: &Rule) -> Option<RuleStats> {
        let id = rule.id.to_string();
        self.backend.stats_source()()
            .into_iter()
            .find(|s| s.rule == id)
    }
}

// --- directed tests -----------------------------------------------------------

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn no_rules_passes_everything() {
    let mut h = Harness::new();
    h.install(&[]);
    assert_eq!(h.verdict(&tcp4()), XDP_PASS);
    assert_eq!(h.verdict(&tcp6()), XDP_PASS);
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn non_ip_traffic_is_passed() {
    let mut h = Harness::new();
    h.install_text(&[
        "destination 0.0.0.0/0 then discard",
        "destination ::/0 then discard",
    ]);
    // ARP
    let mut arp = vec![0xff; 12];
    arp.extend_from_slice(&[0x08, 0x06]);
    arp.extend_from_slice(&[0; 28]);
    assert_eq!(h.run(&arp).verdict, XDP_PASS);
    // ...while IP of both families is dropped by the match-all rules
    assert_eq!(h.verdict(&tcp4()), XDP_DROP);
    assert_eq!(h.verdict(&tcp6()), XDP_DROP);
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn ipv4_prefixes() {
    let mut h = Harness::new();
    h.check(
        "destination 10.2.0.0/24 then discard",
        &[
            (v4("10.1.0.2", "10.2.0.2"), XDP_DROP),
            (v4("10.1.0.2", "10.2.0.255"), XDP_DROP),
            (v4("10.1.0.2", "10.2.1.2"), XDP_PASS),
            // The prefix is on the destination, not the source
            (v4("10.2.0.2", "10.9.9.9"), XDP_PASS),
            (tcp6(), XDP_PASS),
        ],
    );
    h.check(
        "source 10.1.0.2/32 then discard",
        &[
            (v4("10.1.0.2", "10.2.0.2"), XDP_DROP),
            (v4("10.1.0.3", "10.2.0.2"), XDP_PASS),
        ],
    );
    h.check(
        "source 10.1.0.0/16 destination 10.2.0.0/16 then discard",
        &[
            (v4("10.1.5.5", "10.2.6.6"), XDP_DROP),
            (v4("10.1.5.5", "10.3.6.6"), XDP_PASS),
            (v4("10.9.5.5", "10.2.6.6"), XDP_PASS),
        ],
    );
    // A /1 and a /0 exercise the mask edges
    h.check(
        "destination 128.0.0.0/1 then discard",
        &[
            (v4("10.1.0.2", "200.1.1.1"), XDP_DROP),
            (v4("10.1.0.2", "100.1.1.1"), XDP_PASS),
        ],
    );
    h.check(
        "destination 0.0.0.0/0 then discard",
        &[(v4("1.2.3.4", "250.1.1.1"), XDP_DROP), (tcp6(), XDP_PASS)],
    );
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn ipv6_prefixes() {
    let mut h = Harness::new();
    h.check(
        "destination 2001:db8:2::/48 then discard",
        &[
            (v6("2001:db8:1::2", "2001:db8:2::2"), XDP_DROP),
            (v6("2001:db8:1::2", "2001:db8:2:ffff::9"), XDP_DROP),
            (v6("2001:db8:1::2", "2001:db8:3::2"), XDP_PASS),
            (tcp4(), XDP_PASS),
        ],
    );
    // A prefix that ends inside a 32-bit word, and a /128
    h.check(
        "source 2001:db8:1::/49 then discard",
        &[
            (v6("2001:db8:1:7fff::2", "2001:db8:2::2"), XDP_DROP),
            (v6("2001:db8:1:8000::2", "2001:db8:2::2"), XDP_PASS),
        ],
    );
    h.check(
        "destination 2001:db8:2::2/128 then discard",
        &[
            (v6("2001:db8:1::2", "2001:db8:2::2"), XDP_DROP),
            (v6("2001:db8:1::2", "2001:db8:2::3"), XDP_PASS),
        ],
    );
    // Offset form: only address bits 64..96 are compared
    h.check(
        "source ::1234:5678:0:0/96/64 then discard",
        &[
            (v6("2001:db8:1:0:1234:5678:9:9", "2001:db8:2::2"), XDP_DROP),
            (v6("fd00::1234:5678:0:1", "2001:db8:2::2"), XDP_DROP),
            (v6("2001:db8:1:0:1234:5679:9:9", "2001:db8:2::2"), XDP_PASS),
        ],
    );
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn protocol() {
    let mut h = Harness::new();
    let proto = |p: u8| tcp4().with(|k| k.proto = p);
    h.check(
        "protocol =udp then discard",
        &[
            (proto(UDP), XDP_DROP),
            (proto(TCP), XDP_PASS),
            (proto(GRE), XDP_PASS),
        ],
    );
    h.check(
        "protocol !=tcp then discard",
        &[
            (proto(UDP), XDP_DROP),
            (proto(GRE), XDP_DROP),
            (proto(TCP), XDP_PASS),
        ],
    );
    h.check(
        "protocol [ =tcp =udp ] then discard",
        &[
            (proto(UDP), XDP_DROP),
            (proto(TCP), XDP_DROP),
            (proto(ICMP), XDP_PASS),
        ],
    );
    // IPv6: the upper-layer protocol, found past extension headers
    h.check(
        "destination ::/0 next-header =udp then discard",
        &[
            (tcp6().with(|k| k.proto = UDP), XDP_DROP),
            (
                tcp6().with(|k| (k.proto, k.ext_headers) = (UDP, 2)),
                XDP_DROP,
            ),
            (tcp6().with(|k| k.ext_headers = 2), XDP_PASS),
        ],
    );
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn ports() {
    let mut h = Harness::new();
    let ports = |s: u16, d: u16| tcp4().with(|k| (k.sport, k.dport) = (s, d));

    h.check(
        "destination-port =80 then discard",
        &[
            (ports(40000, 80), XDP_DROP),
            (ports(80, 40000), XDP_PASS),
            (ports(40000, 80).with(|k| k.proto = UDP), XDP_DROP),
        ],
    );
    h.check(
        "source-port =53 then discard",
        &[(ports(53, 40000), XDP_DROP), (ports(40000, 53), XDP_PASS)],
    );
    // `port` is source OR destination
    h.check(
        "port =53 then discard",
        &[
            (ports(53, 40000), XDP_DROP),
            (ports(40000, 53), XDP_DROP),
            (ports(40000, 54), XDP_PASS),
        ],
    );
    h.check(
        "destination-port >=1024&<=2000 then discard",
        &[
            (ports(1, 1023), XDP_PASS),
            (ports(1, 1024), XDP_DROP),
            (ports(1, 2000), XDP_DROP),
            (ports(1, 2001), XDP_PASS),
        ],
    );
    h.check(
        "destination-port [ =22 >=8000&<=8080 =65535 ] then discard",
        &[
            (ports(1, 22), XDP_DROP),
            (ports(1, 8040), XDP_DROP),
            (ports(1, 65535), XDP_DROP),
            (ports(1, 23), XDP_PASS),
            (ports(1, 8081), XDP_PASS),
        ],
    );
    h.check(
        "source-port >1023 destination-port <1024 then discard",
        &[
            (ports(40000, 80), XDP_DROP),
            (ports(80, 80), XDP_PASS),
            (ports(40000, 8080), XDP_PASS),
        ],
    );
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn ports_need_a_transport_header() {
    let mut h = Harness::new();
    // The payload bytes are 0x50, so a parser that read "ports" from a
    // fragment or another protocol would see port 0x5050 = 20560
    h.check(
        "port =20560 then discard",
        &[
            (tcp4().with(|k| (k.sport, k.dport) = (20560, 1)), XDP_DROP),
            (
                tcp4()
                    .with(|k| k.frag = Frag::First)
                    .with(|k| k.sport = 20560),
                XDP_DROP,
            ),
            // Later fragments carry no ports
            (tcp4().with(|k| k.frag = Frag::Middle), XDP_PASS),
            (tcp4().with(|k| k.frag = Frag::Last), XDP_PASS),
            // Neither does GRE or ICMP
            (tcp4().with(|k| k.proto = GRE), XDP_PASS),
            (tcp4().with(|k| k.proto = ICMP), XDP_PASS),
            (tcp6().with(|k| k.frag = Frag::Middle), XDP_PASS),
        ],
    );
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn icmp() {
    let mut h = Harness::new();
    let icmp4 = |t: u8, c: u8| tcp4().with(|k| (k.proto, k.icmp_type, k.icmp_code) = (ICMP, t, c));
    let icmp6 =
        |t: u8, c: u8| tcp6().with(|k| (k.proto, k.icmp_type, k.icmp_code) = (ICMPV6, t, c));

    h.check(
        "icmp-type =8 then discard",
        &[
            (icmp4(8, 0), XDP_DROP),
            (icmp4(0, 0), XDP_PASS),
            // ICMP fields never match another protocol
            (tcp4(), XDP_PASS),
            // ...or a fragment without the header
            (icmp4(8, 0).with(|k| k.frag = Frag::Last), XDP_PASS),
        ],
    );
    h.check(
        "icmp-type =3 icmp-code [ =1 =3 ] then discard",
        &[
            (icmp4(3, 1), XDP_DROP),
            (icmp4(3, 3), XDP_DROP),
            (icmp4(3, 2), XDP_PASS),
            (icmp4(4, 1), XDP_PASS),
        ],
    );
    // ICMPv6 is protocol 58; protocol 1 in IPv6 is not ICMP
    h.check(
        "destination ::/0 icmp-type =128 then discard",
        &[
            (icmp6(128, 0), XDP_DROP),
            (icmp6(129, 0), XDP_PASS),
            (
                tcp6().with(|k| (k.proto, k.icmp_type) = (ICMP, 128)),
                XDP_PASS,
            ),
        ],
    );
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn tcp_flags() {
    let mut h = Harness::new();
    let flags = |f: u16| tcp4().with(|k| k.tcp_flags = f);

    h.check(
        "tcp-flags syn then discard",
        &[
            (flags(SYN), XDP_DROP),
            (flags(SYN | ACK), XDP_DROP),
            (flags(ACK), XDP_PASS),
        ],
    );
    h.check(
        "tcp-flags =syn+ack then discard",
        &[
            (flags(SYN | ACK), XDP_DROP),
            (flags(SYN), XDP_PASS),
            (flags(ACK), XDP_PASS),
        ],
    );
    h.check(
        "tcp-flags =syn&!ack then discard",
        &[
            (flags(SYN), XDP_DROP),
            (flags(SYN | FIN), XDP_DROP),
            (flags(SYN | ACK), XDP_PASS),
        ],
    );
    h.check(
        "tcp-flags [ rst fin ] then discard",
        &[
            (flags(RST), XDP_DROP),
            (flags(FIN | ACK), XDP_DROP),
            (flags(ACK), XDP_PASS),
        ],
    );
    h.check(
        "tcp-flags !=syn+ack then discard",
        &[
            (flags(SYN), XDP_DROP),
            (flags(0), XDP_DROP),
            (flags(SYN | ACK), XDP_PASS),
        ],
    );
    // A flag bit in the high octet, beyond what nftables can match
    h.check(
        "tcp-flags =0x100 then discard",
        &[(flags(0x100 | SYN), XDP_DROP), (flags(SYN), XDP_PASS)],
    );
    // Flags only exist in TCP packets that carry the header
    h.check(
        "tcp-flags !syn then discard",
        &[
            (flags(ACK), XDP_DROP),
            (flags(ACK).with(|k| k.proto = UDP), XDP_PASS),
            (flags(ACK).with(|k| k.frag = Frag::Middle), XDP_PASS),
        ],
    );
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn packet_length_dscp_and_flow_label() {
    let mut h = Harness::new();
    // IPv4 TCP: 20 + 20 + payload
    let sized = |payload: usize| tcp4().with(|k| k.payload = payload);
    assert_eq!(sized(60).ip_len(), 100);
    h.check(
        "packet-length >=100&<=200 then discard",
        &[
            (sized(59), XDP_PASS),
            (sized(60), XDP_DROP),
            (sized(160), XDP_DROP),
            (sized(161), XDP_PASS),
        ],
    );
    // IPv6 length counts the 40-byte header: 40 + 20 + payload
    h.check(
        "destination ::/0 packet-length =100 then discard",
        &[
            (tcp6().with(|k| k.payload = 40), XDP_DROP),
            (tcp6().with(|k| k.payload = 41), XDP_PASS),
        ],
    );

    h.check(
        "dscp =46 then discard",
        &[
            (tcp4().with(|k| k.dscp = 46), XDP_DROP),
            (tcp4().with(|k| k.dscp = 0), XDP_PASS),
            (tcp4().with(|k| k.dscp = 47), XDP_PASS),
        ],
    );
    h.check(
        "destination ::/0 dscp [ =10 =63 ] then discard",
        &[
            (tcp6().with(|k| k.dscp = 10), XDP_DROP),
            (tcp6().with(|k| k.dscp = 63), XDP_DROP),
            (tcp6().with(|k| k.dscp = 11), XDP_PASS),
        ],
    );

    h.check(
        "flow-label =74565 then discard",
        &[
            (tcp6().with(|k| k.flow = 74565), XDP_DROP),
            (tcp6().with(|k| k.flow = 74566), XDP_PASS),
            // DSCP bits next to the label must not leak into it
            (tcp6().with(|k| (k.flow, k.dscp) = (74565, 63)), XDP_DROP),
        ],
    );
    h.check(
        "flow-label >=1048575 then discard",
        &[
            (tcp6().with(|k| k.flow = 0xfffff), XDP_DROP),
            (tcp6().with(|k| k.flow = 0xffffe), XDP_PASS),
        ],
    );
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn fragments() {
    let mut h = Harness::new();
    for family in [tcp4 as fn() -> Pkt, tcp6] {
        let prefix = if family().v6 {
            "destination ::/0"
        } else {
            "destination 0.0.0.0/0"
        };
        let frag = |f: Frag| family().with(|k| k.frag = f);
        let cases = |expected: [u32; 4]| {
            vec![
                (frag(Frag::Whole), expected[0]),
                (frag(Frag::First), expected[1]),
                (frag(Frag::Middle), expected[2]),
                (frag(Frag::Last), expected[3]),
            ]
        };
        let (d, p) = (XDP_DROP, XDP_PASS);

        // is-fragment: any fragment but the first
        h.check(
            &format!("{} fragment is-fragment then discard", prefix),
            &cases([p, p, d, d]),
        );
        h.check(
            &format!("{} fragment first-fragment then discard", prefix),
            &cases([p, d, p, p]),
        );
        h.check(
            &format!("{} fragment last-fragment then discard", prefix),
            &cases([p, p, p, d]),
        );
        h.check(
            &format!("{} fragment not-a-fragment then discard", prefix),
            &cases([d, p, p, p]),
        );
        h.check(
            &format!(
                "{} fragment [ first-fragment is-fragment ] then discard",
                prefix
            ),
            &cases([p, d, d, d]),
        );
        h.check(
            &format!("{} fragment !is-fragment then discard", prefix),
            &cases([d, d, p, p]),
        );
        h.check(
            &format!(
                "{} fragment =is-fragment&!last-fragment then discard",
                prefix
            ),
            &cases([p, p, d, p]),
        );
    }

    // Don't Fragment is an IPv4 header bit
    h.check(
        "fragment dont-fragment then discard",
        &[(tcp4().with(|k| k.df = true), XDP_DROP), (tcp4(), XDP_PASS)],
    );
    h.check(
        "fragment =dont-fragment&!is-fragment then discard",
        &[
            (tcp4().with(|k| k.df = true), XDP_DROP),
            (
                tcp4().with(|k| (k.df, k.frag) = (true, Frag::Last)),
                XDP_PASS,
            ),
        ],
    );
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn first_matching_rule_decides() {
    let mut h = Harness::new();
    let target = v4("10.1.0.2", "10.2.0.2");
    let neighbour = v4("10.1.0.2", "10.2.0.3");

    h.install_text(&[
        "destination 10.2.0.2/32",
        "destination 10.2.0.0/24 then discard",
    ]);
    assert_eq!(h.verdict(&target), XDP_PASS);
    assert_eq!(h.verdict(&neighbour), XDP_DROP);

    // Same rules, other order: the broad drop now shadows the accept
    h.install_text(&[
        "destination 10.2.0.0/24 then discard",
        "destination 10.2.0.2/32",
    ]);
    assert_eq!(h.verdict(&target), XDP_DROP);
    assert_eq!(h.verdict(&neighbour), XDP_DROP);
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn framing_variants_are_parsed() {
    let mut h = Harness::new();
    h.install_text(&[
        "destination 10.2.0.2/32 protocol =tcp destination-port =80 tcp-flags =syn&!ack then discard",
        "destination 2001:db8:2::2/128 next-header =tcp destination-port =80 tcp-flags =syn&!ack then discard",
    ]);

    for base in [tcp4(), tcp6()] {
        for vlans in 0..=2 {
            for extra in 0..=3 {
                let packet = base.clone().with(|k| {
                    k.vlans = vlans;
                    k.ip_options = extra;
                    k.ext_headers = extra;
                });
                assert_eq!(h.verdict(&packet), XDP_DROP, "{:?}", packet);
                // The transport fields are still read from the right place
                let other_port = packet.clone().with(|k| k.dport = 81);
                assert_eq!(h.verdict(&other_port), XDP_PASS, "{:?}", other_port);
                let with_ack = packet.with(|k| k.tcp_flags = SYN | ACK);
                assert_eq!(h.verdict(&with_ack), XDP_PASS, "{:?}", with_ack);
            }
        }
    }
}

/// A packet whose IPv6 header chain cannot be followed to the end must
/// still be judged by what is known about it, not let through unjudged.
#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn unwalkable_ipv6_header_chain_is_still_filtered() {
    let mut h = Harness::new();
    let long_chain = || tcp6().with(|k| k.ext_headers = 8);

    // Address, length, DSCP and flow label do not depend on the chain
    h.check(
        "destination 2001:db8:2::/48 then discard",
        &[
            (long_chain(), XDP_DROP),
            (tcp6().with(|k| k.ext_headers = 6), XDP_DROP),
        ],
    );
    h.check(
        "destination ::/0 flow-label =7 then discard",
        &[
            (long_chain().with(|k| k.flow = 7), XDP_DROP),
            (long_chain(), XDP_PASS),
        ],
    );
    h.check(
        "destination ::/0 dscp =46 then discard",
        &[(long_chain().with(|k| k.dscp = 46), XDP_DROP)],
    );

    // The upper-layer protocol and the transport fields are unknown, so
    // components on them do not match, whatever the bytes further in say
    h.check(
        "destination ::/0 next-header =tcp then discard",
        &[
            (long_chain(), XDP_PASS),
            (tcp6().with(|k| k.ext_headers = 6), XDP_DROP),
        ],
    );
    // 60 is the number of the extension header the walk stopped at
    h.check(
        "destination ::/0 next-header =60 then discard",
        &[(long_chain(), XDP_PASS)],
    );
    h.check(
        "destination ::/0 destination-port =80 then discard",
        &[
            (long_chain(), XDP_PASS),
            (tcp6().with(|k| k.ext_headers = 6), XDP_DROP),
        ],
    );
    h.check(
        "destination ::/0 tcp-flags syn then discard",
        &[(long_chain(), XDP_PASS)],
    );

    // One header that claims to be longer than the walk will follow
    // (hdrlen 255 is 2048 bytes): the same applies
    h.install_text(&["destination 2001:db8:2::/48 then discard"]);
    let mut huge = tcp6().with(|k| k.ext_headers = 1).build();
    huge[14 + 40 + 1] = 255;
    assert_eq!(h.run(&huge).verdict, XDP_DROP);
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn truncated_packets_never_fault() {
    let mut h = Harness::new();
    h.install_text(&[
        "destination 0.0.0.0/0 destination-port =80 tcp-flags syn then discard",
        "destination ::/0 destination-port =80 tcp-flags syn then discard",
        "destination 0.0.0.0/0 icmp-type =8 then discard",
    ]);

    let packets = [
        tcp4(),
        tcp4().with(|k| (k.vlans, k.ip_options) = (2, 3)),
        tcp4().with(|k| k.proto = ICMP),
        tcp6().with(|k| k.ext_headers = 3),
        tcp6().with(|k| k.frag = Frag::First),
    ];
    for packet in &packets {
        let bytes = packet.build();
        assert_eq!(h.run(&bytes).verdict, XDP_DROP, "{:?}", packet);
        // Every shorter frame the kernel accepts for a test run (14 bytes is
        // an Ethernet header) must be judged without error. A packet cut
        // short of the fields a rule needs cannot match it.
        for len in 14..bytes.len() {
            let verdict = h.run(&bytes[..len]).verdict;
            assert!(
                verdict == XDP_PASS || verdict == XDP_DROP,
                "len {} of {:?}: verdict {}",
                len,
                packet,
                verdict
            );
        }
    }
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn dscp_marking_rewrites_the_header() {
    let mut h = Harness::new();
    h.install_text(&[
        "destination 10.2.0.2/32 then mark 46",
        "destination 2001:db8:2::2/128 then mark 46",
    ]);

    // IPv4: TOS changes, ECN bits stay, and the checksum is still valid
    for (vlans, options, dscp_in) in [(0, 0, 0u8), (1, 2, 10), (2, 0, 63)] {
        let packet = tcp4().with(|k| (k.vlans, k.ip_options, k.dscp) = (vlans, options, dscp_in));
        let mut input = packet.build();
        let ip = 14 + vlans * 4;
        input[ip + 1] |= 0x01; // an ECN bit
        input[ip + 10] = 0;
        input[ip + 11] = 0;
        let header_len = 20 + options * 4;
        let checksum = ipv4_checksum(&input[ip..ip + header_len]);
        input[ip + 10..ip + 12].copy_from_slice(&checksum.to_be_bytes());

        let out = h.run(&input);
        assert_eq!(out.verdict, XDP_PASS);
        assert_eq!(out.packet[ip + 1], (46 << 2) | 0x01);
        assert_eq!(
            ipv4_checksum(&out.packet[ip..ip + header_len]),
            0,
            "checksum"
        );
        // Nothing else changed
        let mut expected = input.clone();
        expected[ip + 1] = out.packet[ip + 1];
        expected[ip + 10..ip + 12].copy_from_slice(&out.packet[ip + 10..ip + 12]);
        assert_eq!(out.packet, expected);
    }

    // IPv6: traffic class changes; version, ECN and flow label stay
    let packet = tcp6().with(|k| (k.dscp, k.flow) = (7, 0xabcde));
    let mut input = packet.build();
    input[15] |= 0x10; // an ECN bit (traffic class bit 0)
    let out = h.run(&input);
    assert_eq!(out.verdict, XDP_PASS);
    let word = u32::from_be_bytes([
        out.packet[14],
        out.packet[15],
        out.packet[16],
        out.packet[17],
    ]);
    assert_eq!(word >> 28, 6);
    assert_eq!((word >> 22) & 0x3f, 46);
    assert_eq!((word >> 20) & 0x3, 1);
    assert_eq!(word & 0xfffff, 0xabcde);
    assert_eq!(out.packet[18..], input[18..]);

    // A packet no rule matches is left alone
    let other = v4("10.1.0.2", "10.2.0.3").build();
    assert_eq!(h.run(&other).packet, other);
}

/// Extended communities for a packet-rate limit; the pipe syntax only has
/// the byte-rate form
fn packet_rate(rate: f32) -> Vec<u8> {
    let mut community = vec![0x80, 0x0c, 0, 0];
    community.extend_from_slice(&rate.to_be_bytes());
    community
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn rate_limits() {
    let mut h = Harness::new();
    let nlri = parse_command("announce flowspec destination 10.2.0.2/32")
        .unwrap()
        .flowspec;
    let limited = tcp4();
    let other = v4("10.1.0.2", "10.2.0.9");

    // 2 packets per second: the bucket holds 2
    let packets = Rule::compile(&nlri, &packet_rate(2.0)).unwrap();
    h.install(std::slice::from_ref(&packets));
    assert_eq!(h.verdict(&limited), XDP_PASS);
    assert_eq!(h.verdict(&limited), XDP_PASS);
    assert_eq!(h.verdict(&limited), XDP_DROP);
    assert_eq!(h.verdict(&limited), XDP_DROP);
    // Traffic the rule does not match is not limited
    assert_eq!(h.verdict(&other), XDP_PASS);

    let stats = h.stats(&packets).unwrap();
    assert_eq!((stats.matched_packets, stats.dropped_packets), (4, 2));

    // The bucket refills with time
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert_eq!(h.verdict(&limited), XDP_PASS);

    // Bytes: 1000 B/s with the minimum burst of one 1514-byte frame.
    // 500-byte packets: three fit, the fourth does not.
    let bytes = rule("destination 10.2.0.2/32 then rate-limit 1000");
    // Same NLRI, so the same rule id: its counters carry on from above
    let before = h.stats(&packets).unwrap();
    h.install(std::slice::from_ref(&bytes));
    let big = tcp4().with(|k| k.payload = 460);
    assert_eq!(big.ip_len(), 500);
    assert_eq!(
        [
            h.verdict(&big),
            h.verdict(&big),
            h.verdict(&big),
            h.verdict(&big)
        ],
        [XDP_PASS, XDP_PASS, XDP_PASS, XDP_DROP]
    );
    // Even a 20-byte packet does not fit in the 14 bytes that are left
    let tiny = tcp4().with(|k| (k.proto, k.payload) = (GRE, 0));
    assert_eq!(tiny.ip_len(), 20);
    assert_eq!(h.verdict(&tiny), XDP_DROP);
    let after = h.stats(&bytes).unwrap();
    assert_eq!(
        (
            after.matched_bytes - before.matched_bytes,
            after.dropped_bytes - before.dropped_bytes
        ),
        (2020, 520)
    );
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn rate_limiter_state_survives_unrelated_commits() {
    let mut h = Harness::new();
    let nlri = parse_command("announce flowspec destination 10.2.0.2/32")
        .unwrap()
        .flowspec;
    let limited = Rule::compile(&nlri, &packet_rate(2.0)).unwrap();
    let unrelated = rule("destination 10.9.9.9/32 then discard");

    h.install(std::slice::from_ref(&limited));
    assert_eq!(h.verdict(&tcp4()), XDP_PASS);
    assert_eq!(h.verdict(&tcp4()), XDP_PASS);
    assert_eq!(h.verdict(&tcp4()), XDP_DROP);

    // Adding another rule must not hand the limited flow a fresh bucket
    h.install(&[limited.clone(), unrelated]);
    assert_eq!(h.verdict(&tcp4()), XDP_DROP);

    // Changing the rate does
    let faster = Rule::compile(&nlri, &packet_rate(5.0)).unwrap();
    h.install(std::slice::from_ref(&faster));
    assert_eq!(h.verdict(&tcp4()), XDP_PASS);
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn sampled_rules_report_their_packets() {
    let mut h = Harness::sampling(100);
    let dropped = rule("destination 10.2.0.2/32 then discard sample");
    let accepted = rule("destination 2001:db8:2::/48 then sample");
    let silent = rule("destination 10.2.0.3/32 then discard");
    h.install(&[dropped.clone(), accepted.clone(), silent]);

    // The sample describes the packet, whatever the rule does with it
    assert_eq!(
        h.verdict(&tcp4().with(|k| k.tcp_flags = SYN | ACK)),
        XDP_DROP
    );
    assert_eq!(
        h.samples(),
        [(
            dropped.id,
            "10.1.0.2:40000 > 10.2.0.2:80 tcp flags SA len 72 dscp 0".to_string()
        )]
    );

    assert_eq!(
        h.verdict(&tcp6().with(|k| (k.proto, k.dscp) = (UDP, 46))),
        XDP_PASS
    );
    assert_eq!(h.verdict(&tcp6().with(|k| k.proto = ICMPV6)), XDP_PASS);
    assert_eq!(
        h.samples(),
        [
            (
                accepted.id,
                "[2001:db8:1::2]:40000 > [2001:db8:2::2]:80 udp len 80 dscp 46".to_string()
            ),
            (
                accepted.id,
                "2001:db8:1::2 > 2001:db8:2::2 icmpv6 type 128 code 0 len 80 dscp 0".to_string()
            ),
        ]
    );

    // A later fragment has no transport header to report
    let fragment = tcp4().with(|k| (k.proto, k.frag) = (UDP, Frag::Last));
    h.verdict(&fragment);
    let samples = h.samples();
    assert_eq!(samples.len(), 1);
    assert!(
        samples[0].1.starts_with("10.1.0.2 > 10.2.0.2 udp len ")
            && samples[0].1.ends_with(" fragment"),
        "{}",
        samples[0].1
    );

    // Rules without the S bit, and packets no rule matches, report nothing
    assert_eq!(h.verdict(&v4("10.1.0.2", "10.2.0.3")), XDP_DROP);
    assert_eq!(h.verdict(&v4("10.1.0.2", "10.2.0.4")), XDP_PASS);
    assert_eq!(h.samples(), []);
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn samples_are_capped_per_rule() {
    let mut h = Harness::sampling(3);
    let first = rule("destination 10.2.0.2/32 then discard sample");
    let second = rule("destination 10.2.0.3/32 then discard sample");
    h.install(&[first.clone(), second.clone()]);

    let count = |samples: &[(RuleId, String)], rule: &Rule| {
        samples.iter().filter(|(id, _)| *id == rule.id).count()
    };

    // Three a second each, however many packets there are; every packet
    // is still counted and dropped
    for _ in 0..50 {
        assert_eq!(h.verdict(&tcp4()), XDP_DROP);
    }
    assert_eq!(h.verdict(&v4("10.1.0.2", "10.2.0.3")), XDP_DROP);
    let samples = h.samples();
    assert_eq!((count(&samples, &first), count(&samples, &second)), (3, 1));
    assert_eq!(h.stats(&first).unwrap().matched_packets, 50);

    // The allowance comes back with time, and survives a commit
    h.install(&[second.clone(), first.clone()]);
    h.verdict(&tcp4());
    assert_eq!(h.samples(), []);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    for _ in 0..50 {
        h.verdict(&tcp4());
    }
    assert_eq!(count(&h.samples(), &first), 3);
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn sampling_follows_the_t_bit_and_the_configuration() {
    // A packet that goes through two sampled rules is reported by both,
    // in the order they were applied
    let mut h = Harness::sampling(100);
    let marked = rule("destination 10.2.0.0/24 then mark 10 sample continue");
    let dropped = rule("destination 10.2.0.2/32 destination-port =80 then discard sample");
    let unsampled = rule("destination 10.2.0.0/16 then mark 12 continue");
    h.install(&[unsampled, marked.clone(), dropped.clone()]);
    assert_eq!(h.verdict(&tcp4()), XDP_DROP);
    let rules: Vec<RuleId> = h.samples().into_iter().map(|(id, _)| id).collect();
    assert_eq!(rules, [marked.id, dropped.id]);
    // One that only the first matches is reported by the first alone
    assert_eq!(h.verdict(&tcp4().with(|k| k.dport = 443)), XDP_PASS);
    let rules: Vec<RuleId> = h.samples().into_iter().map(|(id, _)| id).collect();
    assert_eq!(rules, [marked.id]);
    assert_eq!(h.verdict(&v4("10.1.0.2", "10.3.0.2")), XDP_PASS);
    assert_eq!(h.samples(), []);

    // With sampling off, the S bit changes nothing
    let mut h = Harness::new();
    h.install(std::slice::from_ref(&dropped));
    assert_eq!(h.verdict(&tcp4()), XDP_DROP);
    assert_eq!(h.samples(), []);
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn counters() {
    let mut h = Harness::new();
    let drop = rule("destination 10.2.0.2/32 then discard");
    let accept = rule("destination 10.2.0.3/32");
    h.install(&[drop.clone(), accept.clone()]);

    let dropped = tcp4().with(|k| k.payload = 60); // 100 bytes of IP
    let accepted = v4("10.1.0.2", "10.2.0.3").with(|k| k.payload = 10); // 50 bytes
    for _ in 0..3 {
        h.verdict(&dropped);
    }
    for _ in 0..5 {
        h.verdict(&accepted);
    }
    h.verdict(&v4("10.1.0.2", "10.2.0.4")); // matches nothing

    let stats = h.stats(&drop).unwrap();
    assert_eq!(
        (
            stats.matched_packets,
            stats.matched_bytes,
            stats.dropped_packets,
            stats.dropped_bytes
        ),
        (3, 300, 3, 300)
    );
    let stats = h.stats(&accept).unwrap();
    assert_eq!(
        (
            stats.matched_packets,
            stats.matched_bytes,
            stats.dropped_packets,
            stats.dropped_bytes
        ),
        (5, 250, 0, 0)
    );

    // Counters follow the rule across commits, wherever it lands in the
    // ruleset, and go away with it
    let newcomer = rule("destination 10.2.0.9/32 then discard");
    h.install(&[newcomer.clone(), accept.clone()]);
    h.verdict(&accepted);
    assert_eq!(h.stats(&accept).unwrap().matched_packets, 6);
    assert_eq!(h.stats(&newcomer).unwrap().matched_packets, 0);
    assert!(h.stats(&drop).is_none());

    // A rule that returns starts from zero
    h.install(std::slice::from_ref(&drop));
    assert_eq!(h.stats(&drop).unwrap().matched_packets, 0);
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn commits_alternate_between_the_two_halves() {
    let mut h = Harness::new();
    let a = [rule("destination 10.2.0.2/32 then discard")];
    let b = [rule("destination 10.2.0.3/32 then discard")];
    let to_2 = v4("10.1.0.2", "10.2.0.2");
    let to_3 = v4("10.1.0.2", "10.2.0.3");

    // Each commit writes the half the previous one did not use, so stale
    // rules from two commits ago are always still in the map
    for round in 0..6 {
        let (rules, dropped, passed) = if round % 2 == 0 {
            (&a, &to_2, &to_3)
        } else {
            (&b, &to_3, &to_2)
        };
        h.install(rules);
        assert_eq!(h.verdict(dropped), XDP_DROP, "round {}", round);
        assert_eq!(h.verdict(passed), XDP_PASS, "round {}", round);
    }
    h.install(&[]);
    assert_eq!(h.verdict(&to_2), XDP_PASS);
    assert_eq!(h.verdict(&to_3), XDP_PASS);
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn full_ruleset() {
    let mut h = Harness::new();
    // MAX_RULES rules that do not match the probe, except the very last
    let mut rules: Vec<Rule> = (0..MAX_RULES - 1)
        .map(|i| {
            rule(&format!(
                "destination 172.16.{}.{}/32 then discard",
                i / 256,
                i % 256
            ))
        })
        .collect();
    rules.push(rule("destination 10.2.0.2/32 then discard"));
    h.install(&rules);

    assert_eq!(h.verdict(&tcp4()), XDP_DROP);
    assert_eq!(h.verdict(&v4("10.1.0.2", "10.2.0.3")), XDP_PASS);
    assert_eq!(h.verdict(&v4("10.1.0.2", "172.16.1.200")), XDP_DROP);

    rules.push(rule("destination 10.2.0.4/32 then discard"));
    assert!(h.backend.commit(&rules).is_err());
    // A refused commit leaves the installed ruleset in force
    assert_eq!(h.verdict(&tcp4()), XDP_DROP);
}

/// The T bit: a matching rule that has it does not end evaluation.
#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn non_terminal_rules_let_later_rules_apply() {
    let mut h = Harness::new();
    let target = v4("10.1.0.2", "10.2.0.2");
    let dscp_of = |packet: &[u8]| packet[15] >> 2;

    // A specific rule that marks and continues, then a broad discard.
    // Without the T bit the first rule would accept the packet.
    h.install_text(&[
        "destination 10.2.0.2/32 then mark 46 continue",
        "destination 10.2.0.0/24 then discard",
    ]);
    assert_eq!(h.verdict(&target), XDP_DROP);
    h.install_text(&[
        "destination 10.2.0.2/32 then mark 46",
        "destination 10.2.0.0/24 then discard",
    ]);
    assert_eq!(h.verdict(&target), XDP_PASS);

    // Continuing with nothing left to match is an accept, and the marking
    // of the rule that continued is applied
    h.install_text(&["destination 10.2.0.2/32 then mark 46 continue"]);
    let out = h.run(&target.build());
    assert_eq!((out.verdict, dscp_of(&out.packet)), (XDP_PASS, 46));

    // Actions add up: of two markings the later rule's wins, and a rule
    // that stops ends the chain
    let chain = [
        rule("destination 10.2.0.2/32 then mark 10 continue"),
        rule("destination 10.2.0.0/24 then mark 20 continue"),
        rule("destination 10.2.0.0/16 then accept"),
        rule("destination 10.0.0.0/8 then discard"),
    ];
    // (a fresh program: counters follow a rule's NLRI, and the first of
    // these has been installed above already)
    let mut h = Harness::new();
    h.install(&chain);
    let out = h.run(&target.build());
    assert_eq!((out.verdict, dscp_of(&out.packet)), (XDP_PASS, 20));
    // Every rule up to the one that stopped has counted the packet
    let matched: Vec<u64> = chain
        .iter()
        .map(|r| h.stats(r).unwrap().matched_packets)
        .collect();
    assert_eq!(matched, [1, 1, 1, 0]);
    // A packet outside the /16 skips to the discard
    assert_eq!(h.verdict(&v4("10.1.0.2", "10.9.0.1")), XDP_DROP);

    // A discard with the T bit is still a discard
    h.install_text(&[
        "destination 10.2.0.2/32 then discard continue",
        "destination 10.2.0.0/24 then accept",
    ]);
    assert_eq!(h.verdict(&target), XDP_DROP);

    // A rate limit that continues: under the limit the next rule decides,
    // over it the packet is dropped there and then
    let nlri = parse_command("announce flowspec destination 10.2.0.2/32")
        .unwrap()
        .flowspec;
    let mut limit_and_continue = packet_rate(2.0);
    limit_and_continue.extend_from_slice(&[0x80, 0x07, 0, 0, 0, 0, 0, 0x01]);
    let limited = Rule::compile(&nlri, &limit_and_continue).unwrap();
    let counted = rule("destination 10.2.0.0/24 then accept");
    let mut h = Harness::new();
    h.install(&[limited.clone(), counted.clone()]);
    assert_eq!(
        [h.verdict(&target), h.verdict(&target), h.verdict(&target)],
        [XDP_PASS, XDP_PASS, XDP_DROP]
    );
    assert_eq!(h.stats(&limited).unwrap().matched_packets, 3);
    assert_eq!(h.stats(&limited).unwrap().dropped_packets, 1);
    // The dropped packet never reached the second rule
    assert_eq!(h.stats(&counted).unwrap().matched_packets, 2);
}

/// The index must not change which rule wins: candidates found by prefix
/// and rules that have to be tried for every packet are merged in
/// evaluation order.
#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn index_keeps_evaluation_order() {
    let mut h = Harness::new();
    let target = v4("10.1.0.2", "10.2.0.2");
    let udp = target.clone().with(|k| k.proto = UDP);

    // A rule with no prefix placed before a prefix rule still goes first
    h.install_text(&["protocol =udp then discard", "destination 10.2.0.2/32"]);
    assert_eq!(h.verdict(&udp), XDP_DROP);
    assert_eq!(h.verdict(&target), XDP_PASS);
    // ...and after it when the order is reversed
    h.install_text(&["destination 10.2.0.2/32", "protocol =udp then discard"]);
    assert_eq!(h.verdict(&udp), XDP_PASS);
    // A packet outside the prefix only sees the rule without one
    assert_eq!(
        h.verdict(&v4("10.1.0.2", "10.9.9.9").with(|k| k.proto = UDP)),
        XDP_DROP
    );

    // Interleaved: prefix, no prefix, prefix, no prefix
    h.install_text(&[
        "destination 10.2.0.2/32 destination-port =1",
        "destination-port =2 then discard",
        "destination 10.2.0.0/16 destination-port [ =2 =3 ]",
        "destination-port =3 then discard",
        "destination 10.0.0.0/8 then discard",
    ]);
    let port = |d: u16| target.clone().with(|k| k.dport = d);
    assert_eq!(h.verdict(&port(1)), XDP_PASS); // rule 1
    assert_eq!(h.verdict(&port(2)), XDP_DROP); // rule 2 before rule 3
    assert_eq!(h.verdict(&port(3)), XDP_PASS); // rule 3 before rule 4
    assert_eq!(h.verdict(&port(4)), XDP_DROP); // rule 5
                                               // Outside 10.0.0.0/8 only the two rules without a prefix apply
    let elsewhere = |d: u16| v4("10.1.0.2", "192.168.5.9").with(|k| k.dport = d);
    assert_eq!(h.verdict(&elsewhere(2)), XDP_DROP);
    assert_eq!(h.verdict(&elsewhere(3)), XDP_DROP);
    assert_eq!(h.verdict(&elsewhere(4)), XDP_PASS);
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn index_handles_nested_prefixes() {
    let mut h = Harness::new();
    // Listed broadest first, the reverse of FlowSpec precedence, so each
    // packet is decided by the broadest rule that covers it
    h.install_text(&[
        "destination 10.0.0.0/8 destination-port =8 then discard",
        "destination 10.2.0.0/16 destination-port [ =8 =16 ]",
        "destination 10.2.0.0/24 destination-port =24 then discard",
        "destination 10.2.0.2/32 destination-port [ =24 =32 ]",
        "destination 10.2.0.2/32 then discard",
    ]);
    let to = |dst: &str, port: u16| v4("10.1.0.2", dst).with(|k| k.dport = port);

    // The /32 sees all five rules
    assert_eq!(h.verdict(&to("10.2.0.2", 8)), XDP_DROP);
    assert_eq!(h.verdict(&to("10.2.0.2", 16)), XDP_PASS);
    assert_eq!(h.verdict(&to("10.2.0.2", 24)), XDP_DROP);
    assert_eq!(h.verdict(&to("10.2.0.2", 32)), XDP_PASS);
    assert_eq!(h.verdict(&to("10.2.0.2", 99)), XDP_DROP);
    // A neighbour in the /24 sees the first three
    assert_eq!(h.verdict(&to("10.2.0.3", 8)), XDP_DROP);
    assert_eq!(h.verdict(&to("10.2.0.3", 24)), XDP_DROP);
    assert_eq!(h.verdict(&to("10.2.0.3", 32)), XDP_PASS);
    assert_eq!(h.verdict(&to("10.2.0.3", 99)), XDP_PASS);
    // In the /16 but not the /24: the first two
    assert_eq!(h.verdict(&to("10.2.9.9", 16)), XDP_PASS);
    assert_eq!(h.verdict(&to("10.2.9.9", 24)), XDP_PASS);
    // In the /8 only
    assert_eq!(h.verdict(&to("10.200.0.1", 8)), XDP_DROP);
    assert_eq!(h.verdict(&to("10.200.0.1", 16)), XDP_PASS);
    // Outside everything
    assert_eq!(h.verdict(&to("192.168.5.9", 8)), XDP_PASS);
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn index_by_source_and_both_families() {
    let mut h = Harness::new();
    // Only source prefixes: the index is keyed by source address
    h.install_text(&[
        "source 10.1.0.2/32 then discard",
        "source 10.1.0.0/24 destination-port =443",
        "source 10.1.0.0/16 then discard",
        "source 2001:db8:1::/48 then discard",
        "source 2001:db8:1::2/128 destination-port =80",
    ]);
    assert_eq!(h.verdict(&v4("10.1.0.2", "10.2.0.2")), XDP_DROP);
    assert_eq!(
        h.verdict(&v4("10.1.0.3", "10.2.0.2").with(|k| k.dport = 443)),
        XDP_PASS
    );
    assert_eq!(h.verdict(&v4("10.1.0.3", "10.2.0.2")), XDP_DROP);
    assert_eq!(
        h.verdict(&v4("10.1.9.9", "10.2.0.2").with(|k| k.dport = 443)),
        XDP_DROP
    );
    assert_eq!(h.verdict(&v4("10.3.0.1", "10.2.0.2")), XDP_PASS);
    // The same address bytes in the other family are a different key:
    // 2001:db8:1::/48 starts 0x20 0x01, and so does 32.1.13.184
    assert_eq!(h.verdict(&v4("32.1.13.184", "10.2.0.2")), XDP_PASS);
    assert_eq!(h.verdict(&v6("2001:db8:1::2", "2001:db8:2::2")), XDP_DROP);
    assert_eq!(h.verdict(&v6("2001:db8:1::3", "2001:db8:2::2")), XDP_DROP);
    assert_eq!(h.verdict(&v6("2001:db8:2::3", "2001:db8:2::2")), XDP_PASS);

    // An IPv6 prefix with an offset cannot be indexed and is tried for
    // every IPv6 packet, in order with the indexed ones
    h.install_text(&[
        "destination ::1234:5678:0:0/96/64 then discard",
        "destination 2001:db8:2::/48",
        "destination 2001:db8::/32 then discard",
    ]);
    assert_eq!(
        h.verdict(&v6("fd00::1", "2001:db8:2:0:1234:5678::1")),
        XDP_DROP
    );
    assert_eq!(h.verdict(&v6("fd00::1", "2001:db8:2::1")), XDP_PASS);
    assert_eq!(h.verdict(&v6("fd00::1", "2001:db8:3::1")), XDP_DROP);
    assert_eq!(h.verdict(&v6("fd00::1", "fd00::1234:5678:0:1")), XDP_DROP);
    assert_eq!(h.verdict(&v6("fd00::1", "fd00::2")), XDP_PASS);
}

/// The kernel checks every path through the program before loading it and
/// gives up after a million instructions (BPF_COMPLEXITY_LIMIT_INSNS). How
/// many it needs depends on the kernel version, so the program has to stay
/// well below the limit on the kernel the tests run on to load on others.
#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn verifier_headroom() {
    const LIMIT: u32 = 1_000_000;
    let mut h = Harness::new();
    let kernel_state = h.backend.kernel.as_mut().expect("program is loaded");
    let info = kernel_state
        .program()
        .unwrap()
        .info()
        .expect("program info");
    let checked = info
        .verified_instruction_count()
        .expect("the kernel reports the count (Linux 5.16+)");
    println!(
        "verifier_headroom: {} instructions checked, {:.0}% of the limit",
        checked,
        f64::from(checked) * 100.0 / f64::from(LIMIT)
    );
    assert!(
        checked < LIMIT / 4,
        "the program takes {} of the verifier's {} instructions; keep it under a quarter",
        checked,
        LIMIT
    );
}

/// Not a pass/fail test: prints what one packet costs against rulesets of
/// different shapes. With the prefix index the cost follows the number of
/// rules that could match the packet's address, not the size of the ruleset.
#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn scan_cost() {
    let mut h = Harness::new();
    // TCP 10.1.0.2:40000 -> 10.2.0.2:80
    let probe = tcp4().build();

    /// A name, and the text of rule `i` of a ruleset of that shape
    type Shape = (&'static str, fn(usize) -> String);
    let shapes: [Shape; 5] = [
        ("each rule a different destination /32", |i| {
            format!(
                "destination 172.16.{}.{}/32 destination-port =80 then discard",
                i / 256,
                i % 256
            )
        }),
        ("each rule a different source /32", |i| {
            format!(
                "source 172.16.{}.{}/32 destination-port =80 then discard",
                i / 256,
                i % 256
            )
        }),
        ("all rules on the packet's destination /32", |i| {
            format!(
                "destination 10.2.0.2/32 destination-port ={} then discard",
                1000 + i
            )
        }),
        ("all rules on the packet's /24, nested /32 last", |i| {
            if i == 0 {
                "destination 10.2.0.2/32 destination-port =1 then discard".to_string()
            } else {
                format!(
                    "destination 10.2.0.0/24 destination-port ={} then discard",
                    1000 + i
                )
            }
        }),
        ("no prefix at all (port rules)", |i| {
            format!("destination-port ={} then discard", 1000 + i)
        }),
    ];

    for (name, make) in shapes {
        println!("scan_cost: {}", name);
        for count in [1usize, 16, 64, 256, MAX_RULES] {
            let rules: Vec<Rule> = (0..count).map(|i| rule(&make(i))).collect();
            h.install(&rules);
            // A single short run right after a commit is dominated by
            // whatever the kernel is still doing with the old ruleset's
            // map entries, so warm up first and time a longer run
            let warm_up = std::time::Instant::now();
            while warm_up.elapsed() < std::time::Duration::from_millis(300) {
                h.backend.test_run(&probe, 50_000).unwrap();
            }
            let repeat = if count <= 16 { 2_000_000 } else { 200_000 };
            let outcome = h.backend.test_run(&probe, repeat).unwrap();
            assert_eq!(outcome.verdict, XDP_PASS);
            println!(
                "scan_cost:   {:>3} rules: {:>5} ns per packet",
                count,
                outcome.duration.as_nanos()
            );
        }
    }
}

// --- differential test --------------------------------------------------------

/// xorshift64*: deterministic, so a failure reproduces
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

// Small pools shared by rules and packets, so that matches are common
const V4_ADDRS: &[&str] = &[
    "10.1.0.1",
    "10.1.0.2",
    "10.1.200.7",
    "10.2.0.1",
    "192.168.5.9",
    "200.0.0.1",
];
const V6_ADDRS: &[&str] = &[
    "2001:db8::1",
    "2001:db8:1::5",
    "2001:db8:1:0:1234:5678::9",
    "fd00::9",
    "fd00::1234:5678:0:1",
];
const PORTS: &[u16] = &[22, 53, 80, 443, 1024, 8080, 40000];
const PROTOS: &[u8] = &[TCP, TCP, UDP, ICMP, ICMPV6, GRE];
const FLAG_SETS: &[u16] = &[0, SYN, SYN | ACK, ACK, FIN | ACK, RST, 0x100 | ACK];
const PAYLOADS: &[usize] = &[0, 8, 40, 60, 200, 560, 1100];
const FLOWS: &[u32] = &[0, 50, 12345, 0xfffff];

fn random_packet(rng: &mut Rng, v6: bool) -> Pkt {
    let mut p = if v6 {
        v6_pkt(rng.pick(V6_ADDRS), rng.pick(V6_ADDRS))
    } else {
        v4(rng.pick(V4_ADDRS), rng.pick(V4_ADDRS))
    };
    p.proto = rng.pick(PROTOS);
    p.sport = rng.pick(PORTS);
    p.dport = rng.pick(PORTS);
    p.tcp_flags = rng.pick(FLAG_SETS);
    p.icmp_type = rng.pick(&[0, 3, 8, 128]);
    p.icmp_code = rng.pick(&[0, 1, 3]);
    p.dscp = rng.pick(&[0, 10, 46]);
    p.flow = rng.pick(FLOWS);
    p.payload = rng.pick(PAYLOADS);
    p.frag = rng.pick(&[
        Frag::Whole,
        Frag::Whole,
        Frag::Whole,
        Frag::First,
        Frag::Middle,
        Frag::Last,
    ]);
    p.df = rng.chance(30);
    p.vlans = rng.pick(&[0, 0, 0, 1, 2]);
    p.ip_options = rng.pick(&[0, 0, 0, 1, 4]);
    p.ext_headers = rng.pick(&[0, 0, 0, 1, 3, 5, 6, 7]);
    // A fragment that carries no transport header needs some payload
    if !p.has_l4() && p.payload == 0 {
        p.payload = 8;
    }
    p
}

fn v6_pkt(src: &str, dst: &str) -> Pkt {
    v6(src, dst)
}

/// A random rule in the command syntax
fn random_rule_text(rng: &mut Rng, v6: bool) -> String {
    let mut fields: Vec<String> = Vec::new();

    for direction in ["destination", "source"] {
        if !rng.chance(35) {
            continue;
        }
        if v6 {
            let text = match rng.below(6) {
                0 => "::/0".to_string(),
                // Bits 64..96 only
                1 => "::1234:5678:0:0/96/64".to_string(),
                _ => format!(
                    "{}/{}",
                    rng.pick(V6_ADDRS),
                    rng.pick(&[16, 32, 48, 64, 96, 128])
                ),
            };
            fields.push(format!("{} {}", direction, text));
        } else {
            let len = rng.pick(&[0, 8, 16, 24, 32]);
            fields.push(format!("{} {}/{}", direction, rng.pick(V4_ADDRS), len));
        }
    }

    let numeric = |rng: &mut Rng, values: &[u32]| -> String {
        let a = rng.pick(values);
        let b = rng.pick(values);
        let (lo, hi) = (a.min(b), a.max(b));
        match rng.below(7) {
            0 => format!("={}", a),
            1 => format!("!={}", a),
            2 => format!(">={}&<={}", lo, hi),
            3 => format!("[ ={} ={} ]", a, b),
            4 => format!(">{}", a),
            5 => format!("<{}", a),
            _ => format!("[ <{} >{} ]", lo, hi),
        }
    };
    let ports: Vec<u32> = PORTS.iter().map(|p| *p as u32).collect();

    if rng.chance(35) {
        let name = if v6 { "next-header" } else { "protocol" };
        let protos: Vec<u32> = PROTOS.iter().map(|p| *p as u32).collect();
        fields.push(format!("{} {}", name, numeric(rng, &protos)));
    }
    if rng.chance(20) {
        fields.push(format!("port {}", numeric(rng, &ports)));
    }
    if rng.chance(25) {
        fields.push(format!("destination-port {}", numeric(rng, &ports)));
    }
    if rng.chance(20) {
        fields.push(format!("source-port {}", numeric(rng, &ports)));
    }
    if rng.chance(12) {
        fields.push(format!("icmp-type {}", numeric(rng, &[0, 3, 8, 128])));
    }
    if rng.chance(10) {
        fields.push(format!("icmp-code {}", numeric(rng, &[0, 1, 3])));
    }
    if rng.chance(25) {
        let expr = rng.pick(&[
            "syn",
            "=syn+ack",
            "=syn&!ack",
            "!fin",
            "[ rst fin ]",
            "!=syn+ack",
            "=0x100",
            "[ =syn&!ack =fin+ack ]",
        ]);
        fields.push(format!("tcp-flags {}", expr));
    }
    if rng.chance(25) {
        fields.push(format!(
            "packet-length {}",
            numeric(rng, &[40, 60, 100, 240, 600, 1140])
        ));
    }
    if rng.chance(15) {
        fields.push(format!("dscp {}", numeric(rng, &[0, 10, 46])));
    }
    if v6 && rng.chance(20) {
        fields.push(format!("flow-label {}", numeric(rng, FLOWS)));
    }
    if rng.chance(25) {
        let mut options = vec![
            "is-fragment",
            "first-fragment",
            "last-fragment",
            "not-a-fragment",
            "!is-fragment",
            "[ first-fragment is-fragment ]",
            "=is-fragment&!last-fragment",
            "!=first-fragment",
        ];
        if !v6 {
            options.extend([
                "dont-fragment",
                "!dont-fragment",
                "=dont-fragment&!is-fragment",
            ]);
        }
        fields.push(format!("fragment {}", rng.pick(&options)));
    }

    if fields.is_empty() {
        fields.push(if v6 {
            "destination ::/0".to_string()
        } else {
            "destination 0.0.0.0/0".to_string()
        });
    }
    // Mostly discard; some accept, some of those letting later rules run
    let action = match rng.below(10) {
        0..=5 => " then discard",
        6 | 7 => "",
        _ => " then continue",
    };
    format!("{}{}", fields.join(" "), action)
}

#[test]
#[ignore = "needs root: run with `make test-xdp`"]
fn random_rulesets_agree_with_the_reference() {
    const RULESETS: usize = 400;
    const PACKETS_PER_RULESET: usize = 60;

    let mut h = Harness::new();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut packets, mut drops, mut matched, mut skipped) = (0usize, 0usize, 0usize, 0usize);

    for _ in 0..RULESETS {
        // Rules of both families in one ruleset, as in real use
        let mut texts: Vec<String> = Vec::new();
        let mut rules: Vec<Rule> = Vec::new();
        // Mostly small rulesets, some large enough for long nested lists
        let size = if rng.chance(15) {
            10 + rng.below(40)
        } else {
            1 + rng.below(8)
        };
        for _ in 0..size {
            let family = rng_family(&mut rng);
            let text = random_rule_text(&mut rng, family);
            // A generated rule may be one that can never match, or one this
            // backend refuses (too many ranges); those are not installed
            match try_rule(&text) {
                Ok(rule) if h.backend.check(&rule).is_ok() => {
                    // The same NLRI twice would be one rule in the daemon
                    if rules.iter().all(|r| r.id != rule.id) {
                        texts.push(text);
                        rules.push(rule);
                    }
                }
                _ => skipped += 1,
            }
        }
        h.install(&rules);

        for _ in 0..PACKETS_PER_RULESET {
            let family = rng_family(&mut rng);
            let packet = random_packet(&mut rng, family);
            let expected = reference_verdict(&rules, &packet);
            let got = h.verdict(&packet);
            assert_eq!(
                got,
                expected,
                "kernel verdict {} but reference says {}\nrules, in order:\n  {}\npacket: {:?}",
                got,
                expected,
                texts.join("\n  "),
                packet
            );
            packets += 1;
            drops += (expected == XDP_DROP) as usize;
            matched += rules.iter().any(|r| reference_matches(&r.matches, &packet)) as usize;
        }
    }

    println!(
        "differential: {} packets against {} rulesets; {} matched a rule, {} dropped; {} generated rules not installable",
        packets, RULESETS, matched, drops, skipped
    );
    // The generator must actually exercise matching, not just the pass path
    assert!(
        matched * 5 > packets,
        "too few matches: {} of {}",
        matched,
        packets
    );
    assert!(
        drops * 10 > packets,
        "too few drops: {} of {}",
        drops,
        packets
    );
}

fn rng_family(rng: &mut Rng) -> bool {
    rng.chance(40)
}
