//! Traffic sampling: the S bit of the traffic-action community (RFC 8955
//! Section 7.3, "enables traffic sampling and logging for this Flow
//! Specification").
//!
//! A rule with the bit set has a sample of the packets it matches reported
//! in the daemon's log, one line per packet with the rule id and the header
//! fields FlowSpec can match on. The data plane caps the samples of each
//! rule at a configured number per second, so a rule that matches an attack
//! cannot flood the log. The backends deliver the samples; this module is
//! what they have in common.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use log::info;

/// Log target of the sample lines, for filtering them in or out
pub const LOG_TARGET: &str = "flowspecd::sample";

/// How sampling is configured. Backends given none ignore the S bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sampling {
    /// Most samples per second reported for one rule
    pub rate: u32,
    /// NFLOG group the nftables backend receives its samples on
    pub nflog_group: u16,
}

const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMPV6: u8 = 58;

const NEXTHDR_HOP: u8 = 0;
const NEXTHDR_ROUTING: u8 = 43;
const NEXTHDR_FRAGMENT: u8 = 44;
const NEXTHDR_AUTH: u8 = 51;
const NEXTHDR_DEST: u8 = 60;

/// Names of the TCP flag bits, lowest first
const TCP_FLAG_NAMES: [&str; 8] = ["F", "S", "R", "P", "A", "U", "E", "C"];

/// The header fields of one sampled packet
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sample {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// IPv4 protocol or IPv6 upper-layer protocol; `None` if the IPv6
    /// extension headers could not be followed to it
    pub protocol: Option<u8>,
    /// Source and destination port
    pub ports: Option<(u16, u16)>,
    pub tcp_flags: Option<u16>,
    /// ICMP type and code
    pub icmp: Option<(u8, u8)>,
    /// Length of the IP packet
    pub len: u32,
    pub dscp: u8,
    /// The packet is a fragment
    pub fragment: bool,
}

impl Sample {
    /// Read a sample from an IP packet, which may be cut short after its
    /// headers. `None` if it is not an IP packet.
    pub fn from_ip_packet(packet: &[u8]) -> Option<Self> {
        match packet.first()? >> 4 {
            4 => Self::from_ipv4(packet),
            6 => Self::from_ipv6(packet),
            _ => None,
        }
    }

    fn from_ipv4(packet: &[u8]) -> Option<Self> {
        let header = packet.get(..20)?;
        let header_len = usize::from(header[0] & 0x0f) * 4;
        if header_len < 20 {
            return None;
        }
        let fragment_field = u16::from_be_bytes([header[6], header[7]]);
        let offset = fragment_field & 0x1fff;
        let more_fragments = fragment_field & 0x2000 != 0;

        let mut sample = Self {
            src: Ipv4Addr::new(header[12], header[13], header[14], header[15]).into(),
            dst: Ipv4Addr::new(header[16], header[17], header[18], header[19]).into(),
            protocol: Some(header[9]),
            ports: None,
            tcp_flags: None,
            icmp: None,
            len: u16::from_be_bytes([header[2], header[3]]).into(),
            dscp: header[1] >> 2,
            fragment: offset != 0 || more_fragments,
        };
        // Only a first fragment carries the transport header
        if offset == 0 {
            sample.read_transport(packet.get(header_len..).unwrap_or(&[]), PROTO_ICMP);
        }
        Some(sample)
    }

    fn from_ipv6(packet: &[u8]) -> Option<Self> {
        let header = packet.get(..40)?;
        let word = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let address = |at: usize| {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&header[at..at + 16]);
            IpAddr::from(Ipv6Addr::from(octets))
        };

        let mut sample = Self {
            src: address(8),
            dst: address(24),
            protocol: None,
            ports: None,
            tcp_flags: None,
            icmp: None,
            len: u32::from(u16::from_be_bytes([header[4], header[5]])) + 40,
            dscp: ((word >> 22) & 0x3f) as u8,
            fragment: false,
        };

        // Walk the extension headers to the upper-layer protocol
        let mut next = header[6];
        let mut at = 40;
        let mut later_fragment = false;
        loop {
            match next {
                NEXTHDR_FRAGMENT => {
                    let Some(h) = packet.get(at..at + 8) else {
                        return Some(sample);
                    };
                    sample.fragment = true;
                    later_fragment = u16::from_be_bytes([h[2], h[3]]) >> 3 != 0;
                    next = h[0];
                    at += 8;
                    if later_fragment {
                        break;
                    }
                }
                NEXTHDR_HOP | NEXTHDR_ROUTING | NEXTHDR_DEST | NEXTHDR_AUTH => {
                    let Some(h) = packet.get(at..at + 2) else {
                        return Some(sample);
                    };
                    // AH counts 4-octet units, the others 8-octet
                    at += if next == NEXTHDR_AUTH {
                        (usize::from(h[1]) + 2) * 4
                    } else {
                        (usize::from(h[1]) + 1) * 8
                    };
                    next = h[0];
                }
                _ => break,
            }
        }

        sample.protocol = Some(next);
        if !later_fragment {
            sample.read_transport(packet.get(at..).unwrap_or(&[]), PROTO_ICMPV6);
        }
        Some(sample)
    }

    /// Fill in the transport fields from what follows the IP headers
    fn read_transport(&mut self, transport: &[u8], icmp_protocol: u8) {
        match self.protocol {
            Some(PROTO_TCP | PROTO_UDP) => {
                if let Some(p) = transport.get(..4) {
                    self.ports = Some((
                        u16::from_be_bytes([p[0], p[1]]),
                        u16::from_be_bytes([p[2], p[3]]),
                    ));
                }
                if self.protocol == Some(PROTO_TCP) {
                    if let Some(f) = transport.get(12..14) {
                        self.tcp_flags = Some(u16::from_be_bytes([f[0], f[1]]) & 0x0fff);
                    }
                }
            }
            Some(protocol) if protocol == icmp_protocol => {
                if let Some(h) = transport.get(..2) {
                    self.icmp = Some((h[0], h[1]));
                }
            }
            _ => {}
        }
    }
}

/// `10.0.0.1:1234 > 10.0.0.2:80 tcp flags S len 60 dscp 0`
impl fmt::Display for Sample {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let endpoint = |addr: IpAddr, port: Option<u16>| match (addr, port) {
            (addr, None) => addr.to_string(),
            (IpAddr::V4(addr), Some(port)) => format!("{}:{}", addr, port),
            (IpAddr::V6(addr), Some(port)) => format!("[{}]:{}", addr, port),
        };
        write!(
            f,
            "{} > {}",
            endpoint(self.src, self.ports.map(|p| p.0)),
            endpoint(self.dst, self.ports.map(|p| p.1))
        )?;

        match self.protocol {
            Some(PROTO_TCP) => write!(f, " tcp")?,
            Some(PROTO_UDP) => write!(f, " udp")?,
            Some(PROTO_ICMP) => write!(f, " icmp")?,
            Some(PROTO_ICMPV6) => write!(f, " icmpv6")?,
            Some(other) => write!(f, " protocol {}", other)?,
            None => write!(f, " protocol unknown")?,
        }
        if let Some(flags) = self.tcp_flags {
            let names: String = TCP_FLAG_NAMES
                .iter()
                .enumerate()
                .filter(|(bit, _)| flags & (1 << bit) != 0)
                .map(|(_, name)| *name)
                .collect();
            write!(
                f,
                " flags {}",
                if names.is_empty() { "none" } else { &names }
            )?;
        }
        if let Some((icmp_type, code)) = self.icmp {
            write!(f, " type {} code {}", icmp_type, code)?;
        }
        write!(f, " len {} dscp {}", self.len, self.dscp)?;
        if self.fragment {
            write!(f, " fragment")?;
        }
        Ok(())
    }
}

/// Report one sampled packet of the rule `rule` (its id, `fs_<16 hex>`)
pub fn report(rule: &str, sample: &Sample) {
    info!(target: LOG_TARGET, "sample {}: {}", rule, sample);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An IPv4 header followed by `payload`
    fn ipv4(protocol: u8, fragment_field: u16, tos: u8, payload: &[u8]) -> Vec<u8> {
        let total = (20 + payload.len()) as u16;
        let mut packet = vec![0x45, tos];
        packet.extend_from_slice(&total.to_be_bytes());
        packet.extend_from_slice(&[0, 0]);
        packet.extend_from_slice(&fragment_field.to_be_bytes());
        packet.extend_from_slice(&[64, protocol, 0, 0]);
        packet.extend_from_slice(&[192, 0, 2, 1]);
        packet.extend_from_slice(&[198, 51, 100, 7]);
        packet.extend_from_slice(payload);
        packet
    }

    /// An IPv6 header with next header `next`, followed by `payload`
    fn ipv6(next: u8, payload: &[u8]) -> Vec<u8> {
        // Traffic class 0xb8 is DSCP 46
        let mut packet = vec![0x6b, 0x80, 0, 0];
        packet.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        packet.extend_from_slice(&[next, 64]);
        packet.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        packet.extend_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        packet.extend_from_slice(payload);
        packet
    }

    fn tcp(source: u16, destination: u16, flags: u8) -> Vec<u8> {
        let mut segment = Vec::new();
        segment.extend_from_slice(&source.to_be_bytes());
        segment.extend_from_slice(&destination.to_be_bytes());
        segment.extend_from_slice(&[0; 8]);
        segment.extend_from_slice(&[0x50, flags, 0, 0, 0, 0, 0, 0]);
        segment
    }

    fn line(packet: &[u8]) -> String {
        Sample::from_ip_packet(packet).unwrap().to_string()
    }

    #[test]
    fn test_ipv4_tcp() {
        let packet = ipv4(6, 0x4000, 0, &tcp(40000, 443, 0x12));
        assert_eq!(
            line(&packet),
            "192.0.2.1:40000 > 198.51.100.7:443 tcp flags SA len 40 dscp 0"
        );
        assert_eq!(
            line(&ipv4(6, 0, 0, &tcp(1, 2, 0))),
            "192.0.2.1:1 > 198.51.100.7:2 tcp flags none len 40 dscp 0"
        );
    }

    #[test]
    fn test_ipv4_udp_and_icmp() {
        let udp = [0x00, 0x35, 0x30, 0x39, 0, 8, 0, 0];
        assert_eq!(
            line(&ipv4(17, 0, 46 << 2, &udp)),
            "192.0.2.1:53 > 198.51.100.7:12345 udp len 28 dscp 46"
        );
        assert_eq!(
            line(&ipv4(1, 0, 0, &[8, 0, 0, 0])),
            "192.0.2.1 > 198.51.100.7 icmp type 8 code 0 len 24 dscp 0"
        );
        assert_eq!(
            line(&ipv4(47, 0, 0, &[])),
            "192.0.2.1 > 198.51.100.7 protocol 47 len 20 dscp 0"
        );
    }

    #[test]
    fn test_ipv4_fragments() {
        // A first fragment has the ports, a later one does not
        let first = ipv4(17, 0x2000, 0, &[0, 53, 0, 53, 0, 8, 0, 0]);
        assert_eq!(
            line(&first),
            "192.0.2.1:53 > 198.51.100.7:53 udp len 28 dscp 0 fragment"
        );
        let later = ipv4(17, 0x00b9, 0, &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(
            line(&later),
            "192.0.2.1 > 198.51.100.7 udp len 28 dscp 0 fragment"
        );
    }

    #[test]
    fn test_truncated_capture() {
        // The length is the packet's, not the capture's
        let mut packet = ipv4(6, 0, 0, &tcp(40000, 80, 0x02));
        packet[2..4].copy_from_slice(&1500u16.to_be_bytes());
        assert_eq!(
            line(&packet),
            "192.0.2.1:40000 > 198.51.100.7:80 tcp flags S len 1500 dscp 0"
        );
        // Cut inside the TCP header: ports but no flags
        assert_eq!(
            line(&packet[..26]),
            "192.0.2.1:40000 > 198.51.100.7:80 tcp len 1500 dscp 0"
        );
        assert_eq!(Sample::from_ip_packet(&packet[..19]), None);
        assert_eq!(Sample::from_ip_packet(&[]), None);
        assert_eq!(Sample::from_ip_packet(&[0x00; 40]), None);
    }

    #[test]
    fn test_ipv6() {
        assert_eq!(
            line(&ipv6(6, &tcp(40000, 443, 0x02))),
            "[2001:db8::1]:40000 > [2001:db8::2]:443 tcp flags S len 60 dscp 46"
        );
        assert_eq!(
            line(&ipv6(58, &[128, 0, 0, 0])),
            "2001:db8::1 > 2001:db8::2 icmpv6 type 128 code 0 len 44 dscp 46"
        );
    }

    #[test]
    fn test_ipv6_extension_headers() {
        // Hop-by-hop (8 octets), then a first fragment, then UDP
        let mut payload = vec![44, 0, 0, 0, 0, 0, 0, 0];
        payload.extend_from_slice(&[17, 0, 0x00, 0x01, 0, 0, 0, 1]);
        payload.extend_from_slice(&[0, 53, 0x30, 0x39, 0, 8, 0, 0]);
        assert_eq!(
            line(&ipv6(0, &payload)),
            "[2001:db8::1]:53 > [2001:db8::2]:12345 udp len 64 dscp 46 fragment"
        );

        // A later fragment: the protocol is known, the ports are not there
        let later = [17, 0, 0x05, 0xa8, 0, 0, 0, 1, 9, 9, 9, 9];
        assert_eq!(
            line(&ipv6(44, &later)),
            "2001:db8::1 > 2001:db8::2 udp len 52 dscp 46 fragment"
        );

        // A header chain that runs past the capture
        assert_eq!(
            line(&ipv6(0, &[60, 20, 0, 0, 0, 0, 0, 0])),
            "2001:db8::1 > 2001:db8::2 protocol unknown len 48 dscp 46"
        );
    }
}
