use std::process::Command;
use thiserror::Error;

use crate::rule::{
    AddrMatch, BitMatch, Family, RangeSet, Rule, Verdict, FRAG_DONT_FRAGMENT, FRAG_FIRST_FRAGMENT,
    FRAG_IS_FRAGMENT, FRAG_LAST_FRAGMENT,
};

use super::Backend;

const TABLE_NAME: &str = "flowspec";
const CHAIN_NAME: &str = "filter";

/// nft's `tcp flags` covers the low 8 flag bits (FIN..CWR)
const NFT_TCP_FLAGS_BITS: u16 = 0x00FF;

const PROTO_ICMP: u32 = 1;
const PROTO_TCP: u32 = 6;
const PROTO_UDP: u32 = 17;
const PROTO_ICMPV6: u32 = 58;

/// Upper bound on nft rules generated for one FlowSpec rule
const MAX_ALTERNATIVES: usize = 64;

#[derive(Debug, Error)]
pub enum NftError {
    #[error("nft command failed: {0}")]
    Command(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("not expressible in nftables: {0}")]
    Unsupported(String),
}

pub struct Nftables {
    initialized: bool,
}

impl Nftables {
    pub fn new() -> Self {
        Self { initialized: false }
    }

    /// Initialize the nftables table and chain
    pub fn init(&mut self) -> Result<(), NftError> {
        if self.initialized {
            return Ok(());
        }

        // Create table
        self.run_nft(&format!("add table inet {}", TABLE_NAME))?;

        // Create chain with priority before standard filter
        self.run_nft(&format!(
            "add chain inet {} {} {{ type filter hook forward priority -10; policy accept; }}",
            TABLE_NAME, CHAIN_NAME
        ))?;

        self.initialized = true;
        Ok(())
    }

    fn run_nft(&self, cmd: &str) -> Result<(), NftError> {
        let output = Command::new("nft").arg(cmd).output()?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(NftError::Command(format!("{}: {}", cmd, stderr)));
        }

        Ok(())
    }

    /// Generate the nft commands that install a rule (also used for dry-run)
    pub fn commands_for_rule(&self, rule: &Rule) -> Result<Vec<String>, NftError> {
        Ok(render(rule)?
            .into_iter()
            .map(|body| {
                format!(
                    "add rule inet {} {} {} comment \"{}\"",
                    TABLE_NAME, CHAIN_NAME, body, rule.id
                )
            })
            .collect())
    }

    /// Describe how a rule is removed (for dry-run mode)
    pub fn command_for_remove(&self, rule: &Rule) -> String {
        format!(
            "delete rule inet {} {} comment \"{}\"",
            TABLE_NAME, CHAIN_NAME, rule.id
        )
    }
}

impl Default for Nftables {
    fn default() -> Self {
        Self::new()
    }
}

impl Backend for Nftables {
    type Error = NftError;

    fn apply(&mut self, rule: &Rule) -> Result<(), Self::Error> {
        // Render first so an inexpressible rule installs nothing at all
        let commands = self.commands_for_rule(rule)?;
        self.init()?;

        for command in &commands {
            if let Err(e) = self.run_nft(command) {
                // Do not leave part of a rule behind
                let _ = self.remove(rule);
                return Err(e);
            }
        }
        Ok(())
    }

    fn remove(&mut self, rule: &Rule) -> Result<(), Self::Error> {
        // All nft rules of one FlowSpec rule carry its id as comment; find
        // their handles and delete each
        let output = Command::new("nft")
            .args(["-a", "list", "chain", "inet", TABLE_NAME, CHAIN_NAME])
            .output()?;

        if !output.status.success() {
            return Ok(()); // Chain doesn't exist, nothing to remove
        }

        let marker = format!("comment \"{}\"", rule.id);
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            if !line.contains(&marker) {
                continue;
            }
            if let Some(handle_pos) = line.find("# handle ") {
                let handle_str = &line[handle_pos + 9..];
                if let Some(handle) = handle_str.split_whitespace().next() {
                    self.run_nft(&format!(
                        "delete rule inet {} {} handle {}",
                        TABLE_NAME, CHAIN_NAME, handle
                    ))?;
                }
            }
        }

        Ok(())
    }

    fn clear(&mut self) -> Result<(), Self::Error> {
        // Delete the entire table (removes all rules)
        let _ = self.run_nft(&format!("delete table inet {}", TABLE_NAME));
        self.initialized = false;
        Ok(())
    }
}

/// Render a rule as nft rule bodies (match statements plus action).
///
/// nft ANDs the statements of one rule and has no OR across different
/// fields, so a FlowSpec rule with alternatives ("source or destination
/// port", "SYN or RST set") becomes several nft rules, one per alternative.
fn render(rule: &Rule) -> Result<Vec<String>, NftError> {
    let m = &rule.matches;
    let (l3, nfproto, icmp) = match m.family {
        Family::Ipv4 => ("ip", "ipv4", "icmp"),
        Family::Ipv6 => ("ip6", "ipv6", "icmpv6"),
    };

    // Statements shared by every alternative. The table is `inet`, so the
    // family is always pinned: a rule must never spill into the other one.
    let mut base = vec![format!("meta nfproto {}", nfproto)];
    if let Some(addr) = &m.dst {
        base.push(addr_expr(l3, "daddr", addr));
    }
    if let Some(addr) = &m.src {
        base.push(addr_expr(l3, "saddr", addr));
    }
    // Ports, TCP flags and ICMP fields each imply a transport protocol.
    // Fold them into the protocol component so nft gets one consistent
    // constraint instead of statements it rejects as conflicting.
    let icmp_proto = match m.family {
        Family::Ipv4 => PROTO_ICMP,
        Family::Ipv6 => PROTO_ICMPV6,
    };
    let has_icmp = m.icmp_type.is_some() || m.icmp_code.is_some();
    let mut l4proto = m.protocol.clone();
    let mut restrict = |allowed: &[u32]| {
        let allowed = RangeSet::of(allowed);
        l4proto = Some(match &l4proto {
            Some(current) => current.intersect(&allowed),
            None => allowed,
        });
    };
    if m.port.is_some() || m.dst_port.is_some() || m.src_port.is_some() {
        // Port components only match TCP and UDP; `th` alone would read the
        // first bytes of any transport header
        restrict(&[PROTO_TCP, PROTO_UDP]);
    }
    if m.tcp_flags.is_some() {
        restrict(&[PROTO_TCP]);
    }
    if has_icmp {
        restrict(&[icmp_proto]);
    }
    if let Some(set) = &l4proto {
        if set.is_empty() {
            return Err(NftError::Unsupported(
                "protocol, port, TCP flag and ICMP components exclude each other".to_string(),
            ));
        }
        // `icmp type` / `icmpv6 type` already pin the protocol
        if !has_icmp {
            base.push(format!("meta l4proto {}", set_expr(set)));
        }
    }
    if let Some(set) = &m.dst_port {
        base.push(format!("th dport {}", set_expr(set)));
    }
    if let Some(set) = &m.src_port {
        base.push(format!("th sport {}", set_expr(set)));
    }
    if let Some(set) = &m.icmp_type {
        base.push(format!("{} type {}", icmp, set_expr(set)));
    }
    if let Some(set) = &m.icmp_code {
        base.push(format!("{} code {}", icmp, set_expr(set)));
    }
    if let Some(set) = &m.packet_len {
        // `meta length` is the whole IP packet in both families
        base.push(format!("meta length {}", set_expr(set)));
    }
    if let Some(set) = &m.dscp {
        base.push(format!("{} dscp {}", l3, set_expr(set)));
    }
    if let Some(set) = &m.flow_label {
        base.push(format!("ip6 flowlabel {}", set_expr(set)));
    }

    // Each of these multiplies the number of nft rules
    let mut alternatives = vec![base.join(" ")];
    if let Some(set) = &m.port {
        let set = set_expr(set);
        alternatives = product(
            alternatives,
            vec![format!("th dport {}", set), format!("th sport {}", set)],
        )?;
    }
    if let Some(tests) = &m.tcp_flags {
        let options = tests.iter().map(tcp_flags_expr).collect::<Result<_, _>>()?;
        alternatives = product(alternatives, options)?;
    }
    if let Some(tests) = &m.fragment {
        let options = tests
            .iter()
            .map(|test| fragment_expr(m.family, test))
            .collect::<Result<_, _>>()?;
        alternatives = product(alternatives, options)?;
    }

    let mark = match rule.action.dscp {
        Some(dscp) => format!(" {} dscp set {}", l3, dscp),
        None => String::new(),
    };
    // The first counter counts matched packets; for rate limits the second
    // one, after `limit rate over`, counts what was dropped
    let action = match rule.action.verdict {
        Verdict::Accept => format!("counter{} accept", mark),
        Verdict::Drop => "counter drop".to_string(),
        Verdict::LimitBytes(rate) => format!(
            "counter{} limit rate over {} bytes/second counter drop",
            mark, rate
        ),
        Verdict::LimitPackets(rate) => {
            format!("counter{} limit rate over {}/second counter drop", mark, rate)
        }
    };

    let is_limit = matches!(
        rule.action.verdict,
        Verdict::LimitBytes(_) | Verdict::LimitPackets(_)
    );
    if is_limit && alternatives.len() > 1 {
        // Each nft rule would get its own limiter, multiplying the rate
        return Err(NftError::Unsupported(
            "rate limit on a rule that needs several nft rules".to_string(),
        ));
    }

    Ok(alternatives
        .into_iter()
        .map(|matches| format!("{} {}", matches, action))
        .collect())
}

/// Combine every existing alternative with every option
fn product(alternatives: Vec<String>, options: Vec<String>) -> Result<Vec<String>, NftError> {
    if alternatives.len() * options.len() > MAX_ALTERNATIVES {
        return Err(NftError::Unsupported(format!(
            "rule expands to more than {} nft rules",
            MAX_ALTERNATIVES
        )));
    }
    Ok(alternatives
        .iter()
        .flat_map(|alt| {
            options.iter().map(move |opt| match opt.is_empty() {
                true => alt.clone(),
                false => format!("{} {}", alt, opt),
            })
        })
        .collect())
}

fn addr_expr(l3: &str, field: &str, addr: &AddrMatch) -> String {
    match addr {
        AddrMatch::V4 { addr, len } => format!("{} {} {}/{}", l3, field, addr, len),
        AddrMatch::V6 { value, mask } => {
            let mask_bits = u128::from(*mask);
            let prefix_len = mask_bits.leading_ones();
            if mask_bits.count_ones() == prefix_len {
                format!("{} {} {}/{}", l3, field, value, prefix_len)
            } else {
                // Prefix with an offset: compare under an explicit mask
                format!("{} {} & {} == {}", l3, field, mask, value)
            }
        }
    }
}

/// A value, a range, or an anonymous set of both
fn set_expr(set: &RangeSet) -> String {
    let element = |&(lo, hi): &(u32, u32)| match lo == hi {
        true => lo.to_string(),
        false => format!("{}-{}", lo, hi),
    };
    match set.ranges() {
        [single] => element(single),
        ranges => format!(
            "{{ {} }}",
            ranges.iter().map(element).collect::<Vec<_>>().join(", ")
        ),
    }
}

fn tcp_flags_expr(test: &BitMatch) -> Result<String, NftError> {
    if test.mask & !NFT_TCP_FLAGS_BITS != 0 {
        return Err(NftError::Unsupported(
            "TCP flag bits beyond the low 8".to_string(),
        ));
    }
    if test.mask == 0 {
        // No flag constraint left; the caller already restricts to TCP
        return Ok(String::new());
    }
    Ok(format!(
        "tcp flags & 0x{:02x} == 0x{:02x}",
        test.mask, test.value
    ))
}

/// Fragment bits are derived state, not header bits, so each one maps to its
/// own test on the fragment offset / more-fragments fields
fn fragment_expr(family: Family, test: &BitMatch) -> Result<String, NftError> {
    let mut statements: Vec<&str> = Vec::new();

    for bit in [
        FRAG_DONT_FRAGMENT,
        FRAG_IS_FRAGMENT,
        FRAG_FIRST_FRAGMENT,
        FRAG_LAST_FRAGMENT,
    ] {
        if test.mask & bit == 0 {
            continue;
        }
        let set = test.value & bit != 0;
        let statement = match (family, bit, set) {
            // IPv4: frag-off is flags (DF 0x4000, MF 0x2000) + 13-bit offset
            (Family::Ipv4, FRAG_DONT_FRAGMENT, true) => "ip frag-off & 0x4000 != 0",
            (Family::Ipv4, FRAG_DONT_FRAGMENT, false) => "ip frag-off & 0x4000 == 0",
            (Family::Ipv4, FRAG_IS_FRAGMENT, true) => "ip frag-off & 0x1fff != 0",
            (Family::Ipv4, FRAG_IS_FRAGMENT, false) => "ip frag-off & 0x1fff == 0",
            (Family::Ipv4, FRAG_FIRST_FRAGMENT, true) => "ip frag-off & 0x3fff == 0x2000",
            (Family::Ipv4, FRAG_FIRST_FRAGMENT, false) => "ip frag-off & 0x3fff != 0x2000",
            (Family::Ipv4, FRAG_LAST_FRAGMENT, true) => {
                "ip frag-off & 0x1fff != 0 ip frag-off & 0x2000 == 0"
            }
            // IPv6: fields of the fragment extension header, which is only
            // present on fragments
            (Family::Ipv6, FRAG_IS_FRAGMENT, true) => "frag frag-off != 0",
            (Family::Ipv6, FRAG_FIRST_FRAGMENT, true) => "frag frag-off 0 frag more-fragments 1",
            (Family::Ipv6, FRAG_LAST_FRAGMENT, true) => {
                "frag frag-off != 0 frag more-fragments 0"
            }
            // "Not a last fragment" (IPv4) and every negated IPv6 test are
            // an OR of two conditions, which one nft rule cannot express
            _ => {
                return Err(NftError::Unsupported(format!(
                    "fragment test for bit 0x{:02x} {}",
                    bit,
                    if set { "set" } else { "clear" }
                )))
            }
        };
        statements.push(statement);
    }

    Ok(statements.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::flowspec::FlowSpecNlri;
    use crate::bgp::Afi;

    const DISCARD: [u8; 8] = [0x80, 0x06, 0, 0, 0, 0, 0, 0];

    fn rate_bytes(rate: f32) -> Vec<u8> {
        let mut c = vec![0x80, 0x06, 0, 0];
        c.extend_from_slice(&rate.to_be_bytes());
        c
    }

    /// Compile wire-format NLRI components and render them
    fn nft(afi: Afi, components: &[u8], communities: &[u8]) -> Result<Vec<String>, NftError> {
        let mut nlri = vec![components.len() as u8];
        nlri.extend_from_slice(components);
        let (nlri, _) = FlowSpecNlri::parse(&nlri, afi).unwrap();
        render(&Rule::compile(&nlri, communities).unwrap())
    }

    fn nft4(components: &[u8], communities: &[u8]) -> Vec<String> {
        nft(Afi::Ipv4, components, communities).unwrap()
    }

    fn nft6(components: &[u8], communities: &[u8]) -> Vec<String> {
        nft(Afi::Ipv6, components, communities).unwrap()
    }

    #[test]
    fn test_destination_port_drop() {
        assert_eq!(
            nft4(&[0x05, 0x81, 0x50], &DISCARD),
            ["meta nfproto ipv4 meta l4proto { 6, 17 } th dport 80 counter drop"]
        );
    }

    #[test]
    fn test_prefix_and_no_action_accepts() {
        // dest 192.168.1.0/24, no action community: default is accept
        assert_eq!(
            nft4(&[0x01, 0x18, 0xC0, 0xA8, 0x01], &[]),
            ["meta nfproto ipv4 ip daddr 192.168.1.0/24 counter accept"]
        );
    }

    #[test]
    fn test_port_range_uses_and_bit() {
        // dport >=1024 AND <=65535
        assert_eq!(
            nft4(&[0x05, 0x13, 0x04, 0x00, 0xd5, 0xff, 0xff], &DISCARD),
            ["meta nfproto ipv4 meta l4proto { 6, 17 } th dport 1024-65535 counter drop"]
        );
    }

    #[test]
    fn test_protocol_not_equal_is_kept() {
        // dest 10.0.0.0/24, protocol != 6
        assert_eq!(
            nft4(&[0x01, 0x18, 0x0a, 0x00, 0x00, 0x03, 0x86, 0x06], &DISCARD),
            ["meta nfproto ipv4 ip daddr 10.0.0.0/24 meta l4proto { 0-5, 7-255 } counter drop"]
        );
    }

    #[test]
    fn test_any_port_expands_to_two_rules() {
        // port =53: destination OR source
        assert_eq!(
            nft4(&[0x04, 0x81, 0x35], &DISCARD),
            [
                "meta nfproto ipv4 meta l4proto { 6, 17 } th dport 53 counter drop",
                "meta nfproto ipv4 meta l4proto { 6, 17 } th sport 53 counter drop",
            ]
        );
    }

    #[test]
    fn test_tcp_flags() {
        // match bit: SYN and ACK both set
        assert_eq!(
            nft4(&[0x09, 0x81, 0x12], &DISCARD),
            ["meta nfproto ipv4 meta l4proto 6 tcp flags & 0x12 == 0x12 counter drop"]
        );
        // SYN set AND ACK clear
        assert_eq!(
            nft4(&[0x09, 0x01, 0x02, 0xc2, 0x10], &DISCARD),
            ["meta nfproto ipv4 meta l4proto 6 tcp flags & 0x12 == 0x02 counter drop"]
        );
        // no match bit: SYN or RST set -> one rule each
        assert_eq!(nft4(&[0x09, 0x80, 0x06], &DISCARD).len(), 2);
    }

    #[test]
    fn test_protocol_constraints_are_merged() {
        // protocol =6 with a port: one l4proto statement, not two
        assert_eq!(
            nft4(&[0x03, 0x81, 0x06, 0x05, 0x81, 0x50], &DISCARD),
            ["meta nfproto ipv4 meta l4proto 6 th dport 80 counter drop"]
        );
        // port with TCP flags: TCP only (nft rejects "{ tcp, udp }" here)
        assert_eq!(
            nft4(&[0x05, 0x81, 0x50, 0x09, 0x81, 0x02], &DISCARD),
            ["meta nfproto ipv4 meta l4proto 6 th dport 80 tcp flags & 0x02 == 0x02 counter drop"]
        );
        // protocol =17 with TCP flags, or =6 with an ICMP type, never matches
        assert!(nft(Afi::Ipv4, &[0x03, 0x81, 0x11, 0x09, 0x81, 0x02], &DISCARD).is_err());
        assert!(nft(Afi::Ipv4, &[0x03, 0x81, 0x06, 0x07, 0x81, 0x08], &DISCARD).is_err());
        // ICMP type alone needs no l4proto statement
        assert_eq!(
            nft4(&[0x07, 0x81, 0x08], &DISCARD),
            ["meta nfproto ipv4 icmp type 8 counter drop"]
        );
    }

    #[test]
    fn test_fragment_v4() {
        // is-fragment
        assert_eq!(
            nft4(&[0x0c, 0x81, 0x02], &DISCARD),
            ["meta nfproto ipv4 ip frag-off & 0x1fff != 0 counter drop"]
        );
        // first-fragment and last-fragment are no longer ignored
        assert_eq!(
            nft4(&[0x0c, 0x81, 0x04], &DISCARD),
            ["meta nfproto ipv4 ip frag-off & 0x3fff == 0x2000 counter drop"]
        );
        assert_eq!(
            nft4(&[0x0c, 0x81, 0x08], &DISCARD),
            ["meta nfproto ipv4 ip frag-off & 0x1fff != 0 ip frag-off & 0x2000 == 0 counter drop"]
        );
        // not last-fragment cannot be expressed: refuse rather than broaden
        assert!(matches!(
            nft(Afi::Ipv4, &[0x0c, 0x82, 0x08], &DISCARD),
            Err(NftError::Unsupported(_))
        ));
    }

    #[test]
    fn test_rate_limit_and_mark() {
        assert_eq!(
            nft4(&[0x01, 0x20, 10, 0, 0, 1], &rate_bytes(1000.0)),
            ["meta nfproto ipv4 ip daddr 10.0.0.1/32 counter limit rate over 1000 bytes/second counter drop"]
        );
        // A rate below 1 byte/s is not rounded down to the invalid "over 0"
        assert!(nft4(&[0x01, 0x20, 10, 0, 0, 1], &rate_bytes(0.5))[0]
            .contains("limit rate over 1 bytes/second"));

        let mark = [0x80, 0x09, 0, 0, 0, 0, 0, 46];
        assert_eq!(
            nft4(&[0x01, 0x20, 10, 0, 0, 1], &mark),
            ["meta nfproto ipv4 ip daddr 10.0.0.1/32 counter ip dscp set 46 accept"]
        );
    }

    #[test]
    fn test_packet_rate_limit() {
        let mut c = vec![0x80, 0x0c, 0, 0];
        c.extend_from_slice(&50.0f32.to_be_bytes());
        assert!(nft4(&[0x03, 0x81, 0x11], &c)[0].ends_with("limit rate over 50/second counter drop"));
    }

    #[test]
    fn test_rate_limit_with_alternatives_is_refused() {
        assert!(matches!(
            nft(Afi::Ipv4, &[0x04, 0x81, 0x35], &rate_bytes(1000.0)),
            Err(NftError::Unsupported(_))
        ));
    }

    #[test]
    fn test_ipv6_rule() {
        // dest 2001:db8::/32, next-header =58, icmp-type =128
        assert_eq!(
            nft6(
                &[0x01, 0x20, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x03, 0x81, 0x3a, 0x07, 0x81, 0x80],
                &DISCARD
            ),
            ["meta nfproto ipv6 ip6 daddr 2001:db8::/32 icmpv6 type 128 counter drop"]
        );
    }

    #[test]
    fn test_ipv6_prefix_offset_flow_label_and_mark() {
        // source bits 64..104, flow-label =0x12345, mark dscp 10
        let mark = [0x80, 0x09, 0, 0, 0, 0, 0, 10];
        assert_eq!(
            nft6(
                &[
                    0x02, 0x68, 0x40, 0x12, 0x34, 0x56, 0x78, 0x9a, 0x0d, 0xa1, 0x00, 0x01, 0x23,
                    0x45
                ],
                &mark
            ),
            ["meta nfproto ipv6 ip6 saddr & ::ffff:ffff:ff00:0 == ::1234:5678:9a00:0 ip6 flowlabel 74565 counter ip6 dscp set 10 accept"]
        );
    }

    #[test]
    fn test_ipv6_fragment() {
        assert_eq!(
            nft6(&[0x0c, 0x81, 0x04], &DISCARD),
            ["meta nfproto ipv6 frag frag-off 0 frag more-fragments 1 counter drop"]
        );
        // "not a fragment" would need "no fragment header OR offset 0"
        assert!(matches!(
            nft(Afi::Ipv6, &[0x0c, 0x82, 0x02], &DISCARD),
            Err(NftError::Unsupported(_))
        ));
    }

    #[test]
    fn test_commands_carry_rule_id() {
        let (nlri, _) = FlowSpecNlri::parse(&[0x03, 0x04, 0x81, 0x35], Afi::Ipv4).unwrap();
        let rule = Rule::compile(&nlri, &DISCARD).unwrap();
        let backend = Nftables::new();
        let commands = backend.commands_for_rule(&rule).unwrap();
        // Both alternatives share the id, so removal finds them all
        assert_eq!(commands.len(), 2);
        for command in &commands {
            assert!(command.starts_with("add rule inet flowspec filter "));
            assert!(command.ends_with(&format!("comment \"{}\"", rule.id)));
        }
        assert!(backend.command_for_remove(&rule).contains(&rule.id.to_string()));
    }
}
