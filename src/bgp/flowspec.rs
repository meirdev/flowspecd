use std::cmp::Ordering;

use deku::prelude::*;

use super::update_builder::encode_component;
use super::{Afi, Prefix, IPV6_MAX_PREFIX_LEN};

/// FlowSpec component types (RFC 8955 Section 4, RFC 8956 Section 3)
#[derive(Debug, Clone, Copy, PartialEq, Eq, DekuRead, DekuWrite)]
#[deku(id_type = "u8")]
#[repr(u8)]
pub enum ComponentType {
    DestinationPrefix = 1,
    SourcePrefix = 2,
    IpProtocol = 3,
    Port = 4,
    DestinationPort = 5,
    SourcePort = 6,
    IcmpType = 7,
    IcmpCode = 8,
    TcpFlags = 9,
    PacketLength = 10,
    Dscp = 11,
    Fragment = 12,
    /// IPv6 only (RFC 8956 Section 3.7)
    FlowLabel = 13,
}

/// Numeric operator for value comparisons
/// Numeric operator for value comparisons (1 byte)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, DekuRead, DekuWrite)]
pub struct NumericOp {
    #[deku(bits = "1")]
    pub end: bool,
    #[deku(bits = "1")]
    pub and: bool,
    #[deku(bits = "2")]
    pub len: u8, // 0=1byte, 1=2bytes, 2=4bytes, 3=8bytes
    #[deku(bits = "1")]
    pub reserved: bool,
    #[deku(bits = "1")]
    pub lt: bool,
    #[deku(bits = "1")]
    pub gt: bool,
    #[deku(bits = "1")]
    pub eq: bool,
}

/// Bitmask operator for flag matching (1 byte)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, DekuRead, DekuWrite)]
pub struct BitmaskOp {
    #[deku(bits = "1")]
    pub end: bool,
    #[deku(bits = "1")]
    pub and: bool,
    #[deku(bits = "2")]
    pub len: u8,
    #[deku(bits = "2")]
    pub reserved: u8,
    #[deku(bits = "1")]
    pub not: bool,
    #[deku(bits = "1")]
    pub match_: bool,
}

/// Trait for operators with variable-length values
trait Operator: Sized + for<'a> DekuReader<'a, ()> {
    fn end(&self) -> bool;
    fn value_len(&self) -> usize;
    /// Reserved bits "MUST be ignored during decoding" (RFC 8955 Section
    /// 4.2.1): clear them so they are not part of a rule's identity
    fn clear_reserved(&mut self);
}

impl Operator for NumericOp {
    fn end(&self) -> bool {
        self.end
    }
    fn value_len(&self) -> usize {
        1 << self.len
    }
    fn clear_reserved(&mut self) {
        self.reserved = false;
    }
}

impl Operator for BitmaskOp {
    fn end(&self) -> bool {
        self.end
    }
    fn value_len(&self) -> usize {
        1 << self.len
    }
    fn clear_reserved(&mut self) {
        self.reserved = 0;
    }
}

/// A match entry (operator + value)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Match<Op> {
    pub op: Op,
    pub value: u64,
}

pub type NumericMatch = Match<NumericOp>;
pub type BitmaskMatch = Match<BitmaskOp>;

/// IPv6 prefix component (RFC 8956 Section 3.1).
///
/// Matches address bits `offset..length`; `pattern` holds those
/// `length - offset` bits left-aligned and padded to a whole octet.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PrefixV6 {
    pub length: u8,
    pub offset: u8,
    pub pattern: Vec<u8>,
}

impl PrefixV6 {
    /// Number of pattern octets on the wire
    pub fn pattern_len(length: u8, offset: u8) -> usize {
        ((length - offset) as usize).div_ceil(8)
    }

    fn read<R: std::io::Read + std::io::Seek>(
        reader: &mut deku::reader::Reader<R>,
    ) -> Result<Self, DekuError> {
        let length = u8::from_reader_with_ctx(reader, ())?;
        let offset = u8::from_reader_with_ctx(reader, ())?;
        // "length MUST be in the range offset < length < 129", except that
        // length = offset = 0 matches every address (RFC 8956 Section 3.1)
        let match_all = length == 0 && offset == 0;
        if length > IPV6_MAX_PREFIX_LEN || (offset >= length && !match_all) {
            return Err(DekuError::Parse(
                format!("IPv6 prefix: invalid length {} / offset {}", length, offset).into(),
            ));
        }
        let mut pattern = vec![0u8; Self::pattern_len(length, offset)];
        for byte in &mut pattern {
            *byte = u8::from_reader_with_ctx(reader, ())?;
        }
        Ok(Self {
            length,
            offset,
            pattern,
        })
    }
}

/// FlowSpec component
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Component {
    DestinationPrefix(Prefix),
    SourcePrefix(Prefix),
    DestinationPrefixV6(PrefixV6),
    SourcePrefixV6(PrefixV6),
    IpProtocol(Vec<NumericMatch>),
    Port(Vec<NumericMatch>),
    DestinationPort(Vec<NumericMatch>),
    SourcePort(Vec<NumericMatch>),
    IcmpType(Vec<NumericMatch>),
    IcmpCode(Vec<NumericMatch>),
    TcpFlags(Vec<BitmaskMatch>),
    PacketLength(Vec<NumericMatch>),
    Dscp(Vec<NumericMatch>),
    Fragment(Vec<BitmaskMatch>),
    FlowLabel(Vec<NumericMatch>),
}

impl Component {
    /// Component type code on the wire (RFC 8955 Section 4.2.2)
    pub fn type_code(&self) -> u8 {
        let t = match self {
            Component::DestinationPrefix(_) | Component::DestinationPrefixV6(_) => {
                ComponentType::DestinationPrefix
            }
            Component::SourcePrefix(_) | Component::SourcePrefixV6(_) => {
                ComponentType::SourcePrefix
            }
            Component::IpProtocol(_) => ComponentType::IpProtocol,
            Component::Port(_) => ComponentType::Port,
            Component::DestinationPort(_) => ComponentType::DestinationPort,
            Component::SourcePort(_) => ComponentType::SourcePort,
            Component::IcmpType(_) => ComponentType::IcmpType,
            Component::IcmpCode(_) => ComponentType::IcmpCode,
            Component::TcpFlags(_) => ComponentType::TcpFlags,
            Component::PacketLength(_) => ComponentType::PacketLength,
            Component::Dscp(_) => ComponentType::Dscp,
            Component::Fragment(_) => ComponentType::Fragment,
            Component::FlowLabel(_) => ComponentType::FlowLabel,
        };
        t as u8
    }
}

/// Parse operator+value matches until end bit is set
fn parse_matches<R, Op>(reader: &mut deku::reader::Reader<R>) -> Result<Vec<Match<Op>>, DekuError>
where
    R: std::io::Read + std::io::Seek,
    Op: Operator,
{
    parse_matches_up_to(reader, 8)
}

/// Like [`parse_matches`], for components whose values MUST NOT be wider
/// than `max_value_len` octets; a wider one makes the NLRI malformed
fn parse_matches_up_to<R, Op>(
    reader: &mut deku::reader::Reader<R>,
    max_value_len: usize,
) -> Result<Vec<Match<Op>>, DekuError>
where
    R: std::io::Read + std::io::Seek,
    Op: Operator,
{
    let mut matches = Vec::new();
    loop {
        let mut op = Op::from_reader_with_ctx(reader, ())?;
        op.clear_reserved();
        if op.value_len() > max_value_len {
            return Err(DekuError::Parse(
                format!(
                    "FlowSpec NLRI: {}-octet value where at most {} allowed",
                    op.value_len(),
                    max_value_len
                )
                .into(),
            ));
        }
        let value = match op.value_len() {
            1 => u8::from_reader_with_ctx(reader, ())? as u64,
            2 => u16::from_reader_with_ctx(reader, deku::ctx::Endian::Big)? as u64,
            4 => u32::from_reader_with_ctx(reader, deku::ctx::Endian::Big)? as u64,
            8 => u64::from_reader_with_ctx(reader, deku::ctx::Endian::Big)?,
            _ => return Err(DekuError::Parse("invalid length".into())),
        };
        let end = op.end();
        matches.push(Match { op, value });
        if end {
            break;
        }
    }
    Ok(matches)
}

/// Parse a single FlowSpec component of the given address family
fn parse_component<R: std::io::Read + std::io::Seek>(
    reader: &mut deku::reader::Reader<R>,
    afi: Afi,
) -> Result<Component, DekuError> {
    let component_type = ComponentType::from_reader_with_ctx(reader, ())?;

    Ok(match (component_type, afi) {
        (ComponentType::DestinationPrefix, Afi::Ipv4) => {
            Component::DestinationPrefix(Prefix::from_reader_with_ctx(reader, ())?)
        }
        (ComponentType::SourcePrefix, Afi::Ipv4) => {
            Component::SourcePrefix(Prefix::from_reader_with_ctx(reader, ())?)
        }
        (ComponentType::DestinationPrefix, Afi::Ipv6) => {
            Component::DestinationPrefixV6(PrefixV6::read(reader)?)
        }
        (ComponentType::SourcePrefix, Afi::Ipv6) => {
            Component::SourcePrefixV6(PrefixV6::read(reader)?)
        }
        (ComponentType::IpProtocol, _) => Component::IpProtocol(parse_matches(reader)?),
        (ComponentType::Port, _) => Component::Port(parse_matches(reader)?),
        (ComponentType::DestinationPort, _) => Component::DestinationPort(parse_matches(reader)?),
        (ComponentType::SourcePort, _) => Component::SourcePort(parse_matches(reader)?),
        (ComponentType::IcmpType, _) => Component::IcmpType(parse_matches(reader)?),
        (ComponentType::IcmpCode, _) => Component::IcmpCode(parse_matches(reader)?),
        // "MUST be encoded as 1- or 2-octet bitmask" (Section 4.2.2.9)
        (ComponentType::TcpFlags, _) => Component::TcpFlags(parse_matches_up_to(reader, 2)?),
        (ComponentType::PacketLength, _) => Component::PacketLength(parse_matches(reader)?),
        // "MUST be encoded as single octet" (Sections 4.2.2.11, 4.2.2.12)
        (ComponentType::Dscp, _) => Component::Dscp(parse_matches_up_to(reader, 1)?),
        (ComponentType::Fragment, _) => Component::Fragment(parse_matches_up_to(reader, 1)?),
        (ComponentType::FlowLabel, Afi::Ipv6) => Component::FlowLabel(parse_matches(reader)?),
        (ComponentType::FlowLabel, Afi::Ipv4) => {
            return Err(DekuError::Parse(
                "FlowSpec NLRI: flow label component in IPv4 NLRI".into(),
            ))
        }
    })
}

/// Result of reading the NLRIs of one MP_REACH/MP_UNREACH attribute
#[derive(Debug, Default, PartialEq, Eq)]
pub struct NlriList {
    pub nlris: Vec<FlowSpecNlri>,
    /// Why each skipped NLRI was not understood
    pub malformed: Vec<String>,
}

impl NlriList {
    pub fn extend(&mut self, other: NlriList) {
        self.nlris.extend(other.nlris);
        self.malformed.extend(other.malformed);
    }
}

/// FlowSpec NLRI for one address family (IPv4: RFC 8955, IPv6: RFC 8956)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowSpecNlri {
    pub afi: Afi,
    pub components: Vec<Component>,
}

impl FlowSpecNlri {
    /// Read the length prefix of the NLRI at the front of `data`; returns
    /// its component bytes and the total bytes it occupies.
    fn envelope(data: &[u8]) -> Result<(&[u8], usize), DekuError> {
        let first = *data
            .first()
            .ok_or_else(|| DekuError::Parse("FlowSpec NLRI: missing length".into()))?;

        // Length is 1 byte below 240, otherwise 2 bytes with a 0xF high nibble
        let (nlri_len, header_len) = if first >= 0xf0 {
            let second = *data
                .get(1)
                .ok_or_else(|| DekuError::Parse("FlowSpec NLRI: truncated length".into()))?;
            ((((first & 0x0f) as usize) << 8) | second as usize, 2)
        } else {
            (first as usize, 1)
        };

        let end = header_len + nlri_len;
        let body = data.get(header_len..end).ok_or_else(|| {
            DekuError::Parse(
                format!(
                    "FlowSpec NLRI: length {} exceeds remaining {} bytes",
                    nlri_len,
                    data.len() - header_len
                )
                .into(),
            )
        })?;

        Ok((body, end))
    }

    /// Parse one length-prefixed FlowSpec NLRI from the front of `data`.
    ///
    /// Returns the NLRI and the number of bytes it occupied.
    #[cfg(test)]
    pub fn parse(data: &[u8], afi: Afi) -> Result<(Self, usize), DekuError> {
        let (body, end) = Self::envelope(data)?;
        Ok((Self::parse_components(body, afi)?, end))
    }

    /// Parse a sequence of length-prefixed FlowSpec NLRIs filling `data`.
    ///
    /// Only a broken length prefix is an error, since nothing after it can
    /// be located. An NLRI whose length is sound but whose content is not
    /// (an unknown component type, components out of order, ...) is set
    /// aside in `malformed` and the NLRIs after it are still read: one rule
    /// this speaker does not understand should not cost the session.
    pub fn parse_list(mut data: &[u8], afi: Afi) -> Result<NlriList, DekuError> {
        let mut list = NlriList::default();
        while !data.is_empty() {
            let (body, end) = Self::envelope(data)?;
            match Self::parse_components(body, afi) {
                Ok(nlri) => list.nlris.push(nlri),
                Err(e) => list.malformed.push(e.to_string()),
            }
            data = &data[end..];
        }
        Ok(list)
    }

    fn parse_components(data: &[u8], afi: Afi) -> Result<Self, DekuError> {
        // An NLRI with no components would match all traffic
        if data.is_empty() {
            return Err(DekuError::Parse("FlowSpec NLRI: no components".into()));
        }

        let mut cursor = std::io::Cursor::new(data);
        let mut reader = deku::reader::Reader::new(&mut cursor);
        let mut components: Vec<Component> = Vec::new();
        let len = data.len();

        while reader.bits_read / 8 < len {
            let component = parse_component(&mut reader, afi)?;

            // Components must appear in strictly increasing type order,
            // each type at most once (RFC 8955 Section 4.2)
            if let Some(prev) = components.last() {
                if component.type_code() <= prev.type_code() {
                    return Err(DekuError::Parse(
                        format!(
                            "FlowSpec NLRI: component type {} after type {}",
                            component.type_code(),
                            prev.type_code()
                        )
                        .into(),
                    ));
                }
            }
            components.push(component);
        }

        Ok(Self { afi, components })
    }
}

/// Order two FlowSpec NLRIs by precedence (RFC 8955 Section 5.1, RFC 8956
/// Section 3.8). `Less` means `a` is evaluated before `b`.
///
/// Components are compared pairwise in type order:
/// - the lower component type comes first, and an NLRI that still has
///   components when the other has run out comes first;
/// - prefixes: lower offset first (IPv6), then the lower address over the
///   common bits, then the longer prefix;
/// - other components: byte-wise comparison of their encoding, lower first,
///   and on a common start the longer encoding first.
///
/// IPv4 and IPv6 rules never match the same packet; IPv4 sorts first only to
/// make the order total.
pub fn precedence(a: &FlowSpecNlri, b: &FlowSpecNlri) -> Ordering {
    if a.afi != b.afi {
        return (a.afi as u16).cmp(&(b.afi as u16));
    }

    let (mut a_components, mut b_components) = (a.components.iter(), b.components.iter());
    loop {
        let (x, y) = match (a_components.next(), b_components.next()) {
            (None, None) => return Ordering::Equal,
            (Some(_), None) => return Ordering::Less,
            (None, Some(_)) => return Ordering::Greater,
            (Some(x), Some(y)) => (x, y),
        };

        let by_type = x.type_code().cmp(&y.type_code());
        if by_type != Ordering::Equal {
            return by_type;
        }

        let by_value = match (x, y) {
            (Component::DestinationPrefix(p), Component::DestinationPrefix(q))
            | (Component::SourcePrefix(p), Component::SourcePrefix(q)) => {
                prefix_precedence(&p.prefix, p.length, &q.prefix, q.length)
            }
            (Component::DestinationPrefixV6(p), Component::DestinationPrefixV6(q))
            | (Component::SourcePrefixV6(p), Component::SourcePrefixV6(q)) => {
                p.offset.cmp(&q.offset).then_with(|| {
                    prefix_precedence(
                        &p.pattern,
                        p.length.saturating_sub(p.offset),
                        &q.pattern,
                        q.length.saturating_sub(q.offset),
                    )
                })
            }
            _ => {
                // Skip the type byte: only the operator/value bytes compare
                let (x, y) = (encode_component(x), encode_component(y));
                let common = x.len().min(y.len());
                x[1..common]
                    .cmp(&y[1..common])
                    .then_with(|| y.len().cmp(&x.len()))
            }
        };
        if by_value != Ordering::Equal {
            return by_value;
        }
    }
}

/// Compare two prefixes given as left-aligned bits: the lower value over the
/// common length first, then the longer (more specific) prefix
fn prefix_precedence(a: &[u8], a_bits: u8, b: &[u8], b_bits: u8) -> Ordering {
    let bit = |data: &[u8], i: usize| data.get(i / 8).map_or(0, |byte| (byte >> (7 - i % 8)) & 1);
    let common = a_bits.min(b_bits) as usize;
    (0..common)
        .map(|i| bit(a, i).cmp(&bit(b, i)))
        .find(|ordering| *ordering != Ordering::Equal)
        .unwrap_or_else(|| b_bits.cmp(&a_bits))
}

/// Traffic action extended community (RFC 8955 Section 7)
#[derive(Debug, Clone, PartialEq, DekuRead, DekuWrite)]
#[deku(id_type = "u16", endian = "big")]
pub enum TrafficAction {
    #[deku(id = 0x8006)]
    RateBytes {
        #[deku(endian = "big")]
        as_number: u16,
        #[deku(endian = "big")]
        rate: f32,
    },
    #[deku(id = 0x800c)]
    RatePackets {
        #[deku(endian = "big")]
        as_number: u16,
        #[deku(endian = "big")]
        rate: f32,
    },
    #[deku(id = 0x8007)]
    Action {
        #[deku(pad_bytes_before = "5", bits = "6")]
        _reserved: u8,
        #[deku(bits = "1")]
        sample: bool,
        #[deku(bits = "1")]
        /// T bit (bit 47). Set means evaluation CONTINUES with the following
        /// rules; clear means it stops here (RFC 8955 Section 7.3)
        non_terminal: bool,
    },
    #[deku(id = 0x8008)]
    RedirectAs2 {
        #[deku(endian = "big")]
        as_number: u16,
        #[deku(endian = "big")]
        value: u32,
    },
    #[deku(id = 0x8108)]
    RedirectIpv4 {
        #[deku(endian = "big")]
        ipv4: u32,
        #[deku(endian = "big")]
        value: u16,
    },
    #[deku(id = 0x8208)]
    RedirectAs4 {
        #[deku(endian = "big")]
        as_number: u32,
        #[deku(endian = "big")]
        value: u16,
    },
    #[deku(id = 0x8009)]
    TrafficMarking {
        #[deku(pad_bytes_before = "5", bits = "2")]
        _reserved: u8,
        #[deku(bits = "6")]
        dscp: u8,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse4(data: &[u8]) -> Result<(FlowSpecNlri, usize), DekuError> {
        FlowSpecNlri::parse(data, Afi::Ipv4)
    }

    fn parse6(data: &[u8]) -> Result<(FlowSpecNlri, usize), DekuError> {
        FlowSpecNlri::parse(data, Afi::Ipv6)
    }

    #[test]
    fn test_flowspec_ipv6_prefix() {
        // dest 2001:db8::/32, offset 0
        let (nlri, _) = parse6(&[0x07, 0x01, 0x20, 0x00, 0x20, 0x01, 0x0d, 0xb8]).unwrap();
        assert_eq!(nlri.afi, Afi::Ipv6);
        assert_eq!(
            nlri.components[0],
            Component::DestinationPrefixV6(PrefixV6 {
                length: 32,
                offset: 0,
                pattern: vec![0x20, 0x01, 0x0d, 0xb8],
            })
        );

        // source bits 64..104 (RFC 8956 Section 3.8.2 style): 5 pattern octets
        let (nlri, _) = parse6(&[0x08, 0x02, 0x68, 0x40, 0x12, 0x34, 0x56, 0x78, 0x9a]).unwrap();
        assert!(matches!(
            &nlri.components[0],
            Component::SourcePrefixV6(p) if p.length == 104 && p.offset == 64 && p.pattern.len() == 5
        ));
    }

    #[test]
    fn test_flowspec_ipv6_malformed() {
        // Length over 128, offset past length, pattern bytes missing
        assert!(parse6(&[0x03, 0x01, 0x81, 0x00]).is_err());
        assert!(parse6(&[0x03, 0x01, 0x20, 0x21]).is_err());
        // Offset equal to length leaves no bits to match
        assert!(parse6(&[0x03, 0x01, 0x20, 0x20]).is_err());
        // ...but 0/0 is the match-all prefix
        assert!(parse6(&[0x03, 0x01, 0x00, 0x00]).is_ok());
        assert!(parse6(&[0x05, 0x01, 0x20, 0x00, 0x20, 0x01]).is_err());
    }

    #[test]
    fn test_flowspec_flow_label_is_ipv6_only() {
        // flow label =0x12345 (4-byte value)
        let data = [0x06, 0x0d, 0xa1, 0x00, 0x01, 0x23, 0x45];
        let (nlri, _) = parse6(&data).unwrap();
        assert!(matches!(&nlri.components[0], Component::FlowLabel(m) if m[0].value == 0x12345));
        assert!(parse4(&data).is_err());
    }

    #[test]
    fn test_flowspec_same_bytes_differ_by_family() {
        // Type 1 in an IPv4 NLRI has no offset byte
        let data = [0x05, 0x01, 0x18, 0xC0, 0xA8, 0x01];
        assert!(matches!(
            parse4(&data).unwrap().0.components[0],
            Component::DestinationPrefix(_)
        ));
        // ...read as IPv6 it is length 24, offset 192: invalid
        assert!(parse6(&data).is_err());
    }

    #[test]
    fn test_numeric_op_parse() {
        // End bit set, eq=true, 1-byte value
        let data = [0x81, 0x06]; // TCP protocol
        let mut cursor = std::io::Cursor::new(&data);
        let mut reader = deku::reader::Reader::new(&mut cursor);

        let op = NumericOp::from_reader_with_ctx(&mut reader, ()).unwrap();
        assert!(op.end);
        assert!(!op.and);
        assert_eq!(op.len, 0); // 1 byte
        assert!(op.eq);
        assert!(!op.lt);
        assert!(!op.gt);
    }

    #[test]
    fn test_flowspec_dest_prefix() {
        // Length=5, Type=1 (dest), prefixlen=24, prefix=192.168.1
        let data = [0x05, 0x01, 0x18, 0xC0, 0xA8, 0x01];
        let nlri = parse4(&data).unwrap().0;
        assert_eq!(nlri.components.len(), 1);

        if let Component::DestinationPrefix(prefix) = &nlri.components[0] {
            assert_eq!(prefix.length, 24);
            assert_eq!(prefix.prefix, vec![0xC0, 0xA8, 0x01]);
        } else {
            panic!("expected DestinationPrefix");
        }
    }

    #[test]
    fn test_flowspec_dest_port() {
        // Length=3, Type=5 (dest port), op=0x81 (end, eq), value=80
        let data = [0x03, 0x05, 0x81, 0x50];
        let nlri = parse4(&data).unwrap().0;

        if let Component::DestinationPort(matches) = &nlri.components[0] {
            assert_eq!(matches.len(), 1);
            assert_eq!(matches[0].value, 80);
            assert!(matches[0].op.eq);
        } else {
            panic!("expected DestinationPort");
        }
    }

    #[test]
    fn test_flowspec_parse_reports_consumed() {
        // Two NLRIs back to back
        let data = [0x03, 0x05, 0x81, 0x50, 0x03, 0x06, 0x81, 0x35];
        let (_, used) = parse4(&data).unwrap();
        assert_eq!(used, 4);
        assert_eq!(
            FlowSpecNlri::parse_list(&data, Afi::Ipv4)
                .unwrap()
                .nlris
                .len(),
            2
        );
    }

    #[test]
    fn test_flowspec_malformed_does_not_panic() {
        // Empty input, truncated 2-byte length, length past end of data
        assert!(parse4(&[]).is_err());
        assert!(parse4(&[0xf1]).is_err());
        assert!(parse4(&[0x09, 0x05, 0x81, 0x50]).is_err());
        // Zero components
        assert!(parse4(&[0x00]).is_err());
        // Operator without its value, and a value wider than what is left
        assert!(parse4(&[0x02, 0x05, 0x81]).is_err());
        assert!(parse4(&[0x03, 0x05, 0xb1, 0x50]).is_err());
        // Match list that never sets the end bit
        assert!(parse4(&[0x03, 0x05, 0x01, 0x50]).is_err());
        // Unknown component type
        assert!(parse4(&[0x03, 0x0e, 0x81, 0x50]).is_err());
        // Prefix longer than 32 bits, and prefix bytes missing
        assert!(parse4(&[0x06, 0x01, 0x28, 1, 2, 3, 4]).is_err());
        assert!(parse4(&[0x03, 0x01, 0x18, 0xC0]).is_err());
    }

    #[test]
    fn test_parse_list_skips_malformed_nlri() {
        // dport =80, then an NLRI with unknown component type 14, then sport =53
        let data = [
            0x03, 0x05, 0x81, 0x50, 0x03, 0x0e, 0x81, 0x50, 0x03, 0x06, 0x81, 0x35,
        ];
        let list = FlowSpecNlri::parse_list(&data, Afi::Ipv4).unwrap();
        assert_eq!(list.nlris.len(), 2);
        assert_eq!(list.malformed.len(), 1);
        assert!(matches!(
            list.nlris[1].components[0],
            Component::SourcePort(_)
        ));

        // A length prefix that overruns the data cannot be skipped
        assert!(
            FlowSpecNlri::parse_list(&[0x03, 0x05, 0x81, 0x50, 0x09, 0x05], Afi::Ipv4).is_err()
        );
    }

    #[test]
    fn test_value_length_rules() {
        // TCP flags: 1 or 2 octets, not 4
        assert!(parse4(&[0x03, 0x09, 0x81, 0x02]).is_ok());
        assert!(parse4(&[0x04, 0x09, 0x91, 0x00, 0x02]).is_ok());
        assert!(parse4(&[0x06, 0x09, 0xa1, 0x00, 0x00, 0x00, 0x02]).is_err());
        // DSCP and fragment: 1 octet only
        assert!(parse4(&[0x03, 0x0b, 0x81, 0x2e]).is_ok());
        assert!(parse4(&[0x04, 0x0b, 0x91, 0x00, 0x2e]).is_err());
        assert!(parse4(&[0x03, 0x0c, 0x81, 0x02]).is_ok());
        assert!(parse4(&[0x04, 0x0c, 0x91, 0x00, 0x02]).is_err());
        // Ports may be wider than recommended; that is not malformed
        assert!(parse4(&[0x06, 0x05, 0xa1, 0x00, 0x00, 0x00, 0x50]).is_ok());
    }

    #[test]
    fn test_reserved_operator_bits_are_ignored() {
        // The same rule with and without reserved bits set in the operator
        let plain = parse4(&[0x03, 0x05, 0x81, 0x50]).unwrap().0;
        let numeric_reserved = parse4(&[0x03, 0x05, 0x89, 0x50]).unwrap().0;
        assert_eq!(plain, numeric_reserved);

        let flags = parse4(&[0x03, 0x09, 0x81, 0x02]).unwrap().0;
        let bitmask_reserved = parse4(&[0x03, 0x09, 0x8d, 0x02]).unwrap().0;
        assert_eq!(flags, bitmask_reserved);
    }

    #[test]
    fn test_flowspec_component_order() {
        // dest-port (5) then protocol (3): out of order
        assert!(parse4(&[0x06, 0x05, 0x81, 0x50, 0x03, 0x81, 0x06]).is_err());
        // dest-port twice
        assert!(parse4(&[0x06, 0x05, 0x81, 0x50, 0x05, 0x81, 0x51]).is_err());
        // protocol (3) then dest-port (5): fine
        assert!(parse4(&[0x06, 0x03, 0x81, 0x06, 0x05, 0x81, 0x50]).is_ok());
    }

    fn nlri4(components: &[u8]) -> FlowSpecNlri {
        let mut data = vec![components.len() as u8];
        data.extend_from_slice(components);
        parse4(&data).unwrap().0
    }

    #[test]
    fn test_precedence_prefixes() {
        let net24 = nlri4(&[0x01, 0x18, 10, 0, 0]);
        let host = nlri4(&[0x01, 0x20, 10, 0, 0, 1]);
        let other24 = nlri4(&[0x01, 0x18, 10, 0, 1]);

        // The more specific prefix is evaluated first
        assert_eq!(precedence(&host, &net24), Ordering::Less);
        assert_eq!(precedence(&net24, &host), Ordering::Greater);
        // Disjoint prefixes: lower address first, even against a longer one
        assert_eq!(precedence(&net24, &other24), Ordering::Less);
        assert_eq!(precedence(&host, &other24), Ordering::Less);
        assert_eq!(precedence(&host, &host), Ordering::Equal);
    }

    #[test]
    fn test_precedence_component_types() {
        let dst = nlri4(&[0x01, 0x18, 10, 0, 0]);
        let dst_and_port = nlri4(&[0x01, 0x18, 10, 0, 0, 0x05, 0x81, 0x50]);
        let port_only = nlri4(&[0x05, 0x81, 0x50]);
        let proto_only = nlri4(&[0x03, 0x81, 0x06]);

        // Lower component type first
        assert_eq!(precedence(&dst, &port_only), Ordering::Less);
        assert_eq!(precedence(&proto_only, &port_only), Ordering::Less);
        // Same start: the rule with more components is more specific
        assert_eq!(precedence(&dst_and_port, &dst), Ordering::Less);
    }

    #[test]
    fn test_precedence_numeric_components() {
        let port80 = nlri4(&[0x05, 0x81, 0x50]);
        let port81 = nlri4(&[0x05, 0x81, 0x51]);
        let port80_or_443 = nlri4(&[0x05, 0x01, 0x50, 0x91, 0x01, 0xbb]);

        assert_eq!(precedence(&port80, &port81), Ordering::Less);
        // 0x01 < 0x81 in the first operator byte
        assert_eq!(precedence(&port80_or_443, &port80), Ordering::Less);
    }

    #[test]
    fn test_precedence_ipv6() {
        let p32 = parse6(&[0x07, 0x01, 0x20, 0x00, 0x20, 0x01, 0x0d, 0xb8])
            .unwrap()
            .0;
        let p48 = parse6(&[0x09, 0x01, 0x30, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01])
            .unwrap()
            .0;
        let offset = parse6(&[0x04, 0x01, 0x48, 0x40, 0x12]).unwrap().0;

        assert_eq!(precedence(&p48, &p32), Ordering::Less);
        // Lower offset first
        assert_eq!(precedence(&p32, &offset), Ordering::Less);
        // Families do not interleave
        assert_eq!(
            precedence(&nlri4(&[0x05, 0x81, 0x50]), &p48),
            Ordering::Less
        );
    }

    #[test]
    fn test_traffic_action_rate() {
        // Type 0x8006 (rate-bytes), AS=0, rate=0.0 (drop)
        let data = [0x80, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let (_, action) = TrafficAction::from_bytes((&data, 0)).unwrap();

        if let TrafficAction::RateBytes { as_number, rate } = action {
            assert_eq!(as_number, 0);
            assert_eq!(rate, 0.0);
        } else {
            panic!("expected RateBytes");
        }
    }

    #[test]
    fn test_traffic_action_marking() {
        // Type 0x8009 (traffic-marking), DSCP=46 (EF)
        let data = [0x80, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2E];
        let (_, action) = TrafficAction::from_bytes((&data, 0)).unwrap();

        if let TrafficAction::TrafficMarking { dscp, .. } = action {
            assert_eq!(dscp, 46);
        } else {
            panic!("expected TrafficMarking");
        }
    }
}
