use deku::prelude::*;

use super::Prefix;

/// FlowSpec component types (RFC 8955 Section 4)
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
}

/// Numeric operator for value comparisons
/// Numeric operator for value comparisons (1 byte)
#[derive(Debug, Clone, Copy, PartialEq, Eq, DekuRead, DekuWrite)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, DekuRead, DekuWrite)]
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
}

impl Operator for NumericOp {
    fn end(&self) -> bool {
        self.end
    }
    fn value_len(&self) -> usize {
        1 << self.len
    }
}

impl Operator for BitmaskOp {
    fn end(&self) -> bool {
        self.end
    }
    fn value_len(&self) -> usize {
        1 << self.len
    }
}

/// A match entry (operator + value)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match<Op> {
    pub op: Op,
    pub value: u64,
}

pub type NumericMatch = Match<NumericOp>;
pub type BitmaskMatch = Match<BitmaskOp>;

/// FlowSpec component
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Component {
    DestinationPrefix(Prefix),
    SourcePrefix(Prefix),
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
}

impl Component {
    /// Component type code on the wire (RFC 8955 Section 4.2.2)
    pub fn type_code(&self) -> u8 {
        let t = match self {
            Component::DestinationPrefix(_) => ComponentType::DestinationPrefix,
            Component::SourcePrefix(_) => ComponentType::SourcePrefix,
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
    let mut matches = Vec::new();
    loop {
        let op = Op::from_reader_with_ctx(reader, ())?;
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

/// Parse a single FlowSpec component
fn parse_component<R: std::io::Read + std::io::Seek>(
    reader: &mut deku::reader::Reader<R>,
) -> Result<Component, DekuError> {
    let component_type = ComponentType::from_reader_with_ctx(reader, ())?;

    match component_type {
        ComponentType::DestinationPrefix => Ok(Component::DestinationPrefix(
            Prefix::from_reader_with_ctx(reader, ())?,
        )),
        ComponentType::SourcePrefix => Ok(Component::SourcePrefix(Prefix::from_reader_with_ctx(
            reader,
            (),
        )?)),
        ComponentType::IpProtocol => Ok(Component::IpProtocol(parse_matches(reader)?)),
        ComponentType::Port => Ok(Component::Port(parse_matches(reader)?)),
        ComponentType::DestinationPort => Ok(Component::DestinationPort(parse_matches(reader)?)),
        ComponentType::SourcePort => Ok(Component::SourcePort(parse_matches(reader)?)),
        ComponentType::IcmpType => Ok(Component::IcmpType(parse_matches(reader)?)),
        ComponentType::IcmpCode => Ok(Component::IcmpCode(parse_matches(reader)?)),
        ComponentType::TcpFlags => Ok(Component::TcpFlags(parse_matches(reader)?)),
        ComponentType::PacketLength => Ok(Component::PacketLength(parse_matches(reader)?)),
        ComponentType::Dscp => Ok(Component::Dscp(parse_matches(reader)?)),
        ComponentType::Fragment => Ok(Component::Fragment(parse_matches(reader)?)),
    }
}

/// FlowSpec NLRI
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowSpecNlri {
    pub components: Vec<Component>,
}

impl FlowSpecNlri {
    /// Parse one length-prefixed FlowSpec NLRI from the front of `data`.
    ///
    /// Returns the NLRI and the number of bytes it occupied, so callers can
    /// walk a list of NLRIs without recomputing the length encoding.
    pub fn parse(data: &[u8]) -> Result<(Self, usize), DekuError> {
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

        Ok((Self::parse_components(body)?, end))
    }

    /// Parse a sequence of length-prefixed FlowSpec NLRIs filling `data`.
    pub fn parse_list(mut data: &[u8]) -> Result<Vec<Self>, DekuError> {
        let mut nlris = Vec::new();
        while !data.is_empty() {
            let (nlri, used) = Self::parse(data)?;
            nlris.push(nlri);
            data = &data[used..];
        }
        Ok(nlris)
    }

    fn parse_components(data: &[u8]) -> Result<Self, DekuError> {
        // An NLRI with no components would match all traffic
        if data.is_empty() {
            return Err(DekuError::Parse("FlowSpec NLRI: no components".into()));
        }

        let mut cursor = std::io::Cursor::new(data);
        let mut reader = deku::reader::Reader::new(&mut cursor);
        let mut components: Vec<Component> = Vec::new();
        let len = data.len();

        while reader.bits_read / 8 < len {
            let component = parse_component(&mut reader)?;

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

        Ok(Self { components })
    }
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
        terminal: bool,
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
        let nlri = FlowSpecNlri::parse(&data).unwrap().0;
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
        let nlri = FlowSpecNlri::parse(&data).unwrap().0;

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
        let (_, used) = FlowSpecNlri::parse(&data).unwrap();
        assert_eq!(used, 4);
        assert_eq!(FlowSpecNlri::parse_list(&data).unwrap().len(), 2);
    }

    #[test]
    fn test_flowspec_malformed_does_not_panic() {
        // Empty input, truncated 2-byte length, length past end of data
        assert!(FlowSpecNlri::parse(&[]).is_err());
        assert!(FlowSpecNlri::parse(&[0xf1]).is_err());
        assert!(FlowSpecNlri::parse(&[0x09, 0x05, 0x81, 0x50]).is_err());
        // Zero components
        assert!(FlowSpecNlri::parse(&[0x00]).is_err());
        // Operator without its value, and a value wider than what is left
        assert!(FlowSpecNlri::parse(&[0x02, 0x05, 0x81]).is_err());
        assert!(FlowSpecNlri::parse(&[0x03, 0x05, 0xb1, 0x50]).is_err());
        // Match list that never sets the end bit
        assert!(FlowSpecNlri::parse(&[0x03, 0x05, 0x01, 0x50]).is_err());
        // Unknown component type
        assert!(FlowSpecNlri::parse(&[0x03, 0x0d, 0x81, 0x50]).is_err());
        // Prefix longer than 32 bits, and prefix bytes missing
        assert!(FlowSpecNlri::parse(&[0x06, 0x01, 0x28, 1, 2, 3, 4]).is_err());
        assert!(FlowSpecNlri::parse(&[0x03, 0x01, 0x18, 0xC0]).is_err());
    }

    #[test]
    fn test_flowspec_component_order() {
        // dest-port (5) then protocol (3): out of order
        assert!(FlowSpecNlri::parse(&[0x06, 0x05, 0x81, 0x50, 0x03, 0x81, 0x06]).is_err());
        // dest-port twice
        assert!(FlowSpecNlri::parse(&[0x06, 0x05, 0x81, 0x50, 0x05, 0x81, 0x51]).is_err());
        // protocol (3) then dest-port (5): fine
        assert!(FlowSpecNlri::parse(&[0x06, 0x03, 0x81, 0x06, 0x05, 0x81, 0x50]).is_ok());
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
