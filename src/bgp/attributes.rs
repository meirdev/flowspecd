use deku::prelude::*;
use num_derive::FromPrimitive;
use num_traits::FromPrimitive;

use super::flowspec::{FlowSpecNlri, NlriList};
use super::{Afi, Safi};

/// Path attribute type codes (RFC 4271, RFC 4760)
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromPrimitive, DekuRead, DekuWrite)]
#[deku(id_type = "u8")]
#[repr(u8)]
pub enum AttrTypeCode {
    Origin = 1,
    AsPath = 2,
    NextHop = 3,
    Med = 4,
    LocalPref = 5,
    AtomicAggregate = 6,
    Aggregator = 7,
    Communities = 8,
    MpReachNlri = 14,
    MpUnreachNlri = 15,
    ExtendedCommunities = 16,
    LargeCommunities = 32,
}

/// Path attribute flags (1 byte)
#[derive(Debug, Clone, Copy, PartialEq, Eq, DekuRead, DekuWrite)]
pub struct AttrFlags {
    #[deku(bits = "1")]
    pub optional: bool,
    #[deku(bits = "1")]
    pub transitive: bool,
    #[deku(bits = "1")]
    pub partial: bool,
    #[deku(bits = "1")]
    pub extended_length: bool,
    #[deku(bits = "4")]
    pub _reserved: u8,
}

/// MP_REACH_NLRI attribute (RFC 4760)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MpReachNlri {
    pub afi: Afi,
    pub safi: Safi,
    pub next_hop: Vec<u8>,
    pub nlri: Vec<u8>,
}

/// MP_UNREACH_NLRI attribute (RFC 4760)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MpUnreachNlri {
    pub afi: Afi,
    pub safi: Safi,
    pub withdrawn: Vec<u8>,
}

/// Parsed path attribute
#[derive(Debug, Clone, PartialEq)]
pub enum PathAttribute {
    Origin(u8),
    AsPath(Vec<u8>),
    NextHop(u32),
    Med(u32),
    LocalPref(u32),
    AtomicAggregate,
    Communities(Vec<u32>),
    ExtendedCommunities(Vec<u8>),
    MpReachNlri(MpReachNlri),
    MpUnreachNlri(MpUnreachNlri),
    Unknown { type_code: u8, data: Vec<u8> },
}

fn malformed(msg: impl Into<String>) -> DekuError {
    DekuError::Parse(msg.into().into())
}

/// Address family of an MP attribute; `None` when it is one we do not model
type Family = Option<(Afi, Safi)>;

/// Split the leading AFI/SAFI off an MP_REACH/MP_UNREACH value.
fn split_family(data: &[u8]) -> Result<(Family, &[u8]), DekuError> {
    if data.len() < 3 {
        return Err(malformed("MP NLRI attribute: truncated AFI/SAFI"));
    }
    let afi = Afi::from_u16(u16::from_be_bytes([data[0], data[1]]));
    let safi = Safi::from_u8(data[2]);
    Ok((afi.zip(safi), &data[3..]))
}

impl MpReachNlri {
    pub fn from_bytes(data: &[u8]) -> Result<Self, DekuError> {
        let (family, rest) = split_family(data)?;
        let (afi, safi) = family.ok_or_else(|| malformed("MP_REACH_NLRI: unknown AFI/SAFI"))?;

        let (&nh_len, rest) = rest
            .split_first()
            .ok_or_else(|| malformed("MP_REACH_NLRI: missing next hop length"))?;
        let nh_len = nh_len as usize;

        // Next hop is followed by one reserved byte, then the NLRI
        if rest.len() < nh_len + 1 {
            return Err(malformed("MP_REACH_NLRI: truncated next hop"));
        }

        Ok(Self {
            afi,
            safi,
            next_hop: rest[..nh_len].to_vec(),
            nlri: rest[nh_len + 1..].to_vec(),
        })
    }

    /// True for IPv4/IPv6 FlowSpec, the families whose NLRI we interpret
    pub fn is_flowspec(&self) -> bool {
        self.safi == Safi::FlowSpec
    }

    /// Parse FlowSpec NLRI if this is a FlowSpec attribute
    pub fn parse_flowspec(&self) -> Result<NlriList, DekuError> {
        if !self.is_flowspec() {
            return Err(malformed("not a FlowSpec NLRI"));
        }
        FlowSpecNlri::parse_list(&self.nlri, self.afi)
    }
}

impl MpUnreachNlri {
    pub fn from_bytes(data: &[u8]) -> Result<Self, DekuError> {
        let (family, rest) = split_family(data)?;
        let (afi, safi) = family.ok_or_else(|| malformed("MP_UNREACH_NLRI: unknown AFI/SAFI"))?;

        Ok(Self {
            afi,
            safi,
            withdrawn: rest.to_vec(),
        })
    }

    /// True for IPv4/IPv6 FlowSpec, the families whose NLRI we interpret
    pub fn is_flowspec(&self) -> bool {
        self.safi == Safi::FlowSpec
    }

    /// Parse FlowSpec withdrawn NLRI
    pub fn parse_flowspec(&self) -> Result<NlriList, DekuError> {
        if !self.is_flowspec() {
            return Err(malformed("not a FlowSpec NLRI"));
        }
        FlowSpecNlri::parse_list(&self.withdrawn, self.afi)
    }
}

/// Read a fixed-size attribute value, rejecting any other length
#[cfg(test)]
fn fixed<const N: usize>(name: &str, value: &[u8]) -> Result<[u8; N], DekuError> {
    value
        .try_into()
        .map_err(|_| malformed(format!("{}: length {} (expected {})", name, value.len(), N)))
}

/// Parse path attributes from raw bytes, with no validation beyond their
/// framing. Tests use it to look inside UPDATEs this speaker builds; what is
/// received goes through [`super::validate::check_attributes`].
#[cfg(test)]
pub fn parse_path_attributes(data: &[u8]) -> Result<Vec<PathAttribute>, DekuError> {
    let mut attrs = Vec::new();
    let mut rest = data;

    while !rest.is_empty() {
        if rest.len() < 3 {
            return Err(malformed("path attribute: truncated header"));
        }
        let extended_length = rest[0] & 0x10 != 0;
        let type_code = rest[1];

        let (length, header_len) = if extended_length {
            if rest.len() < 4 {
                return Err(malformed("path attribute: truncated extended length"));
            }
            (u16::from_be_bytes([rest[2], rest[3]]) as usize, 4)
        } else {
            (rest[2] as usize, 3)
        };

        let value = rest.get(header_len..header_len + length).ok_or_else(|| {
            malformed(format!(
                "path attribute {}: length {} exceeds remaining {} bytes",
                type_code,
                length,
                rest.len() - header_len
            ))
        })?;

        let unknown = || PathAttribute::Unknown {
            type_code,
            data: value.to_vec(),
        };

        let attr = match AttrTypeCode::from_u8(type_code) {
            Some(AttrTypeCode::Origin) => PathAttribute::Origin(fixed::<1>("ORIGIN", value)?[0]),
            Some(AttrTypeCode::AsPath) => PathAttribute::AsPath(value.to_vec()),
            Some(AttrTypeCode::NextHop) => {
                PathAttribute::NextHop(u32::from_be_bytes(fixed("NEXT_HOP", value)?))
            }
            Some(AttrTypeCode::Med) => PathAttribute::Med(u32::from_be_bytes(fixed("MED", value)?)),
            Some(AttrTypeCode::LocalPref) => {
                PathAttribute::LocalPref(u32::from_be_bytes(fixed("LOCAL_PREF", value)?))
            }
            Some(AttrTypeCode::AtomicAggregate) => {
                fixed::<0>("ATOMIC_AGGREGATE", value)?;
                PathAttribute::AtomicAggregate
            }
            Some(AttrTypeCode::Communities) => {
                if value.len() % 4 != 0 {
                    return Err(malformed("COMMUNITIES: length not a multiple of 4"));
                }
                PathAttribute::Communities(
                    value
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                        .collect(),
                )
            }
            // A family we do not model is carried opaquely rather than
            // failing the whole UPDATE
            Some(AttrTypeCode::MpReachNlri) => match split_family(value)?.0 {
                Some(_) => PathAttribute::MpReachNlri(MpReachNlri::from_bytes(value)?),
                None => unknown(),
            },
            Some(AttrTypeCode::MpUnreachNlri) => match split_family(value)?.0 {
                Some(_) => PathAttribute::MpUnreachNlri(MpUnreachNlri::from_bytes(value)?),
                None => unknown(),
            },
            Some(AttrTypeCode::ExtendedCommunities) => {
                if value.len() % 8 != 0 {
                    return Err(malformed(
                        "EXTENDED_COMMUNITIES: length not a multiple of 8",
                    ));
                }
                PathAttribute::ExtendedCommunities(value.to_vec())
            }
            Some(AttrTypeCode::Aggregator) | Some(AttrTypeCode::LargeCommunities) | None => {
                unknown()
            }
        };

        attrs.push(attr);
        rest = &rest[header_len + length..];
    }

    Ok(attrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_attr_flags_parse() {
        // Optional=1, Transitive=1, Partial=0, Extended=0
        let data = [0xC0];
        let (_, flags) = AttrFlags::from_bytes((&data, 0)).unwrap();
        assert!(flags.optional);
        assert!(flags.transitive);
        assert!(!flags.partial);
        assert!(!flags.extended_length);
    }

    #[test]
    fn test_mp_reach_flowspec() {
        // AFI=1 (IPv4), SAFI=133 (FlowSpec), NH_LEN=0, Reserved, NLRI
        // NLRI: length=3, type=5 (dest port), op=0x81, value=80
        let data = [
            0x00, 0x01, // AFI IPv4
            0x85, // SAFI FlowSpec (133)
            0x00, // Next hop length
            0x00, // Reserved
            0x03, 0x05, 0x81, 0x50, // FlowSpec NLRI
        ];

        let mp = MpReachNlri::from_bytes(&data).unwrap();
        assert_eq!(mp.afi, Afi::Ipv4);
        assert_eq!(mp.safi, Safi::FlowSpec);
        assert_eq!(mp.next_hop.len(), 0);

        let flowspecs = mp.parse_flowspec().unwrap();
        assert_eq!(flowspecs.nlris.len(), 1);
    }

    #[test]
    fn test_mp_unreach_flowspec() {
        // AFI=1, SAFI=133, Withdrawn NLRI
        let data = [
            0x00, 0x01, // AFI IPv4
            0x85, // SAFI FlowSpec
            0x03, 0x05, 0x81, 0x50, // FlowSpec NLRI to withdraw
        ];

        let mp = MpUnreachNlri::from_bytes(&data).unwrap();
        assert_eq!(mp.afi, Afi::Ipv4);
        assert_eq!(mp.safi, Safi::FlowSpec);

        let flowspecs = mp.parse_flowspec().unwrap();
        assert_eq!(flowspecs.nlris.len(), 1);
    }

    #[test]
    fn test_malformed_attributes_do_not_panic() {
        // Truncated headers
        assert!(parse_path_attributes(&[0x40]).is_err());
        assert!(parse_path_attributes(&[0x40, 0x01]).is_err());
        assert!(parse_path_attributes(&[0x90, 0x0E, 0x00]).is_err());
        // Declared length runs past the end
        assert!(parse_path_attributes(&[0x40, 0x01, 0x05, 0x00]).is_err());
        assert!(parse_path_attributes(&[0x90, 0x0E, 0xFF, 0xFF, 0x00]).is_err());
        // Wrong fixed lengths: empty ORIGIN, short NEXT_HOP / MED / LOCAL_PREF
        assert!(parse_path_attributes(&[0x40, 0x01, 0x00]).is_err());
        assert!(parse_path_attributes(&[0x40, 0x03, 0x02, 0x0A, 0x00]).is_err());
        assert!(parse_path_attributes(&[0x80, 0x04, 0x01, 0x00]).is_err());
        assert!(parse_path_attributes(&[0x40, 0x05, 0x03, 0x00, 0x00, 0x64]).is_err());
        // Communities with a partial entry
        assert!(parse_path_attributes(&[0xC0, 0x08, 0x03, 0x00, 0x00, 0x01]).is_err());
        assert!(parse_path_attributes(&[0xC0, 0x10, 0x04, 0x80, 0x06, 0x00, 0x00]).is_err());
        // MP attributes too short for AFI/SAFI or next hop
        assert!(parse_path_attributes(&[0x80, 0x0E, 0x02, 0x00, 0x01]).is_err());
        assert!(parse_path_attributes(&[0x80, 0x0E, 0x04, 0x00, 0x01, 0x85, 0x04]).is_err());
        assert!(parse_path_attributes(&[0x80, 0x0F, 0x01, 0x00]).is_err());
    }

    #[test]
    fn test_unknown_family_is_carried_opaquely() {
        // MP_REACH_NLRI for L2VPN/EVPN (AFI 25, SAFI 70) must not fail the UPDATE
        let data = [0x80, 0x0E, 0x05, 0x00, 0x19, 0x46, 0x00, 0x00];
        let attrs = parse_path_attributes(&data).unwrap();
        assert!(matches!(
            attrs[0],
            PathAttribute::Unknown { type_code: 14, .. }
        ));
    }

    #[test]
    fn test_flowspec_vpn_not_parsed() {
        // SAFI 134 carries a route distinguisher we do not model
        let vpn = MpReachNlri::from_bytes(&[0x00, 0x01, 0x86, 0x00, 0x00, 0x03, 0x05, 0x81, 0x50])
            .unwrap();
        assert!(!vpn.is_flowspec());
        assert!(vpn.parse_flowspec().is_err());
    }

    #[test]
    fn test_ipv6_flowspec_uses_ipv6_encoding() {
        // AFI 2: withdraw dest 2001:db8::/32
        let v6 = MpUnreachNlri::from_bytes(&[
            0x00, 0x02, 0x85, 0x07, 0x01, 0x20, 0x00, 0x20, 0x01, 0x0d, 0xb8,
        ])
        .unwrap();
        assert!(v6.is_flowspec());
        let nlris = v6.parse_flowspec().unwrap();
        assert_eq!(nlris.nlris[0].afi, Afi::Ipv6);
    }

    #[test]
    fn test_parse_origin_attr() {
        // Flags=0x40 (transitive), Type=1 (origin), Len=1, Value=0 (IGP)
        let data = [0x40, 0x01, 0x01, 0x00];
        let attrs = parse_path_attributes(&data).unwrap();

        assert_eq!(attrs.len(), 1);
        if let PathAttribute::Origin(origin) = &attrs[0] {
            assert_eq!(*origin, 0);
        } else {
            panic!("expected Origin");
        }
    }

    #[test]
    fn test_parse_mp_reach_attr() {
        // Flags=0x90 (optional, extended), Type=14, Len=9
        // Content: AFI(2) + SAFI(1) + NH_LEN(1) + Reserved(1) + NLRI(4) = 9
        let data = [
            0x90, 0x0E, 0x00, 0x09, // Header with extended length=9
            0x00, 0x01, // AFI IPv4
            0x85, // SAFI FlowSpec
            0x00, // NH len
            0x00, // Reserved
            0x03, 0x05, 0x81, 0x50, // NLRI
        ];

        let attrs = parse_path_attributes(&data).unwrap();
        assert_eq!(attrs.len(), 1);

        if let PathAttribute::MpReachNlri(mp) = &attrs[0] {
            assert_eq!(mp.afi, Afi::Ipv4);
            assert_eq!(mp.safi, Safi::FlowSpec);
        } else {
            panic!("expected MpReachNlri");
        }
    }
}
