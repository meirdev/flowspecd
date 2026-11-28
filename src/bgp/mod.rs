pub mod attributes;
pub mod command;
pub mod flowspec;
pub mod fsm;
pub mod session;
pub mod update_builder;

use deku::prelude::*;
use num_derive::{FromPrimitive, ToPrimitive};
use num_traits::ToPrimitive;

const BGP_VERSION: u8 = 4;
/// Placeholder in 2-octet AS fields for an AS number above 65535 (RFC 6793)
pub const AS_TRANS: u16 = 23456;

/// Optional parameter type carrying capabilities (RFC 5492)
const OPT_PARAM_CAPABILITIES: u8 = 2;
const CAP_MULTIPROTOCOL: u8 = 1;
const CAP_ROUTE_REFRESH: u8 = 2;
const CAP_GRACEFUL_RESTART: u8 = 64;
const CAP_FOUR_OCTET_AS: u8 = 65;

/// Graceful Restart capability, Restart Flags (top four bits of the first
/// two octets): the speaker has restarted (RFC 4724 Section 3)
const GR_FLAG_RESTARTED: u16 = 0x8000;
/// ...and it applies Graceful Restart to NOTIFICATIONs (RFC 8538 Section 2)
const GR_FLAG_NOTIFICATION: u16 = 0x4000;
/// The remaining twelve bits are the Restart Time in seconds
pub const GR_MAX_RESTART_TIME: u16 = 0x0FFF;
/// Per-family flag: forwarding state was preserved
const GR_FAMILY_FORWARDING: u8 = 0x80;

/// Cease subcode: the session is to be fully terminated even where
/// NOTIFICATIONs are otherwise graceful (RFC 8538 Section 3)
pub const CEASE_HARD_RESET: u8 = 9;
const BGP_MARKER: [u8; 16] = [0xFF; 16];
pub const BGP_HEADER_LEN: usize = 19;
/// Maximum BGP message length (RFC 4271 Section 4.1)
pub const BGP_MAX_MESSAGE_LEN: usize = 4096;
/// Maximum IPv4 prefix length in bits
pub const IPV4_MAX_PREFIX_LEN: u8 = 32;
/// Maximum IPv6 prefix length in bits
pub const IPV6_MAX_PREFIX_LEN: u8 = 128;

/// Address Family Identifier (RFC 4760)
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, FromPrimitive, ToPrimitive, DekuRead, DekuWrite,
)]
#[deku(id_type = "u16", endian = "big")]
#[repr(u16)]
pub enum Afi {
    Ipv4 = 1,
    Ipv6 = 2,
}

/// Subsequent Address Family Identifier (RFC 4760)
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromPrimitive, ToPrimitive, DekuRead, DekuWrite)]
#[deku(id_type = "u8")]
#[repr(u8)]
pub enum Safi {
    Unicast = 1,
    Multicast = 2,
    FlowSpec = 133,
    FlowSpecVpn = 134,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, DekuRead, DekuWrite)]
#[deku(id_type = "u8")]
#[repr(u8)]
pub enum MessageType {
    Open = 1,
    Update = 2,
    Notification = 3,
    Keepalive = 4,
    /// RFC 2918
    RouteRefresh = 5,
}

#[derive(Debug, Clone, PartialEq, Eq, DekuRead, DekuWrite)]
pub struct Header {
    #[deku(assert_eq = "BGP_MARKER")]
    pub marker: [u8; 16],
    #[deku(endian = "big")]
    pub length: u16,
    pub message_type: MessageType,
}

#[derive(Debug, Clone, PartialEq, Eq, DekuRead, DekuWrite)]
pub struct Open {
    #[deku(assert_eq = "BGP_VERSION")]
    pub version: u8,
    #[deku(endian = "big")]
    pub my_as: u16,
    #[deku(endian = "big")]
    pub hold_time: u16,
    #[deku(endian = "big")]
    pub bgp_id: u32,
    #[deku(update = "self.opt_params.len()")]
    pub opt_params_len: u8,
    #[deku(count = "opt_params_len")]
    pub opt_params: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, DekuRead, DekuWrite)]
#[deku(id_type = "u8")]
pub enum ErrorCode {
    #[deku(id = "1")]
    MessageHeader,
    #[deku(id = "2")]
    OpenMessage,
    #[deku(id = "3")]
    UpdateMessage,
    #[deku(id = "4")]
    HoldTimerExpired,
    #[deku(id = "5")]
    FiniteStateMachine,
    #[deku(id = "6")]
    Cease,
    /// A code defined after RFC 4271 (e.g. 7, ROUTE-REFRESH Message Error).
    /// A peer's NOTIFICATION is still a NOTIFICATION whatever its code.
    #[deku(id_pat = "_")]
    Unknown(u8),
}

#[derive(Debug, Clone, PartialEq, Eq, DekuRead, DekuWrite)]
pub struct Notification {
    pub error_code: ErrorCode,
    pub error_subcode: u8,
    #[deku(read_all)]
    pub data: Vec<u8>,
}

impl Notification {
    /// Create a new NOTIFICATION message
    pub fn new(error_code: ErrorCode, error_subcode: u8) -> Self {
        Self {
            error_code,
            error_subcode,
            data: vec![],
        }
    }

    /// Create a new NOTIFICATION message with data
    pub fn with_data(error_code: ErrorCode, error_subcode: u8, data: Vec<u8>) -> Self {
        Self {
            error_code,
            error_subcode,
            data,
        }
    }
}

impl std::fmt::Display for Notification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let subcode_desc = match self.error_code {
            ErrorCode::MessageHeader => match self.error_subcode {
                1 => "Connection Not Synchronized",
                2 => "Bad Message Length",
                3 => "Bad Message Type",
                _ => "Unknown",
            },
            ErrorCode::OpenMessage => match self.error_subcode {
                1 => "Unsupported Version Number",
                2 => "Bad Peer AS",
                3 => "Bad BGP Identifier",
                4 => "Unsupported Optional Parameter",
                5 => "Authentication Failure (Deprecated)",
                6 => "Unacceptable Hold Time",
                7 => "Unsupported Capability",
                _ => "Unknown",
            },
            ErrorCode::UpdateMessage => match self.error_subcode {
                1 => "Malformed Attribute List",
                2 => "Unrecognized Well-known Attribute",
                3 => "Missing Well-known Attribute",
                4 => "Attribute Flags Error",
                5 => "Attribute Length Error",
                6 => "Invalid ORIGIN Attribute",
                7 => "AS Routing Loop (Deprecated)",
                8 => "Invalid NEXT_HOP Attribute",
                9 => "Optional Attribute Error",
                10 => "Invalid Network Field",
                11 => "Malformed AS_PATH",
                _ => "Unknown",
            },
            ErrorCode::HoldTimerExpired => "Hold Timer Expired",
            ErrorCode::FiniteStateMachine => match self.error_subcode {
                0 => "Unspecified Error",
                1 => "Receive Unexpected Message in OpenSent State",
                2 => "Receive Unexpected Message in OpenConfirm State",
                3 => "Receive Unexpected Message in Established State",
                _ => "Unknown",
            },
            ErrorCode::Cease => match self.error_subcode {
                1 => "Maximum Number of Prefixes Reached",
                2 => "Administrative Shutdown",
                3 => "Peer De-configured",
                4 => "Administrative Reset",
                5 => "Connection Rejected",
                6 => "Other Configuration Change",
                7 => "Connection Collision Resolution",
                8 => "Out of Resources",
                _ => "Unknown",
            },
            ErrorCode::Unknown(_) => "Unknown",
        };
        write!(
            f,
            "{:?} (subcode {}: {})",
            self.error_code, self.error_subcode, subcode_desc
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, DekuRead, DekuWrite)]
pub struct Prefix {
    #[deku(assert = "*length <= IPV4_MAX_PREFIX_LEN")]
    pub length: u8,
    #[deku(count = "(*length as usize).div_ceil(8)")]
    pub prefix: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, DekuRead, DekuWrite)]
pub struct Update {
    #[deku(
        endian = "big",
        update = "self.withdrawn_routes.iter().map(|p| 1 + p.prefix.len()).sum::<usize>()"
    )]
    pub withdrawn_len: u16,
    #[deku(bytes_read = "withdrawn_len")]
    pub withdrawn_routes: Vec<Prefix>,
    #[deku(endian = "big", update = "self.path_attributes.len()")]
    pub path_attr_len: u16,
    #[deku(count = "path_attr_len")]
    pub path_attributes: Vec<u8>,
    #[deku(read_all)]
    pub nlri: Vec<Prefix>,
}

/// BGP Capability (RFC 5492)
/// Format: code (1 byte) + length (1 byte) + value
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum Capability {
    MultiProtocol { afi: Afi, safi: Safi },
    RouteRefresh,
    FourOctetAs { asn: u32 },
}

impl Capability {
    pub fn multi_protocol(afi: Afi, safi: Safi) -> Self {
        Self::MultiProtocol { afi, safi }
    }

    pub fn ipv4_flowspec() -> Self {
        Self::multi_protocol(Afi::Ipv4, Safi::FlowSpec)
    }

    pub fn ipv6_flowspec() -> Self {
        Self::multi_protocol(Afi::Ipv6, Safi::FlowSpec)
    }

    /// Encode capability as bytes (code + length + value)
    fn to_bytes(&self) -> Vec<u8> {
        match self {
            Capability::MultiProtocol { afi, safi } => {
                let afi_val = afi.to_u16().unwrap();
                let safi_val = safi.to_u8().unwrap();
                vec![
                    0x01,                 // Code: Multiprotocol
                    0x04,                 // Length: 4 bytes
                    (afi_val >> 8) as u8, // AFI high
                    afi_val as u8,        // AFI low
                    0x00,                 // Reserved
                    safi_val,             // SAFI
                ]
            }
            Capability::RouteRefresh => {
                vec![0x02, 0x00] // Code: Route Refresh, Length: 0
            }
            Capability::FourOctetAs { asn } => {
                vec![
                    0x41, // Code: 4-octet AS (65)
                    0x04, // Length: 4 bytes
                    (asn >> 24) as u8,
                    (asn >> 16) as u8,
                    (asn >> 8) as u8,
                    *asn as u8,
                ]
            }
        }
    }

    /// Encode as optional parameter (Type=2)
    fn to_opt_param(&self) -> Vec<u8> {
        let cap_bytes = self.to_bytes();
        let mut out = vec![0x02, cap_bytes.len() as u8];
        out.extend(cap_bytes);
        out
    }
}

impl Header {
    pub fn new(message_type: MessageType, body_len: u16) -> Self {
        Self {
            marker: BGP_MARKER,
            length: BGP_HEADER_LEN as u16 + body_len,
            message_type,
        }
    }
}

/// What a peer announced in the capabilities of its OPEN
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerCapabilities {
    /// Multiprotocol (AFI, SAFI) pairs
    pub families: Vec<(u16, u8)>,
    /// AS number from the 4-octet AS capability, if advertised
    pub four_octet_as: Option<u32>,
    /// The peer handles ROUTE-REFRESH messages (RFC 2918)
    pub route_refresh: bool,
    pub graceful_restart: Option<GracefulRestart>,
}

impl PeerCapabilities {
    pub fn supports(&self, afi: Afi, safi: Safi) -> bool {
        self.families.contains(&(afi as u16, safi as u8))
    }
}

/// A received Graceful Restart capability (RFC 4724 Section 3)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GracefulRestart {
    /// R bit: the peer has restarted
    pub restarted: bool,
    /// N bit: NOTIFICATIONs are handled gracefully (RFC 8538)
    pub notification: bool,
    /// How long the peer expects to take to come back, in seconds
    pub restart_time: u16,
    /// (AFI, SAFI, forwarding state preserved)
    pub families: Vec<(u16, u8, bool)>,
}

impl GracefulRestart {
    /// The peer does Graceful Restart for this family
    pub fn covers(&self, afi: Afi, safi: Safi) -> bool {
        self.families
            .iter()
            .any(|(a, s, _)| (*a, *s) == (afi as u16, safi as u8))
    }

    /// ...and reports that its forwarding state for it was preserved
    pub fn preserved(&self, afi: Afi, safi: Safi) -> bool {
        self.families
            .iter()
            .any(|(a, s, forwarding)| (*a, *s) == (afi as u16, safi as u8) && *forwarding)
    }
}

/// What this speaker offers in its OPEN beyond the FlowSpec families
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpenOptions {
    /// Advertise Graceful Restart with this Restart Time in seconds
    pub graceful_restart_time: Option<u16>,
    /// This is the first session since the process started: set the R bit
    /// and do not claim that state from before was preserved
    pub restarted: bool,
}

/// OPEN message validation error (RFC 4271 Section 6.2)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenValidationError {
    /// Subcode for NOTIFICATION (ErrorCode::OpenMessage)
    pub subcode: u8,
    /// Data to include in NOTIFICATION
    pub data: Vec<u8>,
    /// Human-readable description
    pub description: String,
}

/// UPDATE message validation error (RFC 4271 Section 6.3)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateValidationError {
    /// Subcode for NOTIFICATION (ErrorCode::UpdateMessage)
    pub subcode: u8,
    /// Data to include in NOTIFICATION (often the malformed attribute)
    pub data: Vec<u8>,
    /// Human-readable description
    pub description: String,
}

impl Open {
    pub fn new(my_as: u16, hold_time: u16, bgp_id: u32) -> Self {
        Self {
            version: BGP_VERSION,
            my_as,
            hold_time,
            bgp_id,
            opt_params_len: 0,
            opt_params: vec![],
        }
    }

    /// Create OPEN advertising IPv4/IPv6 FlowSpec and 4-octet AS support.
    ///
    /// Only the FlowSpec families are advertised: this speaker has no use
    /// for unicast routes and should not be sent them.
    pub fn with_flowspec(my_as: u32, hold_time: u16, bgp_id: u32) -> Self {
        Self::build(my_as, hold_time, bgp_id, &OpenOptions::default())
    }

    /// Create the OPEN this speaker sends: IPv4/IPv6 FlowSpec, 4-octet AS,
    /// Route Refresh, and Graceful Restart if `options` asks for it
    pub fn build(my_as: u32, hold_time: u16, bgp_id: u32, options: &OpenOptions) -> Self {
        let mut opt_params = vec![];
        opt_params.extend(Capability::ipv4_flowspec().to_opt_param());
        opt_params.extend(Capability::ipv6_flowspec().to_opt_param());
        opt_params.extend(Capability::RouteRefresh.to_opt_param());
        opt_params.extend(Capability::FourOctetAs { asn: my_as }.to_opt_param());

        if let Some(restart_time) = options.graceful_restart_time {
            let mut flags = GR_FLAG_NOTIFICATION;
            if options.restarted {
                flags |= GR_FLAG_RESTARTED;
            }
            // The routes this speaker advertises are the ones injected by
            // its operator, which it still holds unless it has restarted
            let family_flags = if options.restarted {
                0
            } else {
                GR_FAMILY_FORWARDING
            };
            let mut value = (flags | restart_time.min(GR_MAX_RESTART_TIME))
                .to_be_bytes()
                .to_vec();
            for afi in [Afi::Ipv4, Afi::Ipv6] {
                value.extend_from_slice(&(afi as u16).to_be_bytes());
                value.push(Safi::FlowSpec as u8);
                value.push(family_flags);
            }
            let mut capability = vec![CAP_GRACEFUL_RESTART, value.len() as u8];
            capability.extend(value);
            opt_params.push(OPT_PARAM_CAPABILITIES);
            opt_params.push(capability.len() as u8);
            opt_params.extend(capability);
        }

        Self {
            version: BGP_VERSION,
            // The real AS number travels in the capability
            my_as: u16::try_from(my_as).unwrap_or(AS_TRANS),
            hold_time,
            bgp_id,
            opt_params_len: opt_params.len() as u8,
            opt_params,
        }
    }

    /// Capabilities the sender advertised. Parsing is lenient: a truncated
    /// parameter ends the scan and what was read so far is kept.
    pub fn capabilities(&self) -> PeerCapabilities {
        let mut caps = PeerCapabilities::default();

        let mut params = self.opt_params.as_slice();
        while let [param_type, param_len, rest @ ..] = params {
            let Some(value) = rest.get(..*param_len as usize) else {
                break;
            };
            params = &rest[*param_len as usize..];
            if *param_type != OPT_PARAM_CAPABILITIES {
                continue;
            }

            let mut list = value;
            while let [code, len, rest @ ..] = list {
                let Some(cap) = rest.get(..*len as usize) else {
                    break;
                };
                list = &rest[*len as usize..];
                match (*code, cap) {
                    (CAP_MULTIPROTOCOL, [afi_hi, afi_lo, _reserved, safi]) => {
                        caps.families
                            .push((u16::from_be_bytes([*afi_hi, *afi_lo]), *safi));
                    }
                    (CAP_FOUR_OCTET_AS, [a, b, c, d]) => {
                        caps.four_octet_as = Some(u32::from_be_bytes([*a, *b, *c, *d]));
                    }
                    (CAP_ROUTE_REFRESH, []) => caps.route_refresh = true,
                    // Flags and Restart Time, then four octets per family.
                    // The last instance wins (RFC 4724 Section 3).
                    (CAP_GRACEFUL_RESTART, [hi, lo, families @ ..]) => {
                        let head = u16::from_be_bytes([*hi, *lo]);
                        caps.graceful_restart = Some(GracefulRestart {
                            restarted: head & GR_FLAG_RESTARTED != 0,
                            notification: head & GR_FLAG_NOTIFICATION != 0,
                            restart_time: head & GR_MAX_RESTART_TIME,
                            families: families
                                .chunks_exact(4)
                                .map(|f| {
                                    (
                                        u16::from_be_bytes([f[0], f[1]]),
                                        f[2],
                                        f[3] & GR_FAMILY_FORWARDING != 0,
                                    )
                                })
                                .collect(),
                        });
                    }
                    _ => {}
                }
            }
        }

        caps
    }

    /// The sender's AS number: from the 4-octet AS capability when present,
    /// since the fixed field can only hold AS_TRANS for large numbers
    pub fn asn(&self) -> u32 {
        self.capabilities()
            .four_octet_as
            .unwrap_or(self.my_as as u32)
    }

    /// Validate OPEN message per RFC 4271 Section 6.2
    ///
    /// Returns Ok(()) if valid, or Err with subcode and data for NOTIFICATION
    pub fn validate(&self, my_bgp_id: u32) -> Result<(), OpenValidationError> {
        // Check hold time: must be 0 (no keepalives) or >= 3 seconds
        // Hold time of 1 or 2 is invalid per RFC 4271
        if self.hold_time == 1 || self.hold_time == 2 {
            return Err(OpenValidationError {
                subcode: 6, // Unacceptable Hold Time
                data: vec![],
                description: format!(
                    "Unacceptable hold time: {} (must be 0 or >= 3)",
                    self.hold_time
                ),
            });
        }

        // Check BGP Identifier: cannot be 0.0.0.0
        if self.bgp_id == 0x00000000 {
            return Err(OpenValidationError {
                subcode: 3, // Bad BGP Identifier
                data: vec![],
                description: "Bad BGP Identifier: 0.0.0.0 is not valid".to_string(),
            });
        }

        // Check BGP Identifier: cannot be 255.255.255.255
        if self.bgp_id == 0xFFFFFFFF {
            return Err(OpenValidationError {
                subcode: 3, // Bad BGP Identifier
                data: vec![],
                description: "Bad BGP Identifier: 255.255.255.255 is not valid".to_string(),
            });
        }

        // Check BGP Identifier: cannot be same as our own
        if self.bgp_id == my_bgp_id {
            return Err(OpenValidationError {
                subcode: 3, // Bad BGP Identifier
                data: vec![],
                description: format!(
                    "Bad BGP Identifier: {:08X} is same as local BGP ID",
                    self.bgp_id
                ),
            });
        }

        Ok(())
    }
}

impl Update {
    /// Parse path attributes from raw bytes
    pub fn parse_attributes(&self) -> Result<Vec<attributes::PathAttribute>, DekuError> {
        attributes::parse_path_attributes(&self.path_attributes)
    }

    /// Validate UPDATE message per RFC 4271 Section 6.3
    ///
    /// Returns Ok(parsed_attributes) if valid, or Err with subcode and data for NOTIFICATION
    pub fn validate(&self) -> Result<Vec<attributes::PathAttribute>, UpdateValidationError> {
        // Try to parse attributes - if this fails, it's a malformed attribute list
        let attrs = self.parse_attributes().map_err(|e| UpdateValidationError {
            subcode: 1, // Malformed Attribute List
            data: vec![],
            description: format!("Malformed attribute list: {}", e),
        })?;

        // Validate ORIGIN attribute if present (must be 0=IGP, 1=EGP, or 2=INCOMPLETE)
        for attr in &attrs {
            if let attributes::PathAttribute::Origin(origin) = attr {
                if *origin > 2 {
                    return Err(UpdateValidationError {
                        subcode: 6, // Invalid ORIGIN Attribute
                        data: vec![*origin],
                        description: format!(
                            "Invalid ORIGIN attribute: {} (must be 0, 1, or 2)",
                            origin
                        ),
                    });
                }
            }
        }

        // FlowSpec NLRI must be well-formed (RFC 8955 Section 4.2, RFC 8956 Section 3)
        for attr in &attrs {
            let parsed = match attr {
                attributes::PathAttribute::MpReachNlri(mp) if mp.is_flowspec() => {
                    mp.parse_flowspec()
                }
                attributes::PathAttribute::MpUnreachNlri(mp) if mp.is_flowspec() => {
                    mp.parse_flowspec()
                }
                _ => continue,
            };
            if let Err(e) = parsed {
                return Err(UpdateValidationError {
                    subcode: 9, // Optional Attribute Error
                    data: vec![],
                    description: format!("Malformed FlowSpec NLRI: {}", e),
                });
            }
        }

        Ok(attrs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_header_roundtrip() {
        let header = Header::new(MessageType::Keepalive, 0);
        let bytes = header.to_bytes().unwrap();
        assert_eq!(bytes.len(), BGP_HEADER_LEN);

        let (_, parsed) = Header::from_bytes((&bytes, 0)).unwrap();
        assert_eq!(parsed, header);
    }

    #[test]
    fn test_open_roundtrip() {
        let open = Open::new(65, 180, 0x0A000001);
        let bytes = open.to_bytes().unwrap();

        let (_, parsed) = Open::from_bytes((&bytes, 0)).unwrap();
        assert_eq!(parsed.my_as, 65);
        assert_eq!(parsed.hold_time, 180);
        assert_eq!(parsed.bgp_id, 0x0A000001);
    }

    #[test]
    fn test_prefix_parse() {
        let data = [0x18, 0xC0, 0xA8, 0x01]; // 192.168.1.0/24
        let (_, prefix) = Prefix::from_bytes((&data, 0)).unwrap();
        assert_eq!(prefix.length, 24);
        assert_eq!(prefix.prefix, vec![0xC0, 0xA8, 0x01]);
    }

    #[test]
    fn test_notification_unknown_code_roundtrip() {
        // Code 7 (ROUTE-REFRESH Message Error) is not in RFC 4271
        let (_, n) = Notification::from_bytes((&[7, 1, 0xAA], 0)).unwrap();
        assert_eq!(n.error_code, ErrorCode::Unknown(7));
        assert_eq!(n.to_bytes().unwrap(), vec![7, 1, 0xAA]);
        assert!(n.to_string().contains("Unknown"));

        let cease = Notification::new(ErrorCode::Cease, 2);
        assert_eq!(cease.to_bytes().unwrap(), vec![6, 2]);
    }

    #[test]
    fn test_open_capabilities_roundtrip() {
        let open = Open::with_flowspec(65001, 180, 0x0A000001);
        let caps = open.capabilities();
        assert!(caps.supports(Afi::Ipv4, Safi::FlowSpec));
        assert!(caps.supports(Afi::Ipv6, Safi::FlowSpec));
        assert!(!caps.supports(Afi::Ipv4, Safi::Unicast));
        assert_eq!(caps.four_octet_as, Some(65001));
        assert_eq!(open.asn(), 65001);
    }

    #[test]
    fn test_open_graceful_restart_capability() {
        // Not offered unless asked for
        assert_eq!(Open::with_flowspec(65001, 180, 1).capabilities().graceful_restart, None);
        assert!(Open::with_flowspec(65001, 180, 1).capabilities().route_refresh);

        let offer = |restarted| {
            Open::build(
                65001,
                180,
                1,
                &OpenOptions {
                    graceful_restart_time: Some(120),
                    restarted,
                },
            )
        };

        // A reconnect: no R bit, and the routes we hold are still there
        let open = offer(false);
        let (_, parsed) = Open::from_bytes((&open.to_bytes().unwrap(), 0)).unwrap();
        let gr = parsed.capabilities().graceful_restart.unwrap();
        assert!(!gr.restarted);
        assert!(gr.notification);
        assert_eq!(gr.restart_time, 120);
        assert_eq!(gr.families, vec![(1, 133, true), (2, 133, true)]);
        assert!(gr.covers(Afi::Ipv6, Safi::FlowSpec) && gr.preserved(Afi::Ipv6, Safi::FlowSpec));
        assert!(!gr.covers(Afi::Ipv4, Safi::Unicast));

        // First session after a start: R bit, nothing preserved
        let gr = offer(true).capabilities().graceful_restart.unwrap();
        assert!(gr.restarted);
        assert!(gr.covers(Afi::Ipv4, Safi::FlowSpec));
        assert!(!gr.preserved(Afi::Ipv4, Safi::FlowSpec));
    }

    #[test]
    fn test_graceful_restart_capability_parsing() {
        let with_cap = |cap: &[u8]| {
            let mut open = Open::new(65002, 90, 0x0A000002);
            open.opt_params = vec![2, cap.len() as u8];
            open.opt_params.extend_from_slice(cap);
            open.capabilities().graceful_restart
        };

        // R and N set, time 0xFFF, one family with F
        let gr = with_cap(&[64, 6, 0xCF, 0xFF, 0, 1, 133, 0x80]).unwrap();
        assert!(gr.restarted && gr.notification);
        assert_eq!(gr.restart_time, 4095);
        assert_eq!(gr.families, vec![(1, 133, true)]);

        // No families: a helper-only peer
        let gr = with_cap(&[64, 2, 0x00, 0x78]).unwrap();
        assert_eq!((gr.restart_time, gr.families.len()), (120, 0));
        assert!(!gr.restarted && !gr.notification);

        // The last instance wins
        let gr = with_cap(&[64, 2, 0x00, 0x0A, 64, 2, 0x00, 0x14]).unwrap();
        assert_eq!(gr.restart_time, 20);

        // Too short to hold flags and time: not a capability
        assert_eq!(with_cap(&[64, 1, 0x00]), None);
    }

    #[test]
    fn test_open_four_octet_as() {
        let open = Open::with_flowspec(4_200_000_001, 180, 0x0A000001);
        assert_eq!(open.my_as, AS_TRANS);
        assert_eq!(open.asn(), 4_200_000_001);
        // The wire form survives a round trip
        let (_, parsed) = Open::from_bytes((&open.to_bytes().unwrap(), 0)).unwrap();
        assert_eq!(parsed.asn(), 4_200_000_001);
    }

    #[test]
    fn test_open_capabilities_lenient() {
        // No capabilities at all: 2-octet AS from the fixed field
        let plain = Open::new(65002, 90, 0x0A000002);
        assert_eq!(plain.capabilities(), PeerCapabilities::default());
        assert_eq!(plain.asn(), 65002);

        // Several capabilities in one parameter, an unknown one, then a
        // truncated one: what parses is kept
        let mut open = Open::new(65002, 90, 0x0A000002);
        open.opt_params = vec![
            2, 14, // capabilities parameter, 14 bytes
            1, 4, 0, 1, 0, 133, // MP IPv4 FlowSpec
            2, 0, // route refresh
            65, 4, 0, 1, 0, 0, // 4-octet AS 65536
            2, 9, 1, 4, 0, 2, // parameter claims 9 bytes, has 4
        ];
        let caps = open.capabilities();
        assert_eq!(caps.families, vec![(1, 133)]);
        assert_eq!(caps.four_octet_as, Some(65536));
    }

    #[test]
    fn test_prefix_rejects_length_over_32() {
        // Length 33 is not a valid IPv4 prefix; 255 used to overflow the byte count
        assert!(Prefix::from_bytes((&[33, 1, 2, 3, 4, 5], 0)).is_err());
        assert!(Prefix::from_bytes((&[255, 1, 2, 3, 4], 0)).is_err());
    }

    #[test]
    fn test_prefix_truncated() {
        assert!(Prefix::from_bytes((&[24, 0xC0, 0xA8], 0)).is_err());
    }

    #[test]
    fn test_update_large_unicast_withdraw_is_valid() {
        // 30 withdrawn /24s and no attributes is a legitimate UPDATE
        let mut body = vec![0x00, 120];
        for _ in 0..30 {
            body.extend_from_slice(&[24, 10, 0, 0]);
        }
        body.extend_from_slice(&[0x00, 0x00]);
        let (_, update) = Update::from_bytes((&body, 0)).unwrap();
        assert_eq!(update.withdrawn_routes.len(), 30);
        assert!(update.validate().is_ok());
    }

    #[test]
    fn test_update_validation_malformed_flowspec() {
        // MP_REACH_NLRI IPv4 FlowSpec whose NLRI claims 9 bytes but carries 3
        let update = Update {
            withdrawn_len: 0,
            withdrawn_routes: vec![],
            path_attr_len: 12,
            path_attributes: vec![
                0x80, 0x0E, 0x09, 0x00, 0x01, 0x85, 0x00, 0x00, 0x09, 0x05, 0x81, 0x50,
            ],
            nlri: vec![],
        };
        let err = update.validate().unwrap_err();
        assert_eq!(err.subcode, 9);
    }

    #[test]
    fn test_update_validation_attr_length_overrun() {
        // ORIGIN claims 5 bytes but only 1 follows (used to panic)
        let update = Update {
            withdrawn_len: 0,
            withdrawn_routes: vec![],
            path_attr_len: 4,
            path_attributes: vec![0x40, 0x01, 0x05, 0x00],
            nlri: vec![],
        };
        assert_eq!(update.validate().unwrap_err().subcode, 1);
    }

    #[test]
    fn test_open_validation_valid() {
        let open = Open::new(65001, 180, 0x0A000002);
        let my_bgp_id = 0x0A000001;
        assert!(open.validate(my_bgp_id).is_ok());
    }

    #[test]
    fn test_open_validation_hold_time_zero() {
        // Hold time 0 is valid (means no keepalives)
        let open = Open::new(65001, 0, 0x0A000002);
        let my_bgp_id = 0x0A000001;
        assert!(open.validate(my_bgp_id).is_ok());
    }

    #[test]
    fn test_open_validation_hold_time_invalid() {
        // Hold time 1 is invalid
        let open = Open::new(65001, 1, 0x0A000002);
        let my_bgp_id = 0x0A000001;
        let err = open.validate(my_bgp_id).unwrap_err();
        assert_eq!(err.subcode, 6); // Unacceptable Hold Time

        // Hold time 2 is invalid
        let open = Open::new(65001, 2, 0x0A000002);
        let err = open.validate(my_bgp_id).unwrap_err();
        assert_eq!(err.subcode, 6);

        // Hold time 3 is valid
        let open = Open::new(65001, 3, 0x0A000002);
        assert!(open.validate(my_bgp_id).is_ok());
    }

    #[test]
    fn test_open_validation_bad_bgp_id_zero() {
        let open = Open::new(65001, 180, 0x00000000);
        let my_bgp_id = 0x0A000001;
        let err = open.validate(my_bgp_id).unwrap_err();
        assert_eq!(err.subcode, 3); // Bad BGP Identifier
    }

    #[test]
    fn test_open_validation_bad_bgp_id_broadcast() {
        let open = Open::new(65001, 180, 0xFFFFFFFF);
        let my_bgp_id = 0x0A000001;
        let err = open.validate(my_bgp_id).unwrap_err();
        assert_eq!(err.subcode, 3); // Bad BGP Identifier
    }

    #[test]
    fn test_open_validation_same_bgp_id() {
        let open = Open::new(65001, 180, 0x0A000001);
        let my_bgp_id = 0x0A000001; // Same as peer's
        let err = open.validate(my_bgp_id).unwrap_err();
        assert_eq!(err.subcode, 3); // Bad BGP Identifier
    }

    #[test]
    fn test_update_validation_valid() {
        // Valid UPDATE with ORIGIN=0 (IGP)
        let update = Update {
            withdrawn_len: 0,
            withdrawn_routes: vec![],
            path_attr_len: 4,
            path_attributes: vec![0x40, 0x01, 0x01, 0x00], // ORIGIN=IGP
            nlri: vec![],
        };
        assert!(update.validate().is_ok());
    }

    #[test]
    fn test_update_validation_invalid_origin() {
        // Invalid UPDATE with ORIGIN=5 (invalid)
        let update = Update {
            withdrawn_len: 0,
            withdrawn_routes: vec![],
            path_attr_len: 4,
            path_attributes: vec![0x40, 0x01, 0x01, 0x05], // ORIGIN=5 (invalid)
            nlri: vec![],
        };
        let err = update.validate().unwrap_err();
        assert_eq!(err.subcode, 6); // Invalid ORIGIN Attribute
        assert_eq!(err.data, vec![5]); // Contains the invalid value
    }

    #[test]
    fn test_update_validation_empty() {
        // Empty UPDATE (valid - used for keepalive-like behavior)
        let update = Update {
            withdrawn_len: 0,
            withdrawn_routes: vec![],
            path_attr_len: 0,
            path_attributes: vec![],
            nlri: vec![],
        };
        assert!(update.validate().is_ok());
    }

    #[test]
    fn test_update_validation_malformed() {
        // Malformed attributes (truncated)
        let update = Update {
            withdrawn_len: 0,
            withdrawn_routes: vec![],
            path_attr_len: 10,
            path_attributes: vec![0x40, 0x01], // Truncated - missing length and value
            nlri: vec![],
        };
        let err = update.validate().unwrap_err();
        assert_eq!(err.subcode, 1); // Malformed Attribute List
    }
}
