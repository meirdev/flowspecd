//! FlowSpec command syntax (modelled on ExaBGP's)
//!
//! ```text
//! announce flowspec source 10.0.0.0/24 destination-port =80 protocol =tcp then discard
//! withdraw flowspec source 10.0.0.0/24 destination-port =80 protocol =tcp
//! refresh
//! shutdown
//! ```
//!
//! After `then` come one or more actions: `discard`, `accept`, `continue`,
//! `sample`, `rate-limit <bytes/s>`, `mark <dscp>`, `redirect <asn>:<value>`.
//!
//! `refresh` asks the peer to send its FlowSpec routes again.
//!
//! Numeric fields (`protocol`, `port`, `destination-port`, `source-port`,
//! `icmp-type`, `icmp-code`, `packet-length`, `dscp`, `flow-label`) take one
//! value or a bracketed list of alternatives. A value is one or more terms
//! joined by `&` (AND); a term is `=`, `!=`, `<`, `<=`, `>`, `>=` and a
//! number:
//!
//! ```text
//! destination-port =80
//! destination-port >=1024&<=2000
//! destination-port [ =80 =443 >=8000&<=8080 ]
//! protocol !=tcp
//! ```
//!
//! Bitmask fields (`tcp-flags`, `fragment`) work the same way with flag
//! names. A term is names joined by `+`. Plain, it matches if any of them
//! is set; with `=` if all are set; with `!` if none is set; with `!=` if at
//! least one is clear:
//!
//! ```text
//! tcp-flags syn                  SYN set
//! tcp-flags =syn+ack             SYN and ACK set
//! tcp-flags =syn&!ack            SYN set and ACK clear
//! tcp-flags [ syn rst ]          SYN or RST set
//! fragment [ first-fragment last-fragment ]
//! fragment not-a-fragment
//! ```
//!
//! [`FlowSpecNlri`]'s `Display` prints a rule in this same syntax.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use super::flowspec::{
    BitmaskMatch, BitmaskOp, Component, FlowSpecNlri, NumericMatch, NumericOp, PrefixV6,
    TrafficAction,
};
use super::{Afi, Prefix, IPV6_MAX_PREFIX_LEN};

/// Command received from the pipe - can be FlowSpec or control command
#[derive(Debug, Clone)]
pub enum PipeCommand {
    /// FlowSpec announce/withdraw command
    FlowSpec(Command),
    /// Graceful shutdown - sends NOTIFICATION and closes session
    Shutdown,
    /// Ask the peer to send its FlowSpec routes again (ROUTE-REFRESH)
    Refresh,
}

/// Command operation type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Announce,
    Withdraw,
}

/// Parsed FlowSpec command
#[derive(Debug, Clone)]
pub struct Command {
    pub operation: Operation,
    pub flowspec: FlowSpecNlri,
    /// Traffic actions after `then`, in the order given; empty if there
    /// was no `then`
    pub actions: Vec<TrafficAction>,
}

/// Parse error
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    EmptyInput,
    UnknownCommand(String),
    MissingFlowspecKeyword,
    NoComponents,
    DuplicateField(String),
    InvalidPrefix(String),
    InvalidProtocol(String),
    InvalidTcpFlags(String),
    InvalidFragment(String),
    InvalidAction(String),
    MissingValue(String),
    InvalidNumber(String),
    OutOfRange(String),
    UnknownField(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::EmptyInput => write!(f, "empty input"),
            ParseError::UnknownCommand(s) => write!(f, "unknown command: {}", s),
            ParseError::MissingFlowspecKeyword => write!(f, "missing 'flowspec' keyword"),
            ParseError::NoComponents => write!(f, "rule has no match fields"),
            ParseError::DuplicateField(s) => write!(f, "field given twice: {}", s),
            ParseError::InvalidPrefix(s) => write!(f, "invalid prefix: {}", s),
            ParseError::InvalidProtocol(s) => write!(f, "invalid protocol: {}", s),
            ParseError::InvalidTcpFlags(s) => write!(f, "invalid tcp flags: {}", s),
            ParseError::InvalidFragment(s) => write!(f, "invalid fragment type: {}", s),
            ParseError::InvalidAction(s) => write!(f, "invalid action: {}", s),
            ParseError::MissingValue(s) => write!(f, "missing value for: {}", s),
            ParseError::InvalidNumber(s) => write!(f, "invalid number: {}", s),
            ParseError::OutOfRange(s) => write!(f, "value out of range: {}", s),
            ParseError::UnknownField(s) => write!(f, "unknown field: {}", s),
        }
    }
}

impl std::error::Error for ParseError {}

/// A numeric match field: keyword, largest value, how values are encoded
struct NumericField {
    name: &'static str,
    max: u64,
    /// Fixed value width as operator length code, or `None` for the
    /// smallest that fits
    width: Option<u8>,
    /// Symbolic names accepted in place of a number
    names: &'static [(&'static str, u64)],
    build: fn(Vec<NumericMatch>) -> Component,
}

const PROTOCOL_NAMES: &[(&str, u64)] = &[
    ("icmp", 1),
    ("tcp", 6),
    ("udp", 17),
    ("gre", 47),
    ("esp", 50),
    ("ah", 51),
    ("icmpv6", 58),
    ("ipv6-icmp", 58),
    ("sctp", 132),
];

const NUMERIC_FIELDS: &[NumericField] = &[
    NumericField {
        name: "protocol",
        max: 0xFF,
        width: None,
        names: PROTOCOL_NAMES,
        build: Component::IpProtocol,
    },
    NumericField {
        name: "next-header",
        max: 0xFF,
        width: None,
        names: PROTOCOL_NAMES,
        build: Component::IpProtocol,
    },
    NumericField {
        name: "port",
        max: 0xFFFF,
        width: None,
        names: &[],
        build: Component::Port,
    },
    NumericField {
        name: "destination-port",
        max: 0xFFFF,
        width: None,
        names: &[],
        build: Component::DestinationPort,
    },
    NumericField {
        name: "source-port",
        max: 0xFFFF,
        width: None,
        names: &[],
        build: Component::SourcePort,
    },
    NumericField {
        name: "icmp-type",
        max: 0xFF,
        width: None,
        names: &[],
        build: Component::IcmpType,
    },
    NumericField {
        name: "icmp-code",
        max: 0xFF,
        width: None,
        names: &[],
        build: Component::IcmpCode,
    },
    NumericField {
        name: "packet-length",
        max: 0xFFFF,
        width: None,
        names: &[],
        build: Component::PacketLength,
    },
    NumericField {
        name: "dscp",
        max: 0x3F,
        width: None,
        names: &[],
        build: Component::Dscp,
    },
    // "SHOULD be encoded as 4-octet quantities" (RFC 8956 Section 3.7)
    NumericField {
        name: "flow-label",
        max: 0xF_FFFF,
        width: Some(2),
        names: &[],
        build: Component::FlowLabel,
    },
];

/// A bitmask match field: keyword, flag names, error constructor
struct BitmaskField {
    name: &'static str,
    /// Bits the field has; raw `0x..` values may not set any other
    bits: u64,
    flags: &'static [(&'static str, u64)],
    /// Names standing for a whole term: (name, not, match, value)
    aliases: &'static [(&'static str, bool, bool, u64)],
    invalid: fn(String) -> ParseError,
    build: fn(Vec<BitmaskMatch>) -> Component,
}

const TCP_FLAGS: BitmaskField = BitmaskField {
    name: "tcp-flags",
    bits: 0x0FFF,
    flags: &[
        ("fin", 0x01),
        ("syn", 0x02),
        ("rst", 0x04),
        ("psh", 0x08),
        ("push", 0x08),
        ("ack", 0x10),
        ("urg", 0x20),
        ("urgent", 0x20),
        ("ece", 0x40),
        ("cwr", 0x80),
    ],
    aliases: &[],
    invalid: ParseError::InvalidTcpFlags,
    build: Component::TcpFlags,
};

const FRAGMENT: BitmaskField = BitmaskField {
    name: "fragment",
    bits: 0x0F,
    flags: &[
        ("dont-fragment", 0x01),
        ("is-fragment", 0x02),
        ("first-fragment", 0x04),
        ("last-fragment", 0x08),
    ],
    // An unfragmented packet is none of: later fragment, first, last
    aliases: &[("not-a-fragment", true, false, 0x0E)],
    invalid: ParseError::InvalidFragment,
    build: Component::Fragment,
};

const BITMASK_FIELDS: &[&BitmaskField] = &[&TCP_FLAGS, &FRAGMENT];

/// Parse a pipe command (FlowSpec or control command)
pub fn parse_pipe_command(line: &str) -> Result<PipeCommand, ParseError> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Err(ParseError::EmptyInput);
    }

    match line
        .split_whitespace()
        .next()
        .map(str::to_lowercase)
        .as_deref()
    {
        Some("shutdown") | Some("stop") => Ok(PipeCommand::Shutdown),
        Some("refresh") => Ok(PipeCommand::Refresh),
        _ => parse_command(line).map(PipeCommand::FlowSpec),
    }
}

/// Parse a command line into a Command struct
pub fn parse_command(line: &str) -> Result<Command, ParseError> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Err(ParseError::EmptyInput);
    }

    // Brackets are tokens of their own however they are spaced
    let spaced = line.to_lowercase().replace('[', " [ ").replace(']', " ] ");
    let tokens: Vec<&str> = spaced.split_whitespace().collect();

    let operation = match tokens.first().copied() {
        Some("announce") => Operation::Announce,
        Some("withdraw") => Operation::Withdraw,
        Some(other) => return Err(ParseError::UnknownCommand(other.to_string())),
        None => return Err(ParseError::EmptyInput),
    };
    if tokens.get(1) != Some(&"flowspec") {
        return Err(ParseError::MissingFlowspecKeyword);
    }

    let (flowspec, rest) = parse_match(&tokens[2..])?;
    let actions = match rest {
        [] => Vec::new(),
        [_then] => return Err(ParseError::MissingValue("then".to_string())),
        [_then, actions @ ..] => parse_actions(actions)?,
    };

    Ok(Command {
        operation,
        flowspec,
        actions,
    })
}

/// Parse one field and its value(s) from the tokens after the field name.
/// Returns the component and the tokens that follow it.
fn parse_component<'a, 'b>(
    field: &str,
    rest: &'a [&'b str],
) -> Result<(Component, &'a [&'b str]), ParseError> {
    if field == "source" || field == "destination" {
        let (&value, rest) = rest
            .split_first()
            .filter(|(value, _)| **value != "then")
            .ok_or_else(|| ParseError::MissingValue(field.to_string()))?;
        let component = match (field, value.contains(':')) {
            ("source", false) => Component::SourcePrefix(parse_prefix(value)?),
            ("source", true) => Component::SourcePrefixV6(parse_prefix_v6(value)?),
            (_, false) => Component::DestinationPrefix(parse_prefix(value)?),
            (_, true) => Component::DestinationPrefixV6(parse_prefix_v6(value)?),
        };
        Ok((component, rest))
    } else if let Some(spec) = NUMERIC_FIELDS.iter().find(|f| f.name == field) {
        let (values, rest) = take_values(field, rest)?;
        Ok(((spec.build)(parse_numeric_values(spec, values)?), rest))
    } else if let Some(spec) = BITMASK_FIELDS.iter().find(|f| f.name == field) {
        let (values, rest) = take_values(field, rest)?;
        Ok(((spec.build)(parse_bitmask_values(spec, values)?), rest))
    } else {
        Err(ParseError::UnknownField(field.to_string()))
    }
}

/// The address family of a rule: it follows the prefixes, and a rule
/// without any is IPv4
fn address_family(components: &[Component]) -> Result<Afi, ParseError> {
    let is_v6 = |c: &Component| {
        matches!(
            c,
            Component::DestinationPrefixV6(_)
                | Component::SourcePrefixV6(_)
                | Component::FlowLabel(_)
        )
    };
    let is_v4 = |c: &Component| {
        matches!(
            c,
            Component::DestinationPrefix(_) | Component::SourcePrefix(_)
        )
    };
    let afi = if components.iter().any(is_v6) {
        if components.iter().any(is_v4) {
            return Err(ParseError::InvalidPrefix(
                "IPv4 and IPv6 components in one rule".to_string(),
            ));
        }
        Afi::Ipv6
    } else {
        Afi::Ipv4
    };

    // IPv6 has no Don't Fragment bit; its position must be sent as zero
    // (RFC 8956 Section 3.6)
    if afi == Afi::Ipv6 {
        for component in components {
            if let Component::Fragment(matches) = component {
                if matches.iter().any(|m| m.value & 0x01 != 0) {
                    return Err(ParseError::InvalidFragment(
                        "dont-fragment does not exist in IPv6".to_string(),
                    ));
                }
            }
        }
    }

    Ok(afi)
}

/// Parse match fields up to `then` or the end; returns what follows
fn parse_match<'a, 'b>(
    mut tokens: &'a [&'b str],
) -> Result<(FlowSpecNlri, &'a [&'b str]), ParseError> {
    let mut components: Vec<Component> = Vec::new();

    while let Some((&field, rest)) = tokens.split_first() {
        if field == "then" {
            break;
        }

        let (component, rest) = parse_component(field, rest)?;
        tokens = rest;

        // Repeating a numeric or bitmask field adds alternatives (OR)
        match components
            .iter_mut()
            .find(|c| c.type_code() == component.type_code())
        {
            None => components.push(component),
            Some(existing) => merge(existing, component)
                .map_err(|_| ParseError::DuplicateField(field.to_string()))?,
        }
    }

    if components.is_empty() {
        // Would match every packet; ask for 0.0.0.0/0 explicitly instead
        return Err(ParseError::NoComponents);
    }

    let afi = address_family(&components)?;

    // Wire order, so the text form and the encoding agree
    components.sort_by_key(Component::type_code);
    fix_end_bits(&mut components);

    Ok((FlowSpecNlri { afi, components }, tokens))
}

/// Append the matches of `new` to `existing` (same component type)
fn merge(existing: &mut Component, new: Component) -> Result<(), ()> {
    use Component::*;
    match (existing, new) {
        (IpProtocol(a), IpProtocol(b))
        | (Port(a), Port(b))
        | (DestinationPort(a), DestinationPort(b))
        | (SourcePort(a), SourcePort(b))
        | (IcmpType(a), IcmpType(b))
        | (IcmpCode(a), IcmpCode(b))
        | (PacketLength(a), PacketLength(b))
        | (Dscp(a), Dscp(b))
        | (FlowLabel(a), FlowLabel(b)) => a.extend(b),
        (TcpFlags(a), TcpFlags(b)) | (Fragment(a), Fragment(b)) => a.extend(b),
        // A second prefix for the same direction is a contradiction
        _ => return Err(()),
    }
    Ok(())
}

/// Set the end-of-list bit on the last match of each component only
fn fix_end_bits(components: &mut [Component]) {
    use Component::*;
    for component in components {
        match component {
            IpProtocol(m) | Port(m) | DestinationPort(m) | SourcePort(m) | IcmpType(m)
            | IcmpCode(m) | PacketLength(m) | Dscp(m) | FlowLabel(m) => {
                let last = m.len().saturating_sub(1);
                for (i, entry) in m.iter_mut().enumerate() {
                    entry.op.end = i == last;
                }
            }
            TcpFlags(m) | Fragment(m) => {
                let last = m.len().saturating_sub(1);
                for (i, entry) in m.iter_mut().enumerate() {
                    entry.op.end = i == last;
                }
            }
            DestinationPrefix(_) | SourcePrefix(_) | DestinationPrefixV6(_) | SourcePrefixV6(_) => {
            }
        }
    }
}

/// Take a field's value: one token, or the tokens between `[` and `]`
fn take_values<'a, 'b>(
    field: &str,
    tokens: &'a [&'b str],
) -> Result<(&'a [&'b str], &'a [&'b str]), ParseError> {
    let missing = || ParseError::MissingValue(field.to_string());

    match tokens.split_first() {
        None => Err(missing()),
        Some((&"[", rest)) => {
            let close = rest.iter().position(|t| *t == "]").ok_or_else(missing)?;
            if close == 0 {
                return Err(missing());
            }
            Ok((&rest[..close], &rest[close + 1..]))
        }
        Some((&"]", _)) | Some((&"then", _)) => Err(missing()),
        Some(_) => Ok((&tokens[..1], &tokens[1..])),
    }
}

/// Parse numeric alternatives; each is terms joined by `&`
fn parse_numeric_values(
    field: &NumericField,
    values: &[&str],
) -> Result<Vec<NumericMatch>, ParseError> {
    let mut matches = Vec::new();

    for value in values {
        for (i, term) in value.split('&').enumerate() {
            let (lt, gt, eq, operand) = match term {
                "true" => (true, true, true, "0"),
                "false" => (false, false, false, "0"),
                _ => {
                    let (lt, gt, eq, rest) = split_operator(term);
                    (lt, gt, eq, rest)
                }
            };

            let number = match field.names.iter().find(|(name, _)| *name == operand) {
                Some((_, number)) => *number,
                None => operand.parse::<u64>().map_err(|_| {
                    if field.names.is_empty() {
                        ParseError::InvalidNumber(term.to_string())
                    } else {
                        ParseError::InvalidProtocol(term.to_string())
                    }
                })?,
            };
            if number > field.max {
                return Err(ParseError::OutOfRange(format!(
                    "{} {} (maximum {})",
                    field.name, number, field.max
                )));
            }

            let len = field.width.unwrap_or(match number {
                0..=0xFF => 0,
                0x100..=0xFFFF => 1,
                _ => 2,
            });
            matches.push(NumericMatch {
                op: NumericOp {
                    end: false,
                    and: i > 0,
                    len,
                    reserved: false,
                    lt,
                    gt,
                    eq,
                },
                value: number,
            });
        }
    }

    Ok(matches)
}

/// Split a comparison operator off a term: (lt, gt, eq, operand).
/// No operator means equality.
fn split_operator(term: &str) -> (bool, bool, bool, &str) {
    const OPERATORS: &[(&str, (bool, bool, bool))] = &[
        (">=", (false, true, true)),
        ("<=", (true, false, true)),
        ("!=", (true, true, false)),
        (">", (false, true, false)),
        ("<", (true, false, false)),
        ("=", (false, false, true)),
    ];
    for (symbol, (lt, gt, eq)) in OPERATORS {
        if let Some(rest) = term.strip_prefix(symbol) {
            return (*lt, *gt, *eq, rest);
        }
    }
    (false, false, true, term)
}

/// Parse bitmask alternatives; each is terms joined by `&`, a term being
/// an optional `!` and/or `=` and flag names joined by `+`
fn parse_bitmask_values(
    field: &BitmaskField,
    values: &[&str],
) -> Result<Vec<BitmaskMatch>, ParseError> {
    let mut matches = Vec::new();

    for value in values {
        for (i, term) in value.split('&').enumerate() {
            let (not, match_, bits) = match field.aliases.iter().find(|(name, ..)| *name == term) {
                Some((_, not, match_, bits)) => (*not, *match_, *bits),
                None => {
                    let (not, rest) = match term.strip_prefix('!') {
                        Some(rest) => (true, rest),
                        None => (false, term),
                    };
                    let (match_, rest) = match rest.strip_prefix('=') {
                        Some(rest) => (true, rest),
                        None => (false, rest),
                    };
                    let mut bits = 0;
                    for name in rest.split('+') {
                        bits |= parse_flag(field, name)
                            .ok_or_else(|| (field.invalid)(term.to_string()))?;
                    }
                    (not, match_, bits)
                }
            };

            matches.push(BitmaskMatch {
                op: BitmaskOp {
                    end: false,
                    and: i > 0,
                    len: if bits > 0xFF { 1 } else { 0 },
                    reserved: 0,
                    not,
                    match_,
                },
                value: bits,
            });
        }
    }

    Ok(matches)
}

/// A flag by name, or raw bits as `0x..`
fn parse_flag(field: &BitmaskField, name: &str) -> Option<u64> {
    if let Some((_, bits)) = field.flags.iter().find(|(flag, _)| *flag == name) {
        return Some(*bits);
    }
    let hex = name.strip_prefix("0x")?;
    u64::from_str_radix(hex, 16)
        .ok()
        .filter(|bits| bits & !field.bits == 0)
}

/// Parse an IPv6 prefix: "2001:db8::/32", or "addr/length/offset" to match
/// only address bits `offset..length` (RFC 8956 Section 3.1)
fn parse_prefix_v6(s: &str) -> Result<PrefixV6, ParseError> {
    let invalid = || ParseError::InvalidPrefix(s.to_string());

    let mut parts = s.split('/');
    let addr: Ipv6Addr = parts
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let length: u8 = parts
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let offset: u8 = match parts.next() {
        Some(o) => o.parse().map_err(|_| invalid())?,
        None => 0,
    };
    let match_all = length == 0 && offset == 0;
    if parts.next().is_some() || length > IPV6_MAX_PREFIX_LEN || (offset >= length && !match_all) {
        return Err(invalid());
    }

    // Left-align bits offset..length and clear everything after them
    let bits = (length - offset) as u32;
    let aligned = u128::from(addr).checked_shl(offset as u32).unwrap_or(0);
    let masked = match bits {
        0 => 0,
        bits => aligned & (u128::MAX << (128 - bits)),
    };
    let pattern = masked.to_be_bytes()[..PrefixV6::pattern_len(length, offset)].to_vec();

    Ok(PrefixV6 {
        length,
        offset,
        pattern,
    })
}

/// Parse an IPv4 prefix (e.g., "10.0.0.0/24")
fn parse_prefix(s: &str) -> Result<Prefix, ParseError> {
    let parts: Vec<&str> = s.split('/').collect();
    if parts.len() != 2 {
        return Err(ParseError::InvalidPrefix(s.to_string()));
    }

    let length: u8 = parts[1]
        .parse()
        .map_err(|_| ParseError::InvalidPrefix(s.to_string()))?;
    if length > super::IPV4_MAX_PREFIX_LEN {
        return Err(ParseError::InvalidPrefix(s.to_string()));
    }

    let octets: Vec<&str> = parts[0].split('.').collect();
    if octets.len() != 4 {
        return Err(ParseError::InvalidPrefix(s.to_string()));
    }

    let mut prefix_bytes = Vec::new();
    let bytes_needed = (length as usize).div_ceil(8);

    for (i, octet) in octets.iter().enumerate() {
        if i >= bytes_needed {
            break;
        }
        let byte: u8 = octet
            .parse()
            .map_err(|_| ParseError::InvalidPrefix(s.to_string()))?;
        prefix_bytes.push(byte);
    }

    Ok(Prefix {
        length,
        prefix: prefix_bytes,
    })
}

/// Parse the actions after `then`: one or more of
///
/// ```text
/// discard               drop matching traffic (a rate of zero)
/// accept                accept and stop evaluating further rules
/// continue              go on to the rules that follow (sets the T bit)
/// sample                report a sample of the matching packets (the S bit)
/// rate-limit <bytes/s>  drop what exceeds the rate
/// mark <dscp>           rewrite the DSCP field
/// redirect <asn>:<n>    route-target redirect
/// ```
///
/// for example `then mark 46 continue`, `then rate-limit 8000 mark 10` or
/// `then discard sample`.
fn parse_actions(mut tokens: &[&str]) -> Result<Vec<TrafficAction>, ParseError> {
    let mut actions = Vec::new();
    // Where the traffic-action community is in `actions`, and what set it
    let mut traffic_action: Option<usize> = None;
    let mut terminal: Option<&str> = None;
    let mut sample = false;

    while let Some((&keyword, rest)) = tokens.split_first() {
        // The value of keywords that take one
        let value = || {
            rest.first()
                .copied()
                .ok_or_else(|| ParseError::MissingValue(keyword.to_string()))
        };
        let mut used = 1;

        match keyword {
            "discard" | "drop" => actions.push(TrafficAction::RateBytes {
                as_number: 0,
                rate: 0.0,
            }),
            // All three are the traffic-action community, of which a rule
            // carries one: `continue` sets its T bit, so the rules that
            // follow apply too, and `sample` sets its S bit (RFC 8955
            // Section 7.3)
            "accept" | "continue" | "sample" => {
                if keyword == "sample" {
                    if std::mem::replace(&mut sample, true) {
                        return Err(ParseError::InvalidAction("sample given twice".to_string()));
                    }
                } else if let Some(earlier) = terminal.replace(keyword) {
                    return Err(ParseError::InvalidAction(format!(
                        "{} and {} cannot be combined",
                        earlier, keyword
                    )));
                }
                let community = TrafficAction::Action {
                    _reserved: 0,
                    sample,
                    non_terminal: terminal == Some("continue"),
                };
                match traffic_action {
                    Some(index) => actions[index] = community,
                    None => {
                        traffic_action = Some(actions.len());
                        actions.push(community);
                    }
                }
            }
            "rate-limit" => {
                actions.push(parse_rate_limit(value()?)?);
                used = 2;
            }
            "mark" => {
                actions.push(parse_mark(value()?)?);
                used = 2;
            }
            "redirect" => {
                actions.push(parse_redirect(value()?)?);
                used = 2;
            }
            other => return Err(ParseError::InvalidAction(other.to_string())),
        }
        tokens = &tokens[used..];
    }

    Ok(actions)
}

/// `rate-limit <bytes/s>`
fn parse_rate_limit(text: &str) -> Result<TrafficAction, ParseError> {
    let rate: f32 = text
        .parse()
        .map_err(|_| ParseError::InvalidNumber(text.to_string()))?;
    // "On encoding, the traffic-rate MUST NOT be negative" (RFC 8955
    // Section 7.1); NaN and infinity are not rates
    if !rate.is_finite() || rate < 0.0 {
        return Err(ParseError::OutOfRange(format!("rate-limit {}", text)));
    }
    Ok(TrafficAction::RateBytes { as_number: 0, rate })
}

/// `mark <dscp>`
fn parse_mark(text: &str) -> Result<TrafficAction, ParseError> {
    let dscp: u8 = text
        .parse()
        .map_err(|_| ParseError::InvalidNumber(text.to_string()))?;
    if dscp > 63 {
        return Err(ParseError::InvalidAction(format!(
            "DSCP must be 0-63, got {}",
            dscp
        )));
    }
    Ok(TrafficAction::TrafficMarking { _reserved: 0, dscp })
}

/// `redirect <asn>:<value>`
fn parse_redirect(text: &str) -> Result<TrafficAction, ParseError> {
    let (asn, number) = text.split_once(':').ok_or_else(|| {
        ParseError::InvalidAction(format!(
            "redirect format should be 'asn:value', got {}",
            text
        ))
    })?;
    let as_number: u16 = asn
        .parse()
        .map_err(|_| ParseError::InvalidNumber(asn.to_string()))?;
    let value: u32 = number
        .parse()
        .map_err(|_| ParseError::InvalidNumber(number.to_string()))?;
    Ok(TrafficAction::RedirectAs2 { as_number, value })
}

/// Join alternatives the way the parser reads them: bare if there is
/// one, a bracketed list otherwise
fn write_values(f: &mut fmt::Formatter<'_>, field: &str, values: &[String]) -> fmt::Result {
    match values {
        [single] => write!(f, "{} {}", field, single),
        many => write!(f, "{} [ {} ]", field, many.join(" ")),
    }
}

/// Group matches into alternatives: an AND bit continues the current one
fn alternatives<Op>(
    matches: &[super::flowspec::Match<Op>],
    is_and: impl Fn(&Op) -> bool,
    term: impl Fn(&super::flowspec::Match<Op>) -> String,
) -> Vec<String> {
    let mut values: Vec<String> = Vec::new();
    for m in matches {
        match values.last_mut() {
            Some(current) if is_and(&m.op) => {
                current.push('&');
                current.push_str(&term(m));
            }
            _ => values.push(term(m)),
        }
    }
    values
}

fn numeric_term(m: &NumericMatch) -> String {
    let operator = match (m.op.lt, m.op.gt, m.op.eq) {
        (false, false, false) => return "false".to_string(),
        (true, true, true) => return "true".to_string(),
        (false, false, true) => "=",
        (false, true, false) => ">",
        (false, true, true) => ">=",
        (true, false, false) => "<",
        (true, false, true) => "<=",
        (true, true, false) => "!=",
    };
    format!("{}{}", operator, m.value)
}

fn bitmask_term(field: &BitmaskField, m: &BitmaskMatch) -> String {
    if let Some((name, ..)) = field
        .aliases
        .iter()
        .find(|(_, not, match_, bits)| (*not, *match_, *bits) == (m.op.not, m.op.match_, m.value))
    {
        return name.to_string();
    }

    // Name each bit once (the first name listed for it); the rest as hex
    let mut names: Vec<String> = Vec::new();
    let mut remaining = m.value;
    for (name, bits) in field.flags {
        if remaining & bits == *bits && *bits != 0 {
            names.push(name.to_string());
            remaining &= !bits;
        }
    }
    if remaining != 0 || names.is_empty() {
        names.push(format!("0x{:x}", remaining));
    }

    format!(
        "{}{}{}",
        if m.op.not { "!" } else { "" },
        if m.op.match_ { "=" } else { "" },
        names.join("+")
    )
}

fn v4_prefix_text(prefix: &Prefix) -> String {
    let mut octets = [0u8; 4];
    for (dst, src) in octets.iter_mut().zip(&prefix.prefix) {
        *dst = *src;
    }
    format!("{}/{}", Ipv4Addr::from(octets), prefix.length)
}

fn v6_prefix_text(prefix: &PrefixV6) -> String {
    // The pattern holds bits offset..length, left-aligned
    let mut octets = [0u8; 16];
    for (dst, src) in octets.iter_mut().zip(&prefix.pattern) {
        *dst = *src;
    }
    let addr = u128::from_be_bytes(octets)
        .checked_shr(prefix.offset as u32)
        .unwrap_or(0);
    match prefix.offset {
        0 => format!("{}/{}", Ipv6Addr::from(addr), prefix.length),
        offset => format!("{}/{}/{}", Ipv6Addr::from(addr), prefix.length, offset),
    }
}

/// Prints the rule in the command syntax, so it can be read back
impl fmt::Display for FlowSpecNlri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let numeric = |m: &[NumericMatch]| alternatives(m, |op| op.and, numeric_term);
        let bitmask = |field: &'static BitmaskField, m: &[BitmaskMatch]| {
            alternatives(m, |op| op.and, |m| bitmask_term(field, m))
        };
        let protocol = match self.afi {
            Afi::Ipv4 => "protocol",
            Afi::Ipv6 => "next-header",
        };

        for (i, component) in self.components.iter().enumerate() {
            if i > 0 {
                write!(f, " ")?;
            }
            match component {
                Component::DestinationPrefix(p) => write!(f, "destination {}", v4_prefix_text(p))?,
                Component::SourcePrefix(p) => write!(f, "source {}", v4_prefix_text(p))?,
                Component::DestinationPrefixV6(p) => {
                    write!(f, "destination {}", v6_prefix_text(p))?
                }
                Component::SourcePrefixV6(p) => write!(f, "source {}", v6_prefix_text(p))?,
                Component::IpProtocol(m) => write_values(f, protocol, &numeric(m))?,
                Component::Port(m) => write_values(f, "port", &numeric(m))?,
                Component::DestinationPort(m) => write_values(f, "destination-port", &numeric(m))?,
                Component::SourcePort(m) => write_values(f, "source-port", &numeric(m))?,
                Component::IcmpType(m) => write_values(f, "icmp-type", &numeric(m))?,
                Component::IcmpCode(m) => write_values(f, "icmp-code", &numeric(m))?,
                Component::TcpFlags(m) => write_values(f, "tcp-flags", &bitmask(&TCP_FLAGS, m))?,
                Component::PacketLength(m) => write_values(f, "packet-length", &numeric(m))?,
                Component::Dscp(m) => write_values(f, "dscp", &numeric(m))?,
                Component::Fragment(m) => write_values(f, "fragment", &bitmask(&FRAGMENT, m))?,
                Component::FlowLabel(m) => write_values(f, "flow-label", &numeric(m))?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nlri(text: &str) -> FlowSpecNlri {
        parse_command(&format!("announce flowspec {} then discard", text))
            .unwrap_or_else(|e| panic!("{}: {}", text, e))
            .flowspec
    }

    fn error(text: &str) -> ParseError {
        parse_command(&format!("announce flowspec {} then discard", text)).unwrap_err()
    }

    /// (lt, gt, eq, and, value) of each numeric match
    fn numeric(component: &Component) -> Vec<(bool, bool, bool, bool, u64)> {
        use Component::*;
        match component {
            IpProtocol(m) | Port(m) | DestinationPort(m) | SourcePort(m) | IcmpType(m)
            | IcmpCode(m) | PacketLength(m) | Dscp(m) | FlowLabel(m) => m
                .iter()
                .map(|m| (m.op.lt, m.op.gt, m.op.eq, m.op.and, m.value))
                .collect(),
            other => panic!("not numeric: {:?}", other),
        }
    }

    /// (not, match, and, value) of each bitmask match
    fn bitmask(component: &Component) -> Vec<(bool, bool, bool, u64)> {
        match component {
            Component::TcpFlags(m) | Component::Fragment(m) => m
                .iter()
                .map(|m| (m.op.not, m.op.match_, m.op.and, m.value))
                .collect(),
            other => panic!("not a bitmask: {:?}", other),
        }
    }

    #[test]
    fn test_parse_announce_discard() {
        let cmd =
            parse_command("announce flowspec source 10.0.0.0/24 destination-port =80 then discard")
                .unwrap();
        assert_eq!(cmd.operation, Operation::Announce);
        assert_eq!(cmd.flowspec.afi, Afi::Ipv4);
        assert_eq!(
            cmd.flowspec.components[0],
            Component::SourcePrefix(Prefix {
                length: 24,
                prefix: vec![10, 0, 0]
            })
        );
        assert_eq!(
            numeric(&cmd.flowspec.components[1]),
            [(false, false, true, false, 80)]
        );
        assert!(matches!(
            cmd.actions.first(),
            Some(TrafficAction::RateBytes { rate, .. }) if *rate == 0.0
        ));
    }

    #[test]
    fn test_parse_withdraw() {
        let cmd = parse_command("withdraw flowspec source 192.168.1.0/24 protocol =tcp").unwrap();
        assert_eq!(cmd.operation, Operation::Withdraw);
        assert_eq!(cmd.flowspec.components.len(), 2);
        assert!(cmd.actions.is_empty());
    }

    #[test]
    fn test_components_are_put_in_wire_order() {
        let n = nlri("destination-port =80 protocol =tcp destination 10.0.0.0/8");
        let types: Vec<u8> = n.components.iter().map(Component::type_code).collect();
        assert_eq!(types, [1, 3, 5]);
    }

    #[test]
    fn test_numeric_operators() {
        let ops = |text: &str| numeric(&nlri(text).components[0]);
        assert_eq!(
            ops("packet-length >1500"),
            [(false, true, false, false, 1500)]
        );
        assert_eq!(
            ops("packet-length >=1500"),
            [(false, true, true, false, 1500)]
        );
        assert_eq!(ops("packet-length <64"), [(true, false, false, false, 64)]);
        assert_eq!(ops("packet-length <=64"), [(true, false, true, false, 64)]);
        assert_eq!(ops("protocol !=tcp"), [(true, true, false, false, 6)]);
        assert_eq!(ops("protocol udp"), [(false, false, true, false, 17)]);
        assert_eq!(ops("protocol =47"), [(false, false, true, false, 47)]);
    }

    #[test]
    fn test_numeric_range_and_list() {
        // AND makes a range
        assert_eq!(
            numeric(&nlri("destination-port >=1024&<=2000").components[0]),
            [
                (false, true, true, false, 1024),
                (true, false, true, true, 2000)
            ]
        );
        // A list is OR; a range inside it keeps its AND
        assert_eq!(
            numeric(&nlri("destination-port [ =80 >=8000&<=8080 =443 ]").components[0]),
            [
                (false, false, true, false, 80),
                (false, true, true, false, 8000),
                (true, false, true, true, 8080),
                (false, false, true, false, 443),
            ]
        );
        // Brackets need no spaces, and repeating the field adds alternatives
        assert_eq!(
            nlri("destination-port [=80 =443]"),
            nlri("destination-port =80 destination-port =443")
        );
    }

    #[test]
    fn test_end_bit_only_on_last_match() {
        let n = nlri("destination-port [ =80 =443 ]");
        let Component::DestinationPort(m) = &n.components[0] else {
            panic!()
        };
        assert_eq!((m[0].op.end, m[1].op.end), (false, true));
    }

    #[test]
    fn test_value_widths() {
        let width = |text: &str| match &nlri(text).components[0] {
            Component::DestinationPort(m) | Component::FlowLabel(m) => m[0].op.len,
            other => panic!("{:?}", other),
        };
        assert_eq!(width("destination-port =80"), 0);
        assert_eq!(width("destination-port =8080"), 1);
        // Flow label is always 4 octets
        assert_eq!(width("flow-label =5"), 2);
    }

    #[test]
    fn test_numeric_range_checks() {
        assert!(matches!(
            error("destination-port =70000"),
            ParseError::OutOfRange(_)
        ));
        assert!(matches!(error("protocol =256"), ParseError::OutOfRange(_)));
        assert!(matches!(error("dscp =64"), ParseError::OutOfRange(_)));
        assert!(matches!(
            error("flow-label =1048576"),
            ParseError::OutOfRange(_)
        ));
        assert!(matches!(
            error("destination-port =http"),
            ParseError::InvalidNumber(_)
        ));
        assert!(matches!(
            error("protocol =nosuch"),
            ParseError::InvalidProtocol(_)
        ));
    }

    #[test]
    fn test_tcp_flags() {
        let flags = |text: &str| bitmask(&nlri(text).components[0]);
        // Plain: set; `=`: all set; `!`: none set
        assert_eq!(flags("tcp-flags syn"), [(false, false, false, 0x02)]);
        assert_eq!(flags("tcp-flags =syn+ack"), [(false, true, false, 0x12)]);
        assert_eq!(flags("tcp-flags !rst"), [(true, false, false, 0x04)]);
        // SYN set AND ACK clear
        assert_eq!(
            flags("tcp-flags =syn&!ack"),
            [(false, true, false, 0x02), (true, false, true, 0x10)]
        );
        // A list is OR
        assert_eq!(
            flags("tcp-flags [ syn rst ]"),
            [(false, false, false, 0x02), (false, false, false, 0x04)]
        );
        assert!(matches!(
            error("tcp-flags bogus"),
            ParseError::InvalidTcpFlags(_)
        ));
    }

    #[test]
    fn test_unbracketed_value_does_not_swallow_the_rest() {
        // Used to fail with "invalid tcp flags: then"
        let cmd = parse_command("announce flowspec tcp-flags syn then discard").unwrap();
        assert_eq!(
            bitmask(&cmd.flowspec.components[0]),
            [(false, false, false, 0x02)]
        );
        assert_eq!(cmd.actions.len(), 1);

        let n = nlri("tcp-flags syn destination-port =80");
        assert_eq!(n.components.len(), 2);
    }

    #[test]
    fn test_fragment() {
        let frag = |text: &str| bitmask(&nlri(text).components[0]);
        assert_eq!(frag("fragment is-fragment"), [(false, false, false, 0x02)]);
        assert_eq!(
            frag("fragment dont-fragment"),
            [(false, false, false, 0x01)]
        );
        assert_eq!(
            frag("fragment [ first-fragment last-fragment ]"),
            [(false, false, false, 0x04), (false, false, false, 0x08)]
        );
        // Unfragmented: none of is-fragment, first-fragment, last-fragment
        assert_eq!(
            frag("fragment not-a-fragment"),
            [(true, false, false, 0x0E)]
        );
        assert!(matches!(
            error("fragment bogus"),
            ParseError::InvalidFragment(_)
        ));
    }

    #[test]
    fn test_bits_a_field_does_not_have_are_refused() {
        // Fragment is one octet with four defined bits
        assert!(matches!(
            error("fragment 0x10"),
            ParseError::InvalidFragment(_)
        ));
        assert!(matches!(
            error("fragment 0x100"),
            ParseError::InvalidFragment(_)
        ));
        assert!(parse_command("announce flowspec fragment 0x0f then discard").is_ok());
        // TCP flags are twelve bits
        assert!(matches!(
            error("tcp-flags 0x1000"),
            ParseError::InvalidTcpFlags(_)
        ));
        assert!(parse_command("announce flowspec tcp-flags 0x800 then discard").is_ok());
        // No Don't Fragment in IPv6
        assert!(matches!(
            error("destination 2001:db8::/32 fragment dont-fragment"),
            ParseError::InvalidFragment(_)
        ));
        assert!(matches!(
            error("destination 2001:db8::/32 fragment 0x03"),
            ParseError::InvalidFragment(_)
        ));
        assert!(
            parse_command("announce flowspec destination 2001:db8::/32 fragment is-fragment")
                .is_ok()
        );
    }

    #[test]
    fn test_missing_values() {
        assert_eq!(
            error("destination-port"),
            ParseError::MissingValue("destination-port".into())
        );
        assert_eq!(
            error("destination-port [ ]"),
            ParseError::MissingValue("destination-port".into())
        );
        assert!(matches!(
            error("destination-port [ =80"),
            ParseError::MissingValue(_)
        ));
        assert!(matches!(error("source"), ParseError::MissingValue(_)));
        assert!(matches!(
            parse_command("announce flowspec destination-port =80 then"),
            Err(ParseError::MissingValue(_))
        ));
    }

    #[test]
    fn test_rule_must_match_something() {
        assert_eq!(
            parse_command("announce flowspec then discard").unwrap_err(),
            ParseError::NoComponents
        );
        // Matching everything has to be asked for
        assert!(parse_command("announce flowspec destination 0.0.0.0/0 then discard").is_ok());
    }

    #[test]
    fn test_duplicate_prefix_is_rejected() {
        assert!(matches!(
            error("source 10.0.0.0/8 source 11.0.0.0/8"),
            ParseError::DuplicateField(_)
        ));
    }

    #[test]
    fn test_actions() {
        let action = |text: &str| {
            parse_command(&format!("announce flowspec protocol =tcp then {}", text))
                .unwrap()
                .actions
                .remove(0)
        };
        assert!(
            matches!(action("rate-limit 1000000"), TrafficAction::RateBytes { rate, .. } if rate == 1000000.0)
        );
        assert!(matches!(
            action("mark 46"),
            TrafficAction::TrafficMarking { dscp: 46, .. }
        ));
        assert!(matches!(
            action("accept"),
            TrafficAction::Action {
                non_terminal: false,
                ..
            }
        ));
        assert!(matches!(
            action("redirect 65001:100"),
            TrafficAction::RedirectAs2 {
                as_number: 65001,
                value: 100
            }
        ));
    }

    #[test]
    fn test_several_actions() {
        let actions = |text: &str| {
            parse_command(&format!("announce flowspec protocol =tcp then {}", text))
                .map(|c| c.actions)
        };

        // The T bit: set by `continue`, clear for `accept`
        let marked = actions("mark 46 continue").unwrap();
        assert_eq!(marked.len(), 2);
        assert!(matches!(
            marked[0],
            TrafficAction::TrafficMarking { dscp: 46, .. }
        ));
        assert!(matches!(
            marked[1],
            TrafficAction::Action {
                non_terminal: true,
                ..
            }
        ));
        assert!(matches!(
            actions("continue").unwrap()[..],
            [TrafficAction::Action {
                non_terminal: true,
                ..
            }]
        ));

        // The S bit shares that community with the T bit
        assert!(matches!(
            actions("discard sample").unwrap()[..],
            [
                TrafficAction::RateBytes { .. },
                TrafficAction::Action {
                    sample: true,
                    non_terminal: false,
                    ..
                }
            ]
        ));
        for text in ["sample continue", "continue sample"] {
            assert!(matches!(
                actions(text).unwrap()[..],
                [TrafficAction::Action {
                    sample: true,
                    non_terminal: true,
                    ..
                }]
            ));
        }
        assert!(matches!(
            actions("accept").unwrap()[..],
            [TrafficAction::Action {
                sample: false,
                non_terminal: false,
                ..
            }]
        ));
        assert!(actions("sample sample").is_err());

        let limited = actions("rate-limit 8000 mark 10").unwrap();
        assert!(matches!(limited[0], TrafficAction::RateBytes { rate, .. } if rate == 8000.0));
        assert!(matches!(
            limited[1],
            TrafficAction::TrafficMarking { dscp: 10, .. }
        ));

        // Stopping and continuing contradict each other
        assert!(matches!(
            actions("accept continue"),
            Err(ParseError::InvalidAction(_))
        ));
        assert!(matches!(actions("mark"), Err(ParseError::MissingValue(_))));
        assert!(matches!(
            actions("mark 46 sideways"),
            Err(ParseError::InvalidAction(_))
        ));
    }

    #[test]
    fn test_empty_and_comment() {
        assert!(parse_command("").is_err());
        assert!(parse_command("   ").is_err());
        assert!(parse_command("# this is a comment").is_err());
    }

    #[test]
    fn test_invalid_command() {
        assert!(parse_command("invalid flowspec source 10.0.0.0/24").is_err());
        assert!(parse_command("announce notflowspec source 10.0.0.0/24").is_err());
        assert!(matches!(error("colour =red"), ParseError::UnknownField(_)));
    }

    #[test]
    fn test_invalid_prefix_length() {
        assert!(parse_command("announce flowspec destination 10.0.0.0/33 then discard").is_err());
        assert!(parse_command("announce flowspec destination 10.0.0.0/32 then discard").is_ok());
    }

    #[test]
    fn test_parse_ipv6() {
        let cmd = parse_command(
            "announce flowspec destination 2001:db8::/32 next-header =icmpv6 flow-label =5 then discard",
        )
        .unwrap();
        assert_eq!(cmd.flowspec.afi, Afi::Ipv6);
        assert_eq!(
            cmd.flowspec.components[0],
            Component::DestinationPrefixV6(PrefixV6 {
                length: 32,
                offset: 0,
                pattern: vec![0x20, 0x01, 0x0d, 0xb8],
            })
        );

        // Host bits beyond the prefix are cleared
        let p = parse_prefix_v6("2001:db8:ffff::/33").unwrap();
        assert_eq!(p.pattern, vec![0x20, 0x01, 0x0d, 0xb8, 0x80]);

        // Offset form: bits 64..104 of the address
        let p = parse_prefix_v6("::1234:5678:9a00:0/104/64").unwrap();
        assert_eq!((p.length, p.offset), (104, 64));
        assert_eq!(p.pattern, vec![0x12, 0x34, 0x56, 0x78, 0x9a]);

        assert!(parse_prefix_v6("2001:db8::/129").is_err());
        assert!(parse_prefix_v6("2001:db8::/32/40").is_err());
        assert!(parse_prefix_v6("2001:db8::/32/32").is_err());
        assert!(parse_prefix_v6("::/0").is_ok());
        assert!(parse_command(
            "announce flowspec source 10.0.0.0/8 destination 2001:db8::/32 then discard"
        )
        .is_err());
        // No prefix: IPv4
        assert_eq!(nlri("destination-port =80").afi, Afi::Ipv4);
    }

    #[test]
    fn test_parse_shutdown() {
        for line in ["shutdown", "stop", "SHUTDOWN"] {
            assert!(matches!(
                parse_pipe_command(line).unwrap(),
                PipeCommand::Shutdown
            ));
        }
        assert!(matches!(
            parse_pipe_command("refresh").unwrap(),
            PipeCommand::Refresh
        ));
        assert!(matches!(
            parse_pipe_command("announce flowspec destination-port =80 then discard").unwrap(),
            PipeCommand::FlowSpec(cmd) if cmd.operation == Operation::Announce
        ));
    }

    #[test]
    fn test_display_is_the_command_syntax() {
        assert_eq!(
            nlri("destination-port [=80 >=8000&<=8080] protocol !=tcp source 10.1.2.0/24")
                .to_string(),
            "source 10.1.2.0/24 protocol !=6 destination-port [ =80 >=8000&<=8080 ]"
        );
        assert_eq!(
            nlri("tcp-flags [ =syn&!ack rst ] fragment not-a-fragment").to_string(),
            "tcp-flags [ =syn&!ack rst ] fragment not-a-fragment"
        );
        assert_eq!(
            nlri("source ::1234:5678:9a00:0/104/64 next-header =58 flow-label >100").to_string(),
            "source ::1234:5678:9a00:0/104/64 next-header =58 flow-label >100"
        );
    }

    #[test]
    fn test_display_round_trips() {
        for text in [
            "destination 192.168.1.0/24",
            "destination 0.0.0.0/0",
            "source 10.0.0.1/32 destination 10.0.0.0/8 protocol [ =6 =17 ] port =53",
            "destination-port >=1024&<=65535 source-port !=22",
            "icmp-type =8 icmp-code =0",
            "packet-length [ <64 >1500 ] dscp =46",
            "tcp-flags =syn+ack",
            "tcp-flags [ syn !=fin+rst ]",
            "fragment [ dont-fragment is-fragment&!last-fragment ]",
            "destination 2001:db8::/32 next-header !=58",
            "source 2001:db8::1/128 flow-label [ =0 >=1000&<=2000 ]",
            "protocol true",
            "protocol false",
        ] {
            let parsed = nlri(text);
            let printed = parsed.to_string();
            assert_eq!(nlri(&printed), parsed, "{} -> {}", text, printed);
        }
    }

    #[test]
    fn test_display_of_unnamed_bits() {
        use crate::bgp::flowspec::BitmaskOp;
        // A 2-octet TCP flags value with a bit that has no name
        let n = FlowSpecNlri {
            afi: Afi::Ipv4,
            components: vec![Component::TcpFlags(vec![BitmaskMatch {
                op: BitmaskOp {
                    end: true,
                    and: false,
                    len: 1,
                    reserved: 0,
                    not: false,
                    match_: true,
                },
                value: 0x102,
            }])],
        };
        assert_eq!(n.to_string(), "tcp-flags =syn+0x100");
        assert_eq!(nlri(&n.to_string()), n);
    }
}
