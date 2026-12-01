//! Receives the packets sampled by the nftables backend.
//!
//! A sampled rule carries a `log group <n>` statement, which makes the
//! kernel hand a copy of the packet's first bytes to whoever listens on
//! that NFLOG group, over a netfilter netlink socket. This module is that
//! listener: it binds the group and reports every packet it is sent.
//!
//! The protocol is nfnetlink_log's (linux/netfilter/nfnetlink_log.h),
//! spoken directly: a few fixed messages do not justify a library.

use std::os::fd::{AsRawFd, OwnedFd};

use log::{debug, warn};
use nix::errno::Errno;
use nix::sys::socket::{
    bind, recv, send, socket, AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol,
    SockType,
};

use crate::sample::{self, Sample};

/// Bytes of each packet the kernel copies: enough for an IPv6 header, a few
/// extension headers and the start of the transport header
pub const SNAPLEN: u32 = 128;

const NLMSG_HEADER_LEN: usize = 16;
const NFGENMSG_LEN: usize = 4;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;

const NFNL_SUBSYS_ULOG: u16 = 4;
const NFULNL_MSG_PACKET: u16 = 0;
const NFULNL_MSG_CONFIG: u16 = 1;

const NFULA_CFG_CMD: u16 = 1;
const NFULA_CFG_MODE: u16 = 2;
const NFULA_CFG_QTHRESH: u16 = 5;
const NFULNL_CFG_CMD_BIND: u8 = 1;
const NFULNL_COPY_PACKET: u8 = 2;

const NFULA_PAYLOAD: u16 = 9;
const NFULA_PREFIX: u16 = 10;
/// Flag bits in the top of an attribute type
const NLA_TYPE_MASK: u16 = 0x3fff;

fn align4(len: usize) -> usize {
    (len + 3) & !3
}

/// A configuration request for `group` holding one attribute
fn config_message(sequence: u32, group: u16, attribute: u16, value: &[u8]) -> Vec<u8> {
    let attribute_len = 4 + value.len();
    let total = NLMSG_HEADER_LEN + NFGENMSG_LEN + align4(attribute_len);

    let mut message = Vec::with_capacity(total);
    message.extend_from_slice(&(total as u32).to_ne_bytes());
    message.extend_from_slice(&((NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG).to_ne_bytes());
    message.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    message.extend_from_slice(&sequence.to_ne_bytes());
    message.extend_from_slice(&0u32.to_ne_bytes()); // to the kernel
                                                    // nfgenmsg: family (unspecified), version 0, the group in network order
    message.extend_from_slice(&[0, 0]);
    message.extend_from_slice(&group.to_be_bytes());
    message.extend_from_slice(&(attribute_len as u16).to_ne_bytes());
    message.extend_from_slice(&attribute.to_ne_bytes());
    message.extend_from_slice(value);
    message.resize(total, 0);
    message
}

/// The netlink messages in one datagram, as (type, body after the header)
fn messages(mut datagram: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while datagram.len() >= NLMSG_HEADER_LEN {
        let len = u32::from_ne_bytes([datagram[0], datagram[1], datagram[2], datagram[3]]) as usize;
        if len < NLMSG_HEADER_LEN || len > datagram.len() {
            break;
        }
        let kind = u16::from_ne_bytes([datagram[4], datagram[5]]);
        out.push((kind, &datagram[NLMSG_HEADER_LEN..len]));
        datagram = datagram.get(align4(len)..).unwrap_or(&[]);
    }
    out
}

/// The log prefix and the packet bytes of one NFULNL_MSG_PACKET body
fn logged_packet(body: &[u8]) -> Option<(String, &[u8])> {
    let mut attributes = body.get(NFGENMSG_LEN..)?;
    let mut prefix = None;
    let mut payload = None;

    while attributes.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([attributes[0], attributes[1]]));
        let kind = u16::from_ne_bytes([attributes[2], attributes[3]]) & NLA_TYPE_MASK;
        if len < 4 || len > attributes.len() {
            break;
        }
        let value = &attributes[4..len];
        match kind {
            NFULA_PREFIX => {
                // A C string
                let text = value.split(|b| *b == 0).next().unwrap_or(&[]);
                prefix = Some(String::from_utf8_lossy(text).into_owned());
            }
            NFULA_PAYLOAD => payload = Some(value),
            _ => {}
        }
        attributes = attributes.get(align4(len)..).unwrap_or(&[]);
    }
    Some((prefix?, payload?))
}

/// Report the sampled packets in one datagram from the kernel
fn report_datagram(datagram: &[u8]) {
    for (kind, body) in messages(datagram) {
        if kind != (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET {
            continue;
        }
        // The prefix is the id of the rule that logged the packet
        let Some((rule, packet)) = logged_packet(body) else {
            continue;
        };
        match Sample::from_ip_packet(packet) {
            Some(sample) => sample::report(&rule, &sample),
            None => debug!("NFLOG: packet of {} is not IP", rule),
        }
    }
}

/// Send a request and wait for the kernel's acknowledgement
fn request(socket: &OwnedFd, message: &[u8]) -> Result<(), Errno> {
    send(socket.as_raw_fd(), message, MsgFlags::empty())?;

    let mut buffer = [0u8; 4096];
    let len = recv(socket.as_raw_fd(), &mut buffer, MsgFlags::empty())?;
    for (kind, body) in messages(&buffer[..len]) {
        if kind == NLMSG_ERROR {
            // The body starts with the negated errno; zero acknowledges
            let code = body
                .get(..4)
                .map(|b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
                .unwrap_or(-(Errno::EBADMSG as i32));
            return match code {
                0 => Ok(()),
                code => Err(Errno::from_raw(-code)),
            };
        }
    }
    Err(Errno::EBADMSG)
}

/// Open a socket that receives the packets logged to `group`
fn open(group: u16) -> Result<OwnedFd, Errno> {
    let socket = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkNetFilter,
    )?;
    bind(socket.as_raw_fd(), &NetlinkAddr::new(0, 0))?;

    request(
        &socket,
        &config_message(1, group, NFULA_CFG_CMD, &[NFULNL_CFG_CMD_BIND]),
    )?;
    // Copy the start of each packet: range (network order), mode, padding
    let mut mode = SNAPLEN.to_be_bytes().to_vec();
    mode.extend_from_slice(&[NFULNL_COPY_PACKET, 0]);
    request(&socket, &config_message(2, group, NFULA_CFG_MODE, &mode))?;
    // Deliver every packet at once instead of batching up to a second's
    // worth; the rules already cap how many there are
    request(
        &socket,
        &config_message(3, group, NFULA_CFG_QTHRESH, &1u32.to_be_bytes()),
    )?;
    Ok(socket)
}

/// Start reporting the packets logged to NFLOG group `group`, on a thread
/// of its own that lives as long as the process.
pub fn start(group: u16) -> Result<(), String> {
    let socket = open(group).map_err(|e| match e {
        // What the kernel answers both to a caller without the privilege
        // and to a second listener on a group
        Errno::EPERM | Errno::EBUSY => format!(
            "NFLOG group {} is not available: it needs CAP_NET_ADMIN, and no other program \
             listening on the group (--sample-nflog-group picks another)",
            group
        ),
        e => format!("NFLOG group {}: {}", group, e),
    })?;

    std::thread::Builder::new()
        .name("nflog".to_string())
        .spawn(move || {
            let mut buffer = vec![0u8; 65536];
            loop {
                match recv(socket.as_raw_fd(), &mut buffer, MsgFlags::empty()) {
                    Ok(len) => report_datagram(&buffer[..len]),
                    // The kernel dropped samples we were too slow to read
                    Err(Errno::ENOBUFS) | Err(Errno::EINTR) => continue,
                    Err(e) => {
                        warn!("NFLOG: receiving failed, sampling stops: {}", e);
                        return;
                    }
                }
            }
        })
        .map_err(|e| format!("starting the NFLOG thread: {}", e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(value);
        out.resize(align4(out.len()), 0);
        out
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((NLMSG_HEADER_LEN + body.len()) as u32).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&[0; 10]);
        out.extend_from_slice(body);
        out.resize(align4(out.len()), 0);
        out
    }

    #[test]
    fn test_config_message_layout() {
        let message = config_message(7, 0x1234, NFULA_CFG_CMD, &[NFULNL_CFG_CMD_BIND]);
        // Header, nfgenmsg, and the attribute padded to four octets
        assert_eq!(message.len(), 16 + 4 + 8);
        assert_eq!(message[0..4], 28u32.to_ne_bytes());
        assert_eq!(message[4..6], 0x0401u16.to_ne_bytes());
        assert_eq!(message[6..8], 5u16.to_ne_bytes());
        assert_eq!(message[8..12], 7u32.to_ne_bytes());
        // The group travels in network order
        assert_eq!(message[16..20], [0, 0, 0x12, 0x34]);
        assert_eq!(message[20..22], 5u16.to_ne_bytes());
        assert_eq!(message[22..24], NFULA_CFG_CMD.to_ne_bytes());
        assert_eq!(message[24..28], [NFULNL_CFG_CMD_BIND, 0, 0, 0]);
    }

    #[test]
    fn test_logged_packet() {
        let packet = [0x45, 0, 0, 20];
        let mut body = vec![2, 0, 0, 5];
        body.extend(attribute(1, &[0x08, 0x00, 2, 0])); // packet header
        body.extend(attribute(NFULA_PREFIX, b"fs_0123456789abcdef\0"));
        // Nested and byte-order flags do not change the type
        body.extend(attribute(NFULA_PAYLOAD | 0x4000, &packet));

        let datagram = [
            message(3, &[]), // NLMSG_DONE, as ends a batch
            message(NFNL_SUBSYS_ULOG << 8, &body),
        ]
        .concat();
        let found: Vec<_> = messages(&datagram)
            .into_iter()
            .filter(|(kind, _)| *kind == NFNL_SUBSYS_ULOG << 8)
            .filter_map(|(_, body)| logged_packet(body))
            .collect();
        assert_eq!(
            found,
            vec![("fs_0123456789abcdef".to_string(), &packet[..])]
        );
    }

    #[test]
    fn test_malformed_input_is_skipped() {
        // A message claiming more than the datagram holds
        let mut cut = message(NFNL_SUBSYS_ULOG << 8, &[0; 8]);
        cut[0..4].copy_from_slice(&400u32.to_ne_bytes());
        assert!(messages(&cut).is_empty());
        assert!(messages(&[1, 2, 3]).is_empty());

        // No prefix, no payload, a bad attribute length
        assert_eq!(logged_packet(&[]), None);
        assert_eq!(logged_packet(&[2, 0, 0, 5]), None);
        let mut body = vec![2, 0, 0, 5];
        body.extend(attribute(NFULA_PREFIX, b"fs_1\0"));
        assert_eq!(logged_packet(&body), None);
        body.extend_from_slice(&[2, 0, 9, 0]);
        assert_eq!(logged_packet(&body), None);
        report_datagram(&cut);
    }
}
