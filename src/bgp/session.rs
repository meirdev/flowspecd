use deku::prelude::*;
use log::debug;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::attributes::PathAttribute;
use super::flowspec::NlriList;
use super::{
    ErrorCode, Header, MessageType, Notification, Open, OpenOptions, Update, BGP_HEADER_LEN,
    BGP_MARKER, BGP_MAX_MESSAGE_LEN, BGP_VERSION,
};

#[derive(Debug, Error)]
pub enum SessionError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Encode error: {0}")]
    Encode(#[from] DekuError),
    #[error("Connection not synchronized (bad marker)")]
    NotSynchronized,
    #[error("Bad message length: {0}")]
    BadLength(u16),
    #[error("Bad message type: {0}")]
    BadType(u8),
    #[error("Malformed OPEN: {reason}")]
    BadOpen {
        /// Subcode for NOTIFICATION (ErrorCode::OpenMessage)
        subcode: u8,
        data: Vec<u8>,
        reason: String,
    },
    #[error("Malformed UPDATE: {reason}")]
    BadUpdate {
        /// Subcode for NOTIFICATION (ErrorCode::UpdateMessage)
        subcode: u8,
        reason: String,
    },
    #[error("Malformed NOTIFICATION: {0}")]
    BadNotification(String),
}

pub type Result<T> = std::result::Result<T, SessionError>;

/// Fixed part of an OPEN body: version, AS, hold time, BGP ID, opt params length
const OPEN_MIN_BODY_LEN: usize = 10;
/// Fixed part of an UPDATE body: withdrawn length + path attribute length
const UPDATE_MIN_BODY_LEN: usize = 4;
/// Fixed part of a NOTIFICATION body: error code + subcode
const NOTIFICATION_MIN_BODY_LEN: usize = 2;
/// A ROUTE-REFRESH body: AFI, reserved, SAFI
const ROUTE_REFRESH_BODY_LEN: usize = 4;

/// Try to decode one BGP message from the front of `buf`.
///
/// Returns `Ok(None)` when more bytes are needed, otherwise the message and
/// the number of bytes it occupied. Header checks follow RFC 4271 Section 6.1.
pub fn decode_message(buf: &[u8]) -> Result<Option<(Message, usize)>> {
    if buf.len() < BGP_HEADER_LEN {
        return Ok(None);
    }

    if buf[..16] != BGP_MARKER {
        return Err(SessionError::NotSynchronized);
    }

    let length = u16::from_be_bytes([buf[16], buf[17]]);
    let total_len = length as usize;
    if !(BGP_HEADER_LEN..=BGP_MAX_MESSAGE_LEN).contains(&total_len) {
        return Err(SessionError::BadLength(length));
    }
    let body_len = total_len - BGP_HEADER_LEN;

    let type_code = buf[18];
    let length_ok = match type_code {
        1 => body_len >= OPEN_MIN_BODY_LEN,
        2 => body_len >= UPDATE_MIN_BODY_LEN,
        3 => body_len >= NOTIFICATION_MIN_BODY_LEN,
        4 => body_len == 0,
        5 => body_len == ROUTE_REFRESH_BODY_LEN,
        other => return Err(SessionError::BadType(other)),
    };
    if !length_ok {
        return Err(SessionError::BadLength(length));
    }

    if buf.len() < total_len {
        return Ok(None);
    }
    let body = &buf[BGP_HEADER_LEN..total_len];

    let message = match type_code {
        1 => Message::Open(decode_open(body)?),
        2 => {
            let (_, update) =
                Update::from_bytes((body, 0)).map_err(|e| SessionError::BadUpdate {
                    subcode: update_error_subcode(body),
                    reason: e.to_string(),
                })?;
            Message::Update(update)
        }
        3 => {
            let (_, notification) = Notification::from_bytes((body, 0))
                .map_err(|e| SessionError::BadNotification(e.to_string()))?;
            Message::Notification(notification)
        }
        5 => Message::RouteRefresh {
            afi: u16::from_be_bytes([body[0], body[1]]),
            // body[2] is reserved and ignored
            safi: body[3],
        },
        _ => Message::Keepalive,
    };

    Ok(Some((message, total_len)))
}

/// Which UPDATE error an unparseable body is: if the two length fields do
/// not fit the message it is a Malformed Attribute List (1); if they do,
/// the fault is in a prefix of the Withdrawn Routes or NLRI field, an
/// Invalid Network Field (10) (RFC 4271 Section 6.3)
fn update_error_subcode(body: &[u8]) -> u8 {
    const MALFORMED_ATTRIBUTE_LIST: u8 = 1;
    const INVALID_NETWORK_FIELD: u8 = 10;

    let field = |at: usize| {
        body.get(at..at + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]) as usize)
    };
    let Some(withdrawn_len) = field(0) else {
        return MALFORMED_ATTRIBUTE_LIST;
    };
    let Some(attributes_len) = field(2 + withdrawn_len) else {
        return MALFORMED_ATTRIBUTE_LIST;
    };
    if 4 + withdrawn_len + attributes_len > body.len() {
        return MALFORMED_ATTRIBUTE_LIST;
    }
    INVALID_NETWORK_FIELD
}

fn decode_open(body: &[u8]) -> Result<Open> {
    if body[0] != BGP_VERSION {
        return Err(SessionError::BadOpen {
            subcode: 1, // Unsupported Version Number
            data: vec![0, BGP_VERSION],
            reason: format!("unsupported version {}", body[0]),
        });
    }

    // Optional parameters must fill the rest of the message exactly
    let opt_params_len = body[OPEN_MIN_BODY_LEN - 1] as usize;
    if body.len() != OPEN_MIN_BODY_LEN + opt_params_len {
        return Err(SessionError::BadOpen {
            subcode: 0,
            data: vec![],
            reason: format!(
                "optional parameters length {} does not match body length {}",
                opt_params_len,
                body.len()
            ),
        });
    }

    let (_, open) = Open::from_bytes((body, 0)).map_err(|e| SessionError::BadOpen {
        subcode: 0,
        data: vec![],
        reason: e.to_string(),
    })?;
    Ok(open)
}

/// Received BGP message
#[derive(Debug)]
pub enum Message {
    Open(Open),
    Update(Update),
    Notification(Notification),
    Keepalive,
    /// RFC 2918: the peer asks for our routes of this family again
    RouteRefresh {
        afi: u16,
        safi: u8,
    },
}

#[derive(Debug)]
pub struct Session {
    stream: TcpStream,
    /// Bytes received but not yet decoded into a message
    read_buf: Vec<u8>,
    pub my_as: u32,
    pub bgp_id: u32,
    pub hold_time: u16,
}

impl Session {
    pub fn new(stream: TcpStream, my_as: u32, bgp_id: u32, hold_time: u16) -> Self {
        Self {
            stream,
            read_buf: Vec::new(),
            my_as,
            bgp_id,
            hold_time,
        }
    }

    pub async fn send_open(&mut self, options: &OpenOptions) -> Result<()> {
        let open = Open::build(self.my_as, self.hold_time, self.bgp_id, options);
        let body = open.to_bytes()?;
        let header = Header::new(MessageType::Open, body.len() as u16);

        debug!(
            "Sending OPEN - AS:{} BGP-ID:{:08X} Hold:{}",
            self.my_as, self.bgp_id, self.hold_time
        );
        let header_bytes = header.to_bytes()?;
        debug!(
            "Header ({} bytes): {:02X?}",
            header_bytes.len(),
            header_bytes
        );
        debug!("OPEN body ({} bytes): {:02X?}", body.len(), body);

        self.stream.write_all(&header_bytes).await?;
        self.stream.write_all(&body).await?;
        self.stream.flush().await?;
        Ok(())
    }

    pub async fn send_keepalive(&mut self) -> Result<()> {
        let header = Header::new(MessageType::Keepalive, 0);
        self.stream.write_all(&header.to_bytes()?).await?;
        Ok(())
    }

    /// Send NOTIFICATION message
    pub async fn send_notification(
        &mut self,
        error_code: ErrorCode,
        error_subcode: u8,
        data: Vec<u8>,
    ) -> Result<()> {
        let notification = Notification::with_data(error_code, error_subcode, data);
        let body = notification.to_bytes()?;
        let header = Header::new(MessageType::Notification, body.len() as u16);

        debug!(
            "Sending NOTIFICATION: {:?} subcode {}",
            error_code, error_subcode
        );
        self.stream.write_all(&header.to_bytes()?).await?;
        self.stream.write_all(&body).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Ask the peer to send its routes of one family again (RFC 2918)
    pub async fn send_route_refresh(&mut self, afi: u16, safi: u8) -> Result<()> {
        let header = Header::new(MessageType::RouteRefresh, ROUTE_REFRESH_BODY_LEN as u16);
        let [afi_hi, afi_lo] = afi.to_be_bytes();

        debug!("Sending ROUTE-REFRESH for AFI {} SAFI {}", afi, safi);
        self.stream.write_all(&header.to_bytes()?).await?;
        self.stream.write_all(&[afi_hi, afi_lo, 0, safi]).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Send UPDATE message with raw body bytes
    pub async fn send_update(&mut self, body: Vec<u8>) -> Result<()> {
        let header = Header::new(MessageType::Update, body.len() as u16);
        let header_bytes = header.to_bytes()?;

        debug!("Sending UPDATE ({} bytes body)", body.len());
        debug!(
            "Header ({} bytes): {:02X?}",
            header_bytes.len(),
            header_bytes
        );
        debug!("Body: {:02X?}", body);

        self.stream.write_all(&header_bytes).await?;
        self.stream.write_all(&body).await?;
        self.stream.flush().await?;
        debug!("UPDATE sent successfully");
        Ok(())
    }

    /// Read the next BGP message.
    ///
    /// Cancellation safe: received bytes are kept in `read_buf` until a whole
    /// message is available, so dropping this future (e.g. when a timer wins
    /// a `select!`) never loses part of a message.
    pub async fn read_message(&mut self) -> Result<Message> {
        loop {
            if let Some((message, used)) = decode_message(&self.read_buf)? {
                self.read_buf.drain(..used);
                return Ok(message);
            }

            let mut chunk = [0u8; BGP_MAX_MESSAGE_LEN];
            let n = self.stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
            }
            self.read_buf.extend_from_slice(&chunk[..n]);
        }
    }
}

/// Extract FlowSpec NLRIs from UPDATE path attributes (announcements)
pub fn extract_flowspec(attrs: &[PathAttribute]) -> std::result::Result<NlriList, DekuError> {
    let mut nlris = NlriList::default();
    for attr in attrs {
        if let PathAttribute::MpReachNlri(mp) = attr {
            if mp.is_flowspec() {
                nlris.extend(mp.parse_flowspec()?);
            }
        }
    }
    Ok(nlris)
}

/// Extract withdrawn FlowSpec NLRIs from UPDATE path attributes
pub fn extract_flowspec_withdrawals(
    attrs: &[PathAttribute],
) -> std::result::Result<NlriList, DekuError> {
    let mut nlris = NlriList::default();
    for attr in attrs {
        if let PathAttribute::MpUnreachNlri(mp) = attr {
            if mp.is_flowspec() {
                nlris.extend(mp.parse_flowspec()?);
            }
        }
    }
    Ok(nlris)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(type_code: u8, body: &[u8]) -> Vec<u8> {
        let mut msg = BGP_MARKER.to_vec();
        msg.extend_from_slice(&((BGP_HEADER_LEN + body.len()) as u16).to_be_bytes());
        msg.push(type_code);
        msg.extend_from_slice(body);
        msg
    }

    fn header(length: u16, type_code: u8) -> Vec<u8> {
        let mut msg = BGP_MARKER.to_vec();
        msg.extend_from_slice(&length.to_be_bytes());
        msg.push(type_code);
        msg
    }

    const OPEN_BODY: [u8; 10] = [4, 0xFD, 0xEA, 0, 90, 10, 0, 0, 2, 0];

    #[test]
    fn test_decode_keepalive() {
        let (msg, used) = decode_message(&frame(4, &[])).unwrap().unwrap();
        assert!(matches!(msg, Message::Keepalive));
        assert_eq!(used, BGP_HEADER_LEN);
    }

    #[test]
    fn test_decode_needs_more_bytes() {
        let msg = frame(1, &OPEN_BODY);
        // Every strict prefix of a valid message is "incomplete", never an error
        for cut in 0..msg.len() {
            assert!(
                decode_message(&msg[..cut]).unwrap().is_none(),
                "cut {}",
                cut
            );
        }
        assert!(decode_message(&msg).unwrap().is_some());
    }

    #[test]
    fn test_decode_leaves_following_message() {
        let mut buf = frame(4, &[]);
        buf.extend(frame(1, &OPEN_BODY));
        let (_, used) = decode_message(&buf).unwrap().unwrap();
        let (msg, _) = decode_message(&buf[used..]).unwrap().unwrap();
        assert!(matches!(msg, Message::Open(open) if open.my_as == 65002));
    }

    #[test]
    fn test_decode_bad_marker() {
        let mut msg = frame(4, &[]);
        msg[3] = 0;
        assert!(matches!(
            decode_message(&msg),
            Err(SessionError::NotSynchronized)
        ));
    }

    #[test]
    fn test_decode_bad_length() {
        // Below the header size (used to underflow) and above the 4096 maximum
        for length in [0, 5, 18, 4097, u16::MAX] {
            assert!(
                matches!(decode_message(&header(length, 2)), Err(SessionError::BadLength(l)) if l == length)
            );
        }
        // KEEPALIVE with a body; OPEN / UPDATE / NOTIFICATION below their minimum
        assert!(matches!(
            decode_message(&header(20, 4)),
            Err(SessionError::BadLength(20))
        ));
        assert!(matches!(
            decode_message(&header(28, 1)),
            Err(SessionError::BadLength(28))
        ));
        assert!(matches!(
            decode_message(&header(22, 2)),
            Err(SessionError::BadLength(22))
        ));
        assert!(matches!(
            decode_message(&header(20, 3)),
            Err(SessionError::BadLength(20))
        ));
    }

    #[test]
    fn test_decode_route_refresh() {
        let (msg, used) = decode_message(&frame(5, &[0, 2, 0xFF, 133]))
            .unwrap()
            .unwrap();
        // The reserved octet is ignored
        assert!(matches!(msg, Message::RouteRefresh { afi: 2, safi: 133 }));
        assert_eq!(used, 23);
        // Any other length is malformed
        assert!(matches!(
            decode_message(&frame(5, &[0, 2, 0])),
            Err(SessionError::BadLength(22))
        ));
        assert!(matches!(
            decode_message(&frame(5, &[0, 2, 0, 133, 0])),
            Err(SessionError::BadLength(24))
        ));
    }

    #[test]
    fn test_decode_bad_type() {
        assert!(matches!(
            decode_message(&header(19, 9)),
            Err(SessionError::BadType(9))
        ));
    }

    #[test]
    fn test_decode_open_bad_version() {
        let mut body = OPEN_BODY;
        body[0] = 3;
        assert!(matches!(
            decode_message(&frame(1, &body)),
            Err(SessionError::BadOpen { subcode: 1, .. })
        ));
    }

    #[test]
    fn test_decode_open_opt_params_mismatch() {
        // Claims 4 bytes of optional parameters but carries none
        let mut body = OPEN_BODY;
        body[9] = 4;
        assert!(matches!(
            decode_message(&frame(1, &body)),
            Err(SessionError::BadOpen { subcode: 0, .. })
        ));
    }

    #[test]
    fn test_decode_update_bad_inner_lengths() {
        // Withdrawn length and attribute length each larger than the body
        assert!(matches!(
            decode_message(&frame(2, &[0x00, 0x10, 0x00, 0x00])),
            Err(SessionError::BadUpdate { subcode: 1, .. })
        ));
        assert!(matches!(
            decode_message(&frame(2, &[0x00, 0x00, 0x00, 0x10])),
            Err(SessionError::BadUpdate { subcode: 1, .. })
        ));
    }

    #[test]
    fn test_decode_update_bad_prefix_is_an_invalid_network_field() {
        // Lengths are consistent; the withdrawn prefix has length 33
        assert!(matches!(
            decode_message(&frame(2, &[0x00, 0x05, 33, 1, 2, 3, 4, 0x00, 0x00])),
            Err(SessionError::BadUpdate { subcode: 10, .. })
        ));
        // ...and here the NLRI prefix is cut short
        assert!(matches!(
            decode_message(&frame(2, &[0x00, 0x00, 0x00, 0x00, 24, 10, 0])),
            Err(SessionError::BadUpdate { subcode: 10, .. })
        ));
    }

    #[test]
    fn test_extract_flowspec_ignores_other_families() {
        use crate::bgp::attributes::parse_path_attributes;

        // FlowSpec VPN (SAFI 134) is not interpreted as plain FlowSpec
        let attrs = parse_path_attributes(&[
            0x80, 0x0E, 0x09, 0x00, 0x01, 0x86, 0x00, 0x00, 0x03, 0x05, 0x81, 0x50,
        ])
        .unwrap();
        assert!(extract_flowspec(&attrs).unwrap().nlris.is_empty());

        let attrs = parse_path_attributes(&[
            0x80, 0x0E, 0x09, 0x00, 0x01, 0x85, 0x00, 0x00, 0x03, 0x05, 0x81, 0x50,
        ])
        .unwrap();
        assert_eq!(extract_flowspec(&attrs).unwrap().nlris.len(), 1);
    }
}
