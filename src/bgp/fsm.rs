//! BGP Finite State Machine implementation per RFC 4271 Section 8

use log::{debug, info, warn};
use std::collections::HashMap;
use std::time::Duration;

use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use super::command::PipeCommand;
use super::flowspec::{FlowSpecNlri, TrafficAction};
use super::session::{Message, Session, SessionError};
use super::update_builder::end_of_rib;
use super::update_builder::{PathContext, UpdateBuilder};
use super::validate::{check_attributes, AttrCheck, AttrContext};
use super::{
    Afi, ErrorCode, Notification, Open, OpenOptions, PeerCapabilities, Safi, Update,
    BGP_HEADER_LEN, BGP_MAX_MESSAGE_LEN, CEASE_HARD_RESET,
};

/// Action for a locally announced route given without `then`: discard
const DEFAULT_LOCAL_ACTION: TrafficAction = TrafficAction::RateBytes {
    as_number: 0,
    rate: 0.0,
};

/// The actions of a locally announced route as given, or discard
fn local_actions(given: &[TrafficAction]) -> Vec<TrafficAction> {
    match given {
        [] => vec![DEFAULT_LOCAL_ACTION],
        given => given.to_vec(),
    }
}

/// BGP FSM states per RFC 4271 Section 8.2.2
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FsmState {
    /// Initial state, refuses all incoming connections
    #[default]
    Idle,
    /// Waiting for TCP connection to complete
    Connect,
    /// Listening for incoming TCP connections
    Active,
    /// OPEN message sent, waiting for peer's OPEN
    OpenSent,
    /// Received valid OPEN, waiting for KEEPALIVE/NOTIFICATION
    OpenConfirm,
    /// BGP connection fully established
    Established,
}

impl std::fmt::Display for FsmState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FsmState::Idle => write!(f, "Idle"),
            FsmState::Connect => write!(f, "Connect"),
            FsmState::Active => write!(f, "Active"),
            FsmState::OpenSent => write!(f, "OpenSent"),
            FsmState::OpenConfirm => write!(f, "OpenConfirm"),
            FsmState::Established => write!(f, "Established"),
        }
    }
}

/// BGP FSM events per RFC 4271 Section 8.1
#[derive(Debug, Clone)]
pub enum FsmEvent {
    // === Administrative Events (1-8) ===
    /// Event 1: Local system administrator manually starts peer
    ManualStart,
    /// Event 2: Local system administrator manually stops peer
    ManualStop,
    /// Event 4: Manual start with passive TCP establishment
    ManualStartWithPassiveTcp,

    // === Timer Events (9-13) ===
    /// Event 9: ConnectRetry timer expires
    ConnectRetryTimerExpires,
    /// Event 10: Hold timer expires
    HoldTimerExpires,
    /// Event 11: Keepalive timer expires
    KeepaliveTimerExpires,

    // === TCP Connection Events (14-18) ===
    /// Event 17: TCP connection confirmed (3-way handshake complete)
    TcpConnectionConfirmed,
    /// Event 18: TCP connection fails
    TcpConnectionFails,

    // === BGP Message Events (19-28) ===
    /// Event 19: Valid OPEN message received
    BgpOpen(Open),
    /// Event 21: BGP header error
    BgpHeaderErr { subcode: u8, data: Vec<u8> },
    /// Event 22: OPEN message error
    BgpOpenMsgErr { subcode: u8, data: Vec<u8> },
    /// Event 24: NOTIFICATION with version error
    NotifMsgVerErr,
    /// Event 25: NOTIFICATION message received
    NotifMsg(Notification),
    /// Event 26: KEEPALIVE message received
    KeepAliveMsg,
    /// Event 27: UPDATE message received
    UpdateMsg(Update),
    /// Event 28: UPDATE message error
    UpdateMsgErr { subcode: u8, data: Vec<u8> },

    // === Command Events ===
    /// Command received from named pipe
    CommandReceived(PipeCommand),

    // === Extensions ===
    /// ROUTE-REFRESH message received (RFC 2918)
    RouteRefreshMsg { afi: u16, safi: u8 },
    /// The time set with [`Fsm::set_wakeup`] has come
    Wakeup,
}

impl std::fmt::Display for FsmEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FsmEvent::ManualStart => write!(f, "ManualStart"),
            FsmEvent::ManualStop => write!(f, "ManualStop"),
            FsmEvent::ManualStartWithPassiveTcp => write!(f, "ManualStartWithPassiveTcp"),
            FsmEvent::ConnectRetryTimerExpires => write!(f, "ConnectRetryTimerExpires"),
            FsmEvent::HoldTimerExpires => write!(f, "HoldTimerExpires"),
            FsmEvent::KeepaliveTimerExpires => write!(f, "KeepaliveTimerExpires"),
            FsmEvent::TcpConnectionConfirmed => write!(f, "TcpConnectionConfirmed"),
            FsmEvent::TcpConnectionFails => write!(f, "TcpConnectionFails"),
            FsmEvent::BgpOpen(_) => write!(f, "BgpOpen"),
            FsmEvent::BgpHeaderErr { .. } => write!(f, "BgpHeaderErr"),
            FsmEvent::BgpOpenMsgErr { .. } => write!(f, "BgpOpenMsgErr"),
            FsmEvent::NotifMsgVerErr => write!(f, "NotifMsgVerErr"),
            FsmEvent::NotifMsg(_) => write!(f, "NotifMsg"),
            FsmEvent::KeepAliveMsg => write!(f, "KeepAliveMsg"),
            FsmEvent::UpdateMsg(_) => write!(f, "UpdateMsg"),
            FsmEvent::UpdateMsgErr { .. } => write!(f, "UpdateMsgErr"),
            FsmEvent::CommandReceived(_) => write!(f, "CommandReceived"),
            FsmEvent::RouteRefreshMsg { .. } => write!(f, "RouteRefreshMsg"),
            FsmEvent::Wakeup => write!(f, "Wakeup"),
        }
    }
}

/// Action to be taken after state transition
#[derive(Debug, Clone)]
pub enum FsmAction {
    /// No action required
    None,
    /// Initiate TCP connection to peer
    InitiateTcp,
    /// Listen for incoming TCP connection
    ListenTcp,
    /// Send OPEN message
    SendOpen,
    /// Send KEEPALIVE message
    SendKeepalive,
    /// Send NOTIFICATION message and close connection
    SendNotification {
        error_code: ErrorCode,
        subcode: u8,
        data: Vec<u8>,
    },
    /// Process received UPDATE message
    ProcessUpdate(Update),
    /// Session is now established
    SessionEstablished,
    /// Peer sent NOTIFICATION
    PeerNotification(Notification),
    /// Release all resources
    ReleaseResources,
    /// Send UPDATE message with FlowSpec
    SendUpdate {
        announce: Option<(FlowSpecNlri, Vec<TrafficAction>)>,
        withdraw: Option<FlowSpecNlri>,
    },
    /// The peer asked for our routes of this family again
    ResendLocalRoutes { afi: u16, safi: u8 },
    /// Ask the peer for its FlowSpec routes again
    RequestRefresh,
    /// The time set with [`Fsm::set_wakeup`] has come
    Wakeup,
}

/// Why and how an established session ended
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionDown {
    /// What the peer had advertised
    pub peer: PeerCapabilities,
    /// The way it ended allows the peer's routes to be retained under
    /// Graceful Restart: the connection was lost, or a NOTIFICATION other
    /// than a Hard Reset was exchanged with a peer that handles those
    /// gracefully (RFC 4724 Section 4.2, RFC 8538 Section 4)
    pub graceful: bool,
    /// Both sides set the N bit (RFC 8538)
    pub notification_graceful: bool,
}

/// FSM error types
#[derive(Debug, Error)]
pub enum FsmError {
    #[error("Session error: {0}")]
    Session(#[from] SessionError),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Peer sent NOTIFICATION: {0}")]
    PeerNotification(Notification),
}

/// FSM configuration
#[derive(Debug, Clone)]
pub struct FsmConfig {
    /// Local AS number
    pub my_as: u32,
    /// AS number the peer must present; any AS is accepted when unset
    pub peer_as: Option<u32>,
    /// BGP Router ID
    pub bgp_id: u32,
    /// Configured hold time (will be negotiated)
    pub hold_time: u16,
    /// Peer address to connect to (for active mode)
    pub peer_addr: Option<String>,
    /// Listen address (for passive mode)
    pub listen_addr: Option<String>,
    /// Connect retry time (default: 120 seconds)
    pub connect_retry_time: Duration,
    /// Initial hold time before OPEN received (default: 240 seconds / 4 minutes)
    pub initial_hold_time: Duration,
    /// Restart Time to advertise for Graceful Restart; `None` disables it
    pub graceful_restart_time: Option<u16>,
}

impl FsmConfig {
    pub fn new(my_as: u32, bgp_id: u32, hold_time: u16) -> Self {
        Self {
            my_as,
            peer_as: None,
            bgp_id,
            hold_time,
            peer_addr: None,
            listen_addr: None,
            connect_retry_time: Duration::from_secs(120),
            initial_hold_time: Duration::from_secs(240),
            graceful_restart_time: None,
        }
    }

    pub fn with_peer(mut self, addr: String) -> Self {
        self.peer_addr = Some(addr);
        self
    }

    pub fn with_listen(mut self, addr: String) -> Self {
        self.listen_addr = Some(addr);
        self
    }
}

/// What we need to know about the peer to send it routes
struct PeerInfo {
    capabilities: PeerCapabilities,
    path: PathContext,
}

impl PeerInfo {
    fn new(config: &FsmConfig, peer_open: &Open) -> Self {
        let capabilities = peer_open.capabilities();
        let path = PathContext {
            local_as: config.my_as,
            ebgp: peer_open.asn() != config.my_as,
            peer_four_octet_as: capabilities.four_octet_as.is_some(),
        };
        Self { capabilities, path }
    }
}

/// Send one FlowSpec announcement and/or withdrawal as an UPDATE.
///
/// A route the peer cannot take (family not negotiated, or too large for
/// one message) is skipped with a log line; that is not a session error.
async fn send_flowspec(
    session: &mut Session,
    peer: &PeerInfo,
    announce: Option<(&FlowSpecNlri, &[TrafficAction])>,
    withdraw: Option<&FlowSpecNlri>,
) -> Result<(), FsmError> {
    let mut builder = UpdateBuilder::with_context(peer.path);

    for nlri in announce.iter().map(|(nlri, _)| *nlri).chain(withdraw) {
        if !peer.capabilities.supports(nlri.afi, Safi::FlowSpec) {
            warn!(
                "Peer did not negotiate {:?} FlowSpec, not sending: {}",
                nlri.afi, nlri
            );
            return Ok(());
        }
    }

    if let Some((nlri, actions)) = announce {
        info!("Announcing: {}", nlri);
        builder.announce(nlri.clone(), actions.to_vec());
    }
    if let Some(nlri) = withdraw {
        info!("Withdrawing: {}", nlri);
        builder.withdraw(nlri.clone());
    }

    let body = builder.build();
    if BGP_HEADER_LEN + body.len() > BGP_MAX_MESSAGE_LEN {
        warn!(
            "UPDATE of {} bytes exceeds the BGP message limit, not sending",
            BGP_HEADER_LEN + body.len()
        );
        return Ok(());
    }
    session.send_update(body).await?;
    Ok(())
}

/// Timer state - stores when the timer should fire
#[derive(Debug, Clone)]
struct TimerState {
    /// When the timer should expire (None = timer not running)
    deadline: Option<tokio::time::Instant>,
}

impl TimerState {
    fn new() -> Self {
        Self { deadline: None }
    }

    fn start_if_runtime_available(&mut self, duration: Duration) {
        // Only set the deadline if we're in a Tokio runtime
        // This allows tests to run without a runtime
        if !duration.is_zero() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let _ = handle; // Just checking if we have a runtime
                self.deadline = Some(tokio::time::Instant::now() + duration);
            }
        }
    }

    fn stop(&mut self) {
        self.deadline = None;
    }
}

/// BGP Finite State Machine per RFC 4271
pub struct Fsm {
    /// Configuration
    config: FsmConfig,

    /// Current state
    state: FsmState,

    /// Number of times Connect state has been entered (RFC 4271 Section 8)
    connect_retry_counter: u32,

    /// Negotiated hold time (set after OPEN exchange)
    negotiated_hold_time: Option<Duration>,

    /// Peer's OPEN message (set after receiving valid OPEN)
    peer_open: Option<Open>,

    /// Underlying TCP session
    session: Option<Session>,

    /// TCP listener for passive mode
    listener: Option<TcpListener>,

    /// Connect retry timer state
    connect_retry_timer: TimerState,

    /// Hold timer state
    hold_timer: TimerState,

    /// Keepalive timer state
    keepalive_timer: TimerState,

    /// Command receiver for FlowSpec injection and control commands
    command_rx: Option<mpsc::Receiver<PipeCommand>>,

    /// Routes injected through the command pipe. They outlive the session
    /// and are announced again each time one is established.
    local_routes: HashMap<FlowSpecNlri, Vec<TrafficAction>>,

    /// Set once a shutdown command has been received
    shutdown_requested: bool,

    /// No session has been established since the process started. Sent as
    /// the Restart State bit of the Graceful Restart capability.
    restarted: bool,

    /// How the last established session ended, until taken
    session_down: Option<SessionDown>,

    /// A connection the peer opened while the previous one still looked
    /// alive; it becomes the next session (RFC 4724 Section 4.2)
    pending_stream: Option<TcpStream>,

    /// When to return [`FsmAction::Wakeup`] to the caller
    wakeup: Option<tokio::time::Instant>,

    /// Address of the peer of the current or last connection
    peer_ip: Option<std::net::IpAddr>,
}

impl Fsm {
    /// Create a new FSM in Idle state
    pub fn new(config: FsmConfig) -> Self {
        Self {
            config,
            state: FsmState::Idle,
            connect_retry_counter: 0,
            negotiated_hold_time: None,
            peer_open: None,
            session: None,
            listener: None,
            connect_retry_timer: TimerState::new(),
            hold_timer: TimerState::new(),
            keepalive_timer: TimerState::new(),
            command_rx: None,
            local_routes: HashMap::new(),
            shutdown_requested: false,
            restarted: true,
            session_down: None,
            pending_stream: None,
            wakeup: None,
            peer_ip: None,
        }
    }

    /// Set the command receiver for FlowSpec injection and control commands
    pub fn set_command_receiver(&mut self, rx: mpsc::Receiver<PipeCommand>) {
        self.command_rx = Some(rx);
    }

    /// True once the operator asked for shutdown through the command pipe
    pub fn shutdown_requested(&self) -> bool {
        self.shutdown_requested
    }

    /// What the validation of received path attributes needs to know
    /// about the current session
    pub fn attr_context(&self) -> Option<AttrContext> {
        let peer = self.peer_open.as_ref()?;
        Some(AttrContext {
            local_as: self.config.my_as,
            peer_as: peer.asn(),
            four_octet_as: peer.capabilities().four_octet_as.is_some(),
        })
    }

    /// How the last established session ended. Returns it once.
    pub fn take_session_down(&mut self) -> Option<SessionDown> {
        self.session_down.take()
    }

    /// True if the peer has already opened the connection for the next
    /// session, so there is no reason to wait before starting it
    pub fn has_pending_connection(&self) -> bool {
        self.pending_stream.is_some()
    }

    /// After a failed write: a NOTIFICATION the peer sent before closing,
    /// if one can still be read. A peer that reports an error and closes
    /// makes our next write fail, and the write may be noticed first.
    pub async fn pending_notification(&mut self) -> Option<Notification> {
        let session = self.session.as_mut()?;
        let read = tokio::time::timeout(Duration::from_millis(100), session.read_message());
        match read.await {
            Ok(Ok(Message::Notification(notification))) => Some(notification),
            _ => None,
        }
    }

    /// Have [`Fsm::run_once`] return [`FsmAction::Wakeup`] at `deadline`.
    /// This lets the caller keep a timer of its own without cancelling a
    /// run in progress, which could be in the middle of sending a message.
    pub fn set_wakeup(&mut self, deadline: Option<tokio::time::Instant>) {
        self.wakeup = deadline;
    }

    /// Both sides advertised Graceful Restart with the N bit (RFC 8538)
    fn notification_graceful(&self) -> bool {
        self.config.graceful_restart_time.is_some()
            && self
                .peer_open
                .as_ref()
                .and_then(|open| open.capabilities().graceful_restart)
                .is_some_and(|gr| gr.notification)
    }

    /// Record how an established session is ending. Called before the
    /// transition, while the peer's OPEN is still at hand.
    fn note_session_down(&mut self, event: &FsmEvent) {
        let Some(peer_open) = self.peer_open.as_ref() else {
            return;
        };
        let peer = peer_open.capabilities();
        let notification_graceful = self.notification_graceful();
        let ours = self.config.graceful_restart_time.is_some();

        let graceful = ours
            && peer.graceful_restart.is_some()
            && match event {
                // Plain loss of the connection is always graceful
                FsmEvent::TcpConnectionFails => true,
                // The operator stopping the session never is
                FsmEvent::ManualStop | FsmEvent::CommandReceived(PipeCommand::Shutdown) => false,
                // A Hard Reset from the peer never is
                FsmEvent::NotifMsg(n)
                    if n.error_code == ErrorCode::Cease && n.error_subcode == CEASE_HARD_RESET =>
                {
                    false
                }
                // Anything else ends with a NOTIFICATION one way or the
                // other (hold timer, protocol error), which is graceful
                // only if both sides said so
                _ => notification_graceful,
            };

        self.session_down = Some(SessionDown {
            peer,
            graceful,
            notification_graceful,
        });
    }

    /// Announce every locally injected route to the peer. Called when a
    /// session is established, so routes injected earlier (or before a
    /// reconnect) are not lost.
    pub async fn advertise_local_routes(&mut self) -> Result<(), FsmError> {
        let (Some(session), Some(peer)) = (self.session.as_mut(), self.peer_open.as_ref()) else {
            return Ok(());
        };
        let peer = PeerInfo::new(&self.config, peer);
        for (nlri, actions) in &self.local_routes {
            send_flowspec(session, &peer, Some((nlri, actions.as_slice())), None).await?;
        }

        // End-of-RIB for each family, also when there was nothing to send:
        // a peer that kept our routes across a restart drops the ones we
        // did not repeat when it sees this (RFC 4724 Section 4)
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            if peer.capabilities.supports(afi, Safi::FlowSpec) {
                debug!("Sending End-of-RIB for {:?} FlowSpec", afi);
                session.send_update(end_of_rib(afi)).await?;
            }
        }
        Ok(())
    }

    /// Keep the set of locally injected routes in step with a pipe command
    fn record_local_route(&mut self, cmd: &super::command::Command) {
        use super::command::Operation;

        match cmd.operation {
            Operation::Announce => {
                self.local_routes
                    .insert(cmd.flowspec.clone(), local_actions(&cmd.actions));
            }
            Operation::Withdraw => {
                self.local_routes.remove(&cmd.flowspec);
            }
        }
    }

    /// Get current state
    pub fn state(&self) -> FsmState {
        self.state
    }

    /// Get peer's OPEN message (if received)
    pub fn peer_open(&self) -> Option<&Open> {
        self.peer_open.as_ref()
    }

    /// Get negotiated hold time
    pub fn negotiated_hold_time(&self) -> Option<Duration> {
        self.negotiated_hold_time
    }

    // === Timer Management ===

    fn start_connect_retry_timer(&mut self) {
        self.connect_retry_timer
            .start_if_runtime_available(self.config.connect_retry_time);
    }

    fn stop_connect_retry_timer(&mut self) {
        self.connect_retry_timer.stop();
    }

    fn start_hold_timer(&mut self, duration: Duration) {
        self.hold_timer.start_if_runtime_available(duration);
    }

    fn stop_hold_timer(&mut self) {
        self.hold_timer.stop();
    }

    fn restart_hold_timer(&mut self) {
        if let Some(negotiated) = self.negotiated_hold_time {
            self.hold_timer.start_if_runtime_available(negotiated);
        }
    }

    fn start_keepalive_timer(&mut self) {
        let keepalive_time = self
            .negotiated_hold_time
            .map(|h| h / 3)
            .unwrap_or(Duration::from_secs(30));

        self.keepalive_timer
            .start_if_runtime_available(keepalive_time);
    }

    fn restart_keepalive_timer(&mut self) {
        self.start_keepalive_timer();
    }

    fn stop_all_timers(&mut self) {
        self.connect_retry_timer.stop();
        self.hold_timer.stop();
        self.keepalive_timer.stop();
    }

    // === Hold Time Negotiation ===

    /// Negotiate hold time per RFC 4271 Section 4.2
    fn negotiate_hold_time(&self, peer_open: &Open) -> Duration {
        let local_hold = self.config.hold_time as u64;
        let peer_hold = peer_open.hold_time as u64;

        // Hold time must be 0 (no keepalives) or at least 3 seconds
        if peer_hold == 0 || local_hold == 0 {
            return Duration::ZERO;
        }

        let negotiated = local_hold.min(peer_hold);

        // RFC 4271: Hold Time < 3 seconds is invalid (except 0)
        if negotiated < 3 {
            return Duration::ZERO;
        }

        Duration::from_secs(negotiated)
    }

    // === State Transition Logic ===

    /// Process an event and return the resulting action
    pub fn handle_event(&mut self, event: FsmEvent) -> FsmAction {
        let old_state = self.state;
        // Only these leave the session as it is; anything else ends it
        let keeps_session = matches!(
            event,
            FsmEvent::KeepAliveMsg
                | FsmEvent::UpdateMsg(_)
                | FsmEvent::KeepaliveTimerExpires
                | FsmEvent::RouteRefreshMsg { .. }
                | FsmEvent::Wakeup
                | FsmEvent::CommandReceived(PipeCommand::FlowSpec(_))
                | FsmEvent::CommandReceived(PipeCommand::Refresh)
        );
        if old_state == FsmState::Established && !keeps_session {
            self.note_session_down(&event);
        }

        let (next_state, action) = self.transition(event);
        self.state = next_state;
        if next_state == FsmState::Established {
            // An event that turned out not to end the session after all
            self.session_down = None;
        }

        if old_state != next_state {
            info!("State: {} -> {}", old_state, next_state);
        }

        action
    }

    fn transition(&mut self, event: FsmEvent) -> (FsmState, FsmAction) {
        // Local routes are recorded in every state; only sending them
        // depends on the session
        if let FsmEvent::CommandReceived(PipeCommand::FlowSpec(cmd)) = &event {
            self.record_local_route(cmd);
        }

        match (&self.state, event) {
            // The caller's timer: nothing changes here
            (_, FsmEvent::Wakeup) => (self.state, FsmAction::Wakeup),

            // === Command Events ===
            (FsmState::Established, FsmEvent::CommandReceived(PipeCommand::Refresh)) => {
                (FsmState::Established, FsmAction::RequestRefresh)
            }
            (_, FsmEvent::CommandReceived(PipeCommand::Refresh)) => {
                info!("Session not established; nothing to refresh");
                (self.state, FsmAction::None)
            }

            // Handle shutdown command in any state - triggers ManualStop
            (_, FsmEvent::CommandReceived(PipeCommand::Shutdown)) => {
                info!("Shutdown command received");
                self.shutdown_requested = true;
                // Delegate to ManualStop handling
                self.transition(FsmEvent::ManualStop)
            }

            // Handle FlowSpec command in Established state - send UPDATE
            (FsmState::Established, FsmEvent::CommandReceived(PipeCommand::FlowSpec(cmd))) => {
                use super::command::Operation;

                let (announce, withdraw) = match cmd.operation {
                    Operation::Announce => {
                        let actions = local_actions(&cmd.actions);
                        (Some((cmd.flowspec, actions)), None)
                    }
                    Operation::Withdraw => (None, Some(cmd.flowspec)),
                };

                (
                    FsmState::Established,
                    FsmAction::SendUpdate { announce, withdraw },
                )
            }

            // Not established: the route is recorded and sent once it is
            (_, FsmEvent::CommandReceived(PipeCommand::FlowSpec(_))) => {
                info!("Session not established; the route is announced when it is");
                (self.state, FsmAction::None)
            }

            // === Idle State ===
            (FsmState::Idle, FsmEvent::ManualStart) => {
                self.connect_retry_counter = 0;
                self.start_connect_retry_timer();
                (FsmState::Connect, FsmAction::InitiateTcp)
            }

            (FsmState::Idle, FsmEvent::ManualStartWithPassiveTcp) => {
                self.connect_retry_counter = 0;
                self.start_connect_retry_timer();
                (FsmState::Active, FsmAction::ListenTcp)
            }

            // Ignore other events in Idle
            (FsmState::Idle, _) => (FsmState::Idle, FsmAction::None),

            // === Connect State ===
            (FsmState::Connect, FsmEvent::ManualStop) => {
                self.stop_all_timers();
                self.connect_retry_counter = 0;
                (FsmState::Idle, FsmAction::ReleaseResources)
            }

            (FsmState::Connect, FsmEvent::ConnectRetryTimerExpires) => {
                self.connect_retry_counter += 1;
                self.start_connect_retry_timer();
                (FsmState::Connect, FsmAction::InitiateTcp)
            }

            (FsmState::Connect, FsmEvent::TcpConnectionConfirmed) => {
                self.stop_connect_retry_timer();
                self.start_hold_timer(self.config.initial_hold_time);
                (FsmState::OpenSent, FsmAction::SendOpen)
            }

            (FsmState::Connect, FsmEvent::TcpConnectionFails) => {
                self.connect_retry_counter += 1;
                self.start_connect_retry_timer();
                (FsmState::Active, FsmAction::ListenTcp)
            }

            (FsmState::Connect, FsmEvent::BgpHeaderErr { subcode, data }) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::MessageHeader,
                        subcode,
                        data,
                    },
                )
            }

            (FsmState::Connect, FsmEvent::BgpOpenMsgErr { subcode, data }) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::OpenMessage,
                        subcode,
                        data,
                    },
                )
            }

            (FsmState::Connect, FsmEvent::NotifMsgVerErr) => {
                self.stop_all_timers();
                (FsmState::Idle, FsmAction::ReleaseResources)
            }

            // Other events in Connect -> go to Idle with FSM error
            (FsmState::Connect, event) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                warn!("Unexpected event {} in Connect state", event);
                (FsmState::Idle, FsmAction::ReleaseResources)
            }

            // === Active State ===
            (FsmState::Active, FsmEvent::ManualStop) => {
                self.stop_all_timers();
                self.connect_retry_counter = 0;
                (FsmState::Idle, FsmAction::ReleaseResources)
            }

            (FsmState::Active, FsmEvent::ConnectRetryTimerExpires) => {
                self.connect_retry_counter += 1;
                self.start_connect_retry_timer();
                (FsmState::Connect, FsmAction::InitiateTcp)
            }

            (FsmState::Active, FsmEvent::TcpConnectionConfirmed) => {
                self.stop_connect_retry_timer();
                self.start_hold_timer(self.config.initial_hold_time);
                (FsmState::OpenSent, FsmAction::SendOpen)
            }

            (FsmState::Active, FsmEvent::TcpConnectionFails) => {
                self.connect_retry_counter += 1;
                self.start_connect_retry_timer();
                (FsmState::Idle, FsmAction::ReleaseResources)
            }

            (FsmState::Active, FsmEvent::BgpHeaderErr { subcode, data }) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::MessageHeader,
                        subcode,
                        data,
                    },
                )
            }

            (FsmState::Active, FsmEvent::BgpOpenMsgErr { subcode, data }) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::OpenMessage,
                        subcode,
                        data,
                    },
                )
            }

            // Other events in Active -> go to Idle
            (FsmState::Active, event) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                warn!("Unexpected event {} in Active state", event);
                (FsmState::Idle, FsmAction::ReleaseResources)
            }

            // === OpenSent State ===
            (FsmState::OpenSent, FsmEvent::ManualStop) => {
                self.stop_all_timers();
                self.connect_retry_counter = 0;
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::Cease,
                        subcode: 2, // Administrative Shutdown
                        data: vec![],
                    },
                )
            }

            (FsmState::OpenSent, FsmEvent::HoldTimerExpires) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::HoldTimerExpired,
                        subcode: 0,
                        data: vec![],
                    },
                )
            }

            (FsmState::OpenSent, FsmEvent::TcpConnectionFails) => {
                self.stop_hold_timer();
                self.start_connect_retry_timer();
                (FsmState::Active, FsmAction::ListenTcp)
            }

            (FsmState::OpenSent, FsmEvent::BgpOpen(peer_open)) => {
                self.stop_connect_retry_timer();

                // Negotiate hold time
                let negotiated = self.negotiate_hold_time(&peer_open);
                self.negotiated_hold_time = Some(negotiated);
                self.peer_open = Some(peer_open);

                if negotiated.is_zero() {
                    // HoldTime of 0 means no keepalives
                    self.stop_hold_timer();
                } else {
                    self.start_hold_timer(negotiated);
                    self.start_keepalive_timer();
                }

                (FsmState::OpenConfirm, FsmAction::SendKeepalive)
            }

            (FsmState::OpenSent, FsmEvent::BgpHeaderErr { subcode, data }) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::MessageHeader,
                        subcode,
                        data,
                    },
                )
            }

            (FsmState::OpenSent, FsmEvent::BgpOpenMsgErr { subcode, data }) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::OpenMessage,
                        subcode,
                        data,
                    },
                )
            }

            (FsmState::OpenSent, FsmEvent::NotifMsgVerErr) => {
                self.stop_all_timers();
                (FsmState::Idle, FsmAction::ReleaseResources)
            }

            (FsmState::OpenSent, FsmEvent::NotifMsg(notification)) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (FsmState::Idle, FsmAction::PeerNotification(notification))
            }

            // Other events in OpenSent -> FSM error
            (FsmState::OpenSent, event) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                warn!("Unexpected event {} in OpenSent state", event);
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::FiniteStateMachine,
                        subcode: 1, // Unexpected in OpenSent
                        data: vec![],
                    },
                )
            }

            // === OpenConfirm State ===
            (FsmState::OpenConfirm, FsmEvent::ManualStop) => {
                self.stop_all_timers();
                self.connect_retry_counter = 0;
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::Cease,
                        subcode: 2, // Administrative Shutdown
                        data: vec![],
                    },
                )
            }

            (FsmState::OpenConfirm, FsmEvent::HoldTimerExpires) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::HoldTimerExpired,
                        subcode: 0,
                        data: vec![],
                    },
                )
            }

            (FsmState::OpenConfirm, FsmEvent::KeepaliveTimerExpires) => {
                self.restart_keepalive_timer();
                (FsmState::OpenConfirm, FsmAction::SendKeepalive)
            }

            (FsmState::OpenConfirm, FsmEvent::TcpConnectionFails) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (FsmState::Idle, FsmAction::ReleaseResources)
            }

            (FsmState::OpenConfirm, FsmEvent::KeepAliveMsg) => {
                self.restart_hold_timer();
                // From here on a new session is a reconnect, not a restart
                self.restarted = false;
                (FsmState::Established, FsmAction::SessionEstablished)
            }

            (FsmState::OpenConfirm, FsmEvent::NotifMsgVerErr) => {
                self.stop_all_timers();
                (FsmState::Idle, FsmAction::ReleaseResources)
            }

            (FsmState::OpenConfirm, FsmEvent::NotifMsg(notification)) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (FsmState::Idle, FsmAction::PeerNotification(notification))
            }

            (FsmState::OpenConfirm, FsmEvent::BgpHeaderErr { subcode, data }) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::MessageHeader,
                        subcode,
                        data,
                    },
                )
            }

            (FsmState::OpenConfirm, FsmEvent::BgpOpenMsgErr { subcode, data }) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::OpenMessage,
                        subcode,
                        data,
                    },
                )
            }

            // Other events in OpenConfirm -> FSM error
            (FsmState::OpenConfirm, event) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                warn!("Unexpected event {} in OpenConfirm state", event);
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::FiniteStateMachine,
                        subcode: 2, // Unexpected in OpenConfirm
                        data: vec![],
                    },
                )
            }

            // === Established State ===
            (FsmState::Established, FsmEvent::ManualStop) => {
                self.stop_all_timers();
                self.connect_retry_counter = 0;
                // Where NOTIFICATIONs are graceful, an administrative
                // shutdown has to say it is final: a Hard Reset carrying
                // the Cease it stands for (RFC 8538 Sections 3.1, 5.1)
                let (subcode, data) = if self.notification_graceful() {
                    (CEASE_HARD_RESET, vec![6, 2])
                } else {
                    (2, vec![]) // Administrative Shutdown
                };
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::Cease,
                        subcode,
                        data,
                    },
                )
            }

            (FsmState::Established, FsmEvent::RouteRefreshMsg { afi, safi }) => (
                FsmState::Established,
                FsmAction::ResendLocalRoutes { afi, safi },
            ),

            (FsmState::Established, FsmEvent::HoldTimerExpires) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::HoldTimerExpired,
                        subcode: 0,
                        data: vec![],
                    },
                )
            }

            (FsmState::Established, FsmEvent::KeepaliveTimerExpires) => {
                self.restart_keepalive_timer();
                (FsmState::Established, FsmAction::SendKeepalive)
            }

            (FsmState::Established, FsmEvent::TcpConnectionFails) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (FsmState::Idle, FsmAction::ReleaseResources)
            }

            (FsmState::Established, FsmEvent::KeepAliveMsg) => {
                self.restart_hold_timer();
                (FsmState::Established, FsmAction::None)
            }

            (FsmState::Established, FsmEvent::UpdateMsg(update)) => {
                self.restart_hold_timer();
                (FsmState::Established, FsmAction::ProcessUpdate(update))
            }

            (FsmState::Established, FsmEvent::UpdateMsgErr { subcode, data }) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::UpdateMessage,
                        subcode,
                        data,
                    },
                )
            }

            (FsmState::Established, FsmEvent::NotifMsg(notification)) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (FsmState::Idle, FsmAction::PeerNotification(notification))
            }

            (FsmState::Established, FsmEvent::NotifMsgVerErr) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (FsmState::Idle, FsmAction::ReleaseResources)
            }

            (FsmState::Established, FsmEvent::BgpHeaderErr { subcode, data }) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::MessageHeader,
                        subcode,
                        data,
                    },
                )
            }

            // Other events in Established -> FSM error
            (FsmState::Established, event) => {
                self.stop_all_timers();
                self.connect_retry_counter += 1;
                warn!("Unexpected event {} in Established state", event);
                (
                    FsmState::Idle,
                    FsmAction::SendNotification {
                        error_code: ErrorCode::FiniteStateMachine,
                        subcode: 3, // Unexpected in Established
                        data: vec![],
                    },
                )
            }
        }
    }

    // === Event Loop ===

    /// Wait for the next event (timer expiry or message)
    pub async fn wait_for_event(&mut self) -> Result<FsmEvent, FsmError> {
        use tokio::time::sleep_until;

        loop {
            tokio::select! {
                biased;

                // Connect retry timer
                _ = async {
                    if let Some(deadline) = self.connect_retry_timer.deadline {
                        sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    self.connect_retry_timer.stop();
                    return Ok(FsmEvent::ConnectRetryTimerExpires);
                }

                // Hold timer
                _ = async {
                    if let Some(deadline) = self.hold_timer.deadline {
                        sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    self.hold_timer.stop();
                    return Ok(FsmEvent::HoldTimerExpires);
                }

                // Keepalive timer
                _ = async {
                    if let Some(deadline) = self.keepalive_timer.deadline {
                        sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    self.keepalive_timer.stop();
                    return Ok(FsmEvent::KeepaliveTimerExpires);
                }

                // The caller's own timer
                _ = async {
                    if let Some(deadline) = self.wakeup {
                        sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    self.wakeup = None;
                    return Ok(FsmEvent::Wakeup);
                }

                // Incoming TCP connection
                result = async {
                    if let Some(ref listener) = self.listener {
                        listener.accept().await
                    } else {
                        std::future::pending::<std::io::Result<(TcpStream, std::net::SocketAddr)>>().await
                    }
                } => {
                    match result {
                        Ok((stream, peer_addr)) if self.session.is_some() => {
                            // A peer that does Graceful Restart and opens a
                            // new connection has restarted without the old
                            // one being torn down: the old one is dead, and
                            // the new one is used (RFC 4724 Section 4.2)
                            // Only from the same address, and only if the
                            // peer listed at least one family (Section 5).
                            let peer_does_gr = self.state == FsmState::Established
                                && self.config.graceful_restart_time.is_some()
                                && self.peer_ip == Some(peer_addr.ip())
                                && self.peer_open.as_ref().is_some_and(|open| {
                                    open.capabilities()
                                        .graceful_restart
                                        .is_some_and(|gr| !gr.families.is_empty())
                                });
                            if peer_does_gr {
                                info!(
                                    "New connection from {} replaces the established one",
                                    peer_addr
                                );
                                self.pending_stream = Some(stream);
                                return Ok(FsmEvent::TcpConnectionFails);
                            }
                            info!("Refusing a second connection from {}", peer_addr);
                            drop(stream);
                        }
                        Ok((stream, peer_addr)) => {
                            info!("Accepted connection from {}", peer_addr);
                            self.peer_ip = Some(peer_addr.ip());
                            let session = Session::new(
                                stream,
                                self.config.my_as,
                                self.config.bgp_id,
                                self.config.hold_time,
                            );
                            self.session = Some(session);
                            return Ok(FsmEvent::TcpConnectionConfirmed);
                        }
                        Err(e) => {
                            // A failed accept says nothing about a session
                            // that is running. Back off so a persistent
                            // error (out of descriptors) does not spin.
                            warn!("Accept failed: {}", e);
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                }

                // Command from pipe
                result = async {
                    if let Some(ref mut rx) = self.command_rx {
                        rx.recv().await
                    } else {
                        std::future::pending::<Option<PipeCommand>>().await
                    }
                } => {
                    if let Some(cmd) = result {
                        return Ok(FsmEvent::CommandReceived(cmd));
                    }
                    // Channel closed: stop polling it, or this arm would
                    // complete immediately forever
                    self.command_rx = None;
                }

                // BGP message from session
                result = async {
                    if let Some(ref mut session) = self.session {
                        session.read_message().await
                    } else {
                        std::future::pending::<Result<Message, SessionError>>().await
                    }
                } => {
                    match result {
                        Ok(Message::Open(open)) => {
                            // Validate OPEN message per RFC 4271 Section 6.2
                            if let Err(e) = open.validate(self.config.bgp_id) {
                                warn!("OPEN validation failed: {}", e.description);
                                return Ok(FsmEvent::BgpOpenMsgErr {
                                    subcode: e.subcode,
                                    data: e.data,
                                });
                            }
                            // Bad Peer AS (RFC 4271 Section 6.2)
                            if let Some(expected) = self.config.peer_as {
                                if open.asn() != expected {
                                    warn!(
                                        "Peer AS {} does not match configured {}",
                                        open.asn(),
                                        expected
                                    );
                                    return Ok(FsmEvent::BgpOpenMsgErr {
                                        subcode: 2,
                                        data: vec![],
                                    });
                                }
                            }
                            return Ok(FsmEvent::BgpOpen(open));
                        }
                        Ok(Message::Keepalive) => {
                            return Ok(FsmEvent::KeepAliveMsg);
                        }
                        Ok(Message::Update(update)) => {
                            // Validate UPDATE message per RFC 4271 Section 6.3
                            // Errors that cost the session are found here;
                            // the milder ones are the caller's to act on
                            // when it processes the UPDATE
                            if let Some(ctx) = self.attr_context() {
                                if let AttrCheck::Reset { subcode, data, reason } =
                                    check_attributes(&update.path_attributes, &ctx)
                                {
                                    warn!("UPDATE validation failed: {}", reason);
                                    return Ok(FsmEvent::UpdateMsgErr { subcode, data });
                                }
                            }
                            return Ok(FsmEvent::UpdateMsg(update));
                        }
                        Ok(Message::RouteRefresh { afi, safi }) => {
                            return Ok(FsmEvent::RouteRefreshMsg { afi, safi });
                        }
                        Ok(Message::Notification(n)) => {
                            // Check if it's a version error
                            if n.error_code == ErrorCode::OpenMessage && n.error_subcode == 1 {
                                return Ok(FsmEvent::NotifMsgVerErr);
                            }
                            return Ok(FsmEvent::NotifMsg(n));
                        }
                        Err(SessionError::NotSynchronized) => {
                            warn!("Bad marker in message header");
                            return Ok(FsmEvent::BgpHeaderErr {
                                subcode: 1, // Connection Not Synchronized
                                data: vec![],
                            });
                        }
                        Err(SessionError::BadLength(length)) => {
                            warn!("Bad message length {}", length);
                            return Ok(FsmEvent::BgpHeaderErr {
                                subcode: 2, // Bad Message Length
                                data: length.to_be_bytes().to_vec(),
                            });
                        }
                        Err(SessionError::BadType(type_code)) => {
                            warn!("Bad message type {}", type_code);
                            return Ok(FsmEvent::BgpHeaderErr {
                                subcode: 3, // Bad Message Type
                                data: vec![type_code],
                            });
                        }
                        Err(SessionError::BadOpen { subcode, data, reason }) => {
                            warn!("Malformed OPEN: {}", reason);
                            return Ok(FsmEvent::BgpOpenMsgErr { subcode, data });
                        }
                        Err(SessionError::BadUpdate { subcode, reason }) => {
                            warn!("Malformed UPDATE: {}", reason);
                            return Ok(FsmEvent::UpdateMsgErr {
                                subcode,
                                data: vec![],
                            });
                        }
                        Err(e) => {
                            info!("Connection lost: {}", e);
                            return Ok(FsmEvent::TcpConnectionFails);
                        }
                    }
                }
            }
        }
    }

    /// Execute an action returned by handle_event
    /// Returns an optional follow-up event that should be processed
    pub async fn execute_action(
        &mut self,
        action: FsmAction,
    ) -> Result<Option<FsmEvent>, FsmError> {
        match action {
            FsmAction::None => Ok(None),

            FsmAction::InitiateTcp => {
                if let Some(ref addr) = self.config.peer_addr {
                    info!("Initiating TCP connection to {}", addr);
                    match TcpStream::connect(addr).await {
                        Ok(stream) => {
                            let session = Session::new(
                                stream,
                                self.config.my_as,
                                self.config.bgp_id,
                                self.config.hold_time,
                            );
                            self.session = Some(session);
                            // Return follow-up event
                            return Ok(Some(FsmEvent::TcpConnectionConfirmed));
                        }
                        Err(e) => {
                            warn!("TCP connect failed: {}", e);
                            return Ok(Some(FsmEvent::TcpConnectionFails));
                        }
                    }
                }
                Ok(None)
            }

            FsmAction::ListenTcp => {
                // Every path here follows a failed or absent connection
                self.session = None;

                // The peer may already have opened the next connection
                if let Some(stream) = self.pending_stream.take() {
                    self.session = Some(Session::new(
                        stream,
                        self.config.my_as,
                        self.config.bgp_id,
                        self.config.hold_time,
                    ));
                    return Ok(Some(FsmEvent::TcpConnectionConfirmed));
                }

                // The listener is kept across sessions: connections made
                // while no session is running wait in its backlog
                if self.listener.is_some() {
                    return Ok(None);
                }
                if let Some(ref addr) = self.config.listen_addr {
                    info!("Starting TCP listener on {}", addr);
                    match TcpListener::bind(addr).await {
                        Ok(listener) => {
                            self.listener = Some(listener);
                            Ok(None)
                        }
                        Err(e) => {
                            warn!("TCP listen failed: {}", e);
                            Err(FsmError::Io(e))
                        }
                    }
                } else {
                    Ok(None)
                }
            }

            FsmAction::SendOpen => {
                if let Some(ref mut session) = self.session {
                    debug!("Sending OPEN");
                    let options = OpenOptions {
                        graceful_restart_time: self.config.graceful_restart_time,
                        restarted: self.restarted,
                    };
                    session.send_open(&options).await?;
                }
                Ok(None)
            }

            FsmAction::SendKeepalive => {
                if let Some(ref mut session) = self.session {
                    debug!("Sending KEEPALIVE");
                    session.send_keepalive().await?;
                }
                Ok(None)
            }

            FsmAction::SendNotification {
                error_code,
                subcode,
                data,
            } => {
                if let Some(ref mut session) = self.session {
                    info!("Sending NOTIFICATION {:?} subcode {}", error_code, subcode);
                    // The session is over whether or not this gets out
                    let sent = session.send_notification(error_code, subcode, data).await;
                    self.release_resources();
                    sent?;
                } else {
                    self.release_resources();
                }
                Ok(None)
            }

            FsmAction::ProcessUpdate(update) => {
                // The update is returned to the caller for processing
                // This action is a no-op here; the caller handles it
                let _ = update;
                Ok(None)
            }

            FsmAction::SessionEstablished => {
                info!("Session ESTABLISHED");
                Ok(None)
            }

            FsmAction::PeerNotification(notification) => {
                debug!("Peer sent NOTIFICATION: {}", notification);
                self.release_resources();
                Err(FsmError::PeerNotification(notification))
            }

            FsmAction::ReleaseResources => {
                self.release_resources();
                Ok(None)
            }

            FsmAction::SendUpdate { announce, withdraw } => {
                let (Some(session), Some(peer)) = (self.session.as_mut(), self.peer_open.as_ref())
                else {
                    warn!("No session available for SendUpdate");
                    return Ok(None);
                };
                let peer = PeerInfo::new(&self.config, peer);
                let announce = announce
                    .as_ref()
                    .map(|(nlri, actions)| (nlri, actions.as_slice()));
                send_flowspec(session, &peer, announce, withdraw.as_ref()).await?;
                Ok(None)
            }

            FsmAction::ResendLocalRoutes { afi, safi } => {
                let (Some(session), Some(peer)) = (self.session.as_mut(), self.peer_open.as_ref())
                else {
                    return Ok(None);
                };
                // A request for a family we did not advertise is ignored
                // (RFC 2918 Section 4)
                let family = [Afi::Ipv4, Afi::Ipv6]
                    .into_iter()
                    .find(|a| (*a as u16, Safi::FlowSpec as u8) == (afi, safi));
                let Some(family) = family else {
                    info!("Ignoring ROUTE-REFRESH for AFI {} SAFI {}", afi, safi);
                    return Ok(None);
                };

                info!("Peer asked for {:?} FlowSpec routes again", family);
                let peer = PeerInfo::new(&self.config, peer);
                for (nlri, actions) in &self.local_routes {
                    if nlri.afi == family {
                        send_flowspec(session, &peer, Some((nlri, actions.as_slice())), None)
                            .await?;
                    }
                }
                Ok(None)
            }

            FsmAction::RequestRefresh => {
                let (Some(session), Some(peer)) = (self.session.as_mut(), self.peer_open.as_ref())
                else {
                    return Ok(None);
                };
                let capabilities = peer.capabilities();
                // Only a peer that advertised the capability may be asked
                if !capabilities.route_refresh {
                    warn!("Peer does not support ROUTE-REFRESH");
                    return Ok(None);
                }
                for afi in [Afi::Ipv4, Afi::Ipv6] {
                    if capabilities.supports(afi, Safi::FlowSpec) {
                        info!("Asking the peer for its {:?} FlowSpec routes again", afi);
                        session
                            .send_route_refresh(afi as u16, Safi::FlowSpec as u8)
                            .await?;
                    }
                }
                Ok(None)
            }

            // Returned to the caller, like ProcessUpdate
            FsmAction::Wakeup => Ok(None),
        }
    }

    fn release_resources(&mut self) {
        self.session = None;
        self.peer_open = None;
        self.negotiated_hold_time = None;
    }

    /// Run one iteration of the FSM event loop
    /// Returns the action that was taken (useful for ProcessUpdate and SessionEstablished)
    pub async fn run_once(&mut self) -> Result<FsmAction, FsmError> {
        let event = self.wait_for_event().await?;
        let mut action = self.handle_event(event);

        // For ProcessUpdate and SessionEstablished, return immediately
        // so the caller can handle them
        match &action {
            FsmAction::ProcessUpdate(_) | FsmAction::SessionEstablished | FsmAction::Wakeup => {
                return Ok(action);
            }
            FsmAction::PeerNotification(_) => {
                // Execute to clean up resources, then return
                self.execute_action(action.clone()).await.ok();
                return Ok(action);
            }
            _ => {}
        }

        // Execute actions and handle any follow-up events
        while let Some(follow_up_event) = self.execute_action(action).await? {
            action = self.handle_event(follow_up_event);
            // Check if this new action needs special handling
            if matches!(
                action,
                FsmAction::ProcessUpdate(_) | FsmAction::SessionEstablished
            ) {
                return Ok(action);
            }
        }

        Ok(FsmAction::None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> FsmConfig {
        FsmConfig::new(65001, 0x0A000001, 180)
    }

    #[test]
    fn test_idle_to_connect_on_manual_start() {
        let mut fsm = Fsm::new(test_config());
        assert_eq!(fsm.state(), FsmState::Idle);

        let action = fsm.handle_event(FsmEvent::ManualStart);
        assert_eq!(fsm.state(), FsmState::Connect);
        assert!(matches!(action, FsmAction::InitiateTcp));
    }

    #[test]
    fn test_idle_to_active_on_passive_start() {
        let mut fsm = Fsm::new(test_config());
        assert_eq!(fsm.state(), FsmState::Idle);

        let action = fsm.handle_event(FsmEvent::ManualStartWithPassiveTcp);
        assert_eq!(fsm.state(), FsmState::Active);
        assert!(matches!(action, FsmAction::ListenTcp));
    }

    #[test]
    fn test_connect_to_opensent_on_tcp() {
        let mut fsm = Fsm::new(test_config());
        fsm.handle_event(FsmEvent::ManualStart);
        assert_eq!(fsm.state(), FsmState::Connect);

        let action = fsm.handle_event(FsmEvent::TcpConnectionConfirmed);
        assert_eq!(fsm.state(), FsmState::OpenSent);
        assert!(matches!(action, FsmAction::SendOpen));
    }

    #[test]
    fn test_opensent_to_openconfirm_on_open() {
        let mut fsm = Fsm::new(test_config());
        fsm.handle_event(FsmEvent::ManualStart);
        fsm.handle_event(FsmEvent::TcpConnectionConfirmed);
        assert_eq!(fsm.state(), FsmState::OpenSent);

        let peer_open = Open::new(65002, 90, 0x0A000002);
        let action = fsm.handle_event(FsmEvent::BgpOpen(peer_open));
        assert_eq!(fsm.state(), FsmState::OpenConfirm);
        assert!(matches!(action, FsmAction::SendKeepalive));
        assert!(fsm.peer_open().is_some());
    }

    #[test]
    fn test_openconfirm_to_established_on_keepalive() {
        let mut fsm = Fsm::new(test_config());
        fsm.handle_event(FsmEvent::ManualStart);
        fsm.handle_event(FsmEvent::TcpConnectionConfirmed);
        let peer_open = Open::new(65002, 90, 0x0A000002);
        fsm.handle_event(FsmEvent::BgpOpen(peer_open));
        assert_eq!(fsm.state(), FsmState::OpenConfirm);

        let action = fsm.handle_event(FsmEvent::KeepAliveMsg);
        assert_eq!(fsm.state(), FsmState::Established);
        assert!(matches!(action, FsmAction::SessionEstablished));
    }

    #[test]
    fn test_hold_timer_expires() {
        let mut fsm = Fsm::new(test_config());
        fsm.handle_event(FsmEvent::ManualStart);
        fsm.handle_event(FsmEvent::TcpConnectionConfirmed);
        assert_eq!(fsm.state(), FsmState::OpenSent);

        let action = fsm.handle_event(FsmEvent::HoldTimerExpires);
        assert_eq!(fsm.state(), FsmState::Idle);
        assert!(matches!(
            action,
            FsmAction::SendNotification {
                error_code: ErrorCode::HoldTimerExpired,
                ..
            }
        ));
    }

    #[test]
    fn test_hold_time_negotiation() {
        let config = FsmConfig::new(65001, 0x0A000001, 180);
        let fsm = Fsm::new(config);

        // Peer with lower hold time
        let peer_open = Open::new(65002, 90, 0x0A000002);
        let negotiated = fsm.negotiate_hold_time(&peer_open);
        assert_eq!(negotiated, Duration::from_secs(90));

        // Peer with zero hold time
        let peer_open = Open::new(65002, 0, 0x0A000002);
        let negotiated = fsm.negotiate_hold_time(&peer_open);
        assert_eq!(negotiated, Duration::ZERO);
    }

    #[test]
    fn test_established_keepalive_restarts_hold_timer() {
        let mut fsm = Fsm::new(test_config());
        fsm.handle_event(FsmEvent::ManualStart);
        fsm.handle_event(FsmEvent::TcpConnectionConfirmed);
        let peer_open = Open::new(65002, 90, 0x0A000002);
        fsm.handle_event(FsmEvent::BgpOpen(peer_open));
        fsm.handle_event(FsmEvent::KeepAliveMsg);
        assert_eq!(fsm.state(), FsmState::Established);

        // Receiving keepalive should stay in Established
        let action = fsm.handle_event(FsmEvent::KeepAliveMsg);
        assert_eq!(fsm.state(), FsmState::Established);
        assert!(matches!(action, FsmAction::None));
    }

    #[test]
    fn test_shutdown_command_triggers_manual_stop() {
        use crate::bgp::command::PipeCommand;

        let mut fsm = Fsm::new(test_config());
        fsm.handle_event(FsmEvent::ManualStart);
        fsm.handle_event(FsmEvent::TcpConnectionConfirmed);
        let peer_open = Open::new(65002, 90, 0x0A000002);
        fsm.handle_event(FsmEvent::BgpOpen(peer_open));
        fsm.handle_event(FsmEvent::KeepAliveMsg);
        assert_eq!(fsm.state(), FsmState::Established);

        // Shutdown command should trigger ManualStop -> Idle
        let action = fsm.handle_event(FsmEvent::CommandReceived(PipeCommand::Shutdown));
        assert_eq!(fsm.state(), FsmState::Idle);
        assert!(matches!(
            action,
            FsmAction::SendNotification {
                error_code: ErrorCode::Cease,
                subcode: 2, // Administrative Shutdown
                ..
            }
        ));
    }

    #[test]
    fn test_shutdown_command_sets_flag() {
        let mut fsm = Fsm::new(test_config());
        fsm.handle_event(FsmEvent::ManualStartWithPassiveTcp);
        assert!(!fsm.shutdown_requested());
        fsm.handle_event(FsmEvent::CommandReceived(PipeCommand::Shutdown));
        assert!(fsm.shutdown_requested());
        assert_eq!(fsm.state(), FsmState::Idle);
    }

    #[test]
    fn test_local_routes_recorded_without_session() {
        use crate::bgp::command::parse_pipe_command;
        let cmd = |line: &str| FsmEvent::CommandReceived(parse_pipe_command(line).unwrap());

        let mut fsm = Fsm::new(test_config());
        fsm.handle_event(FsmEvent::ManualStartWithPassiveTcp);

        // Not established: nothing is sent, but the routes are kept
        let action = fsm.handle_event(cmd("announce flowspec destination-port =80 then discard"));
        assert!(matches!(action, FsmAction::None));
        fsm.handle_event(cmd("announce flowspec destination-port =443"));
        assert_eq!(fsm.local_routes.len(), 2);

        // Re-announcing replaces, withdrawing removes
        fsm.handle_event(cmd(
            "announce flowspec destination-port =80 then rate-limit 1000",
        ));
        assert_eq!(fsm.local_routes.len(), 2);
        fsm.handle_event(cmd("withdraw flowspec destination-port =443"));
        assert_eq!(fsm.local_routes.len(), 1);
        assert!(matches!(
            fsm.local_routes.values().next().map(Vec::as_slice),
            Some([TrafficAction::RateBytes { rate, .. }]) if *rate == 1000.0
        ));
    }

    #[test]
    fn test_local_routes_survive_session_loss() {
        use crate::bgp::command::parse_pipe_command;

        let mut fsm = Fsm::new(test_config());
        fsm.handle_event(FsmEvent::ManualStart);
        fsm.handle_event(FsmEvent::TcpConnectionConfirmed);
        fsm.handle_event(FsmEvent::BgpOpen(Open::new(65002, 90, 0x0A000002)));
        fsm.handle_event(FsmEvent::KeepAliveMsg);

        let cmd =
            parse_pipe_command("announce flowspec destination-port =80 then discard").unwrap();
        let action = fsm.handle_event(FsmEvent::CommandReceived(cmd));
        assert!(matches!(action, FsmAction::SendUpdate { .. }));

        fsm.handle_event(FsmEvent::TcpConnectionFails);
        assert_eq!(fsm.state(), FsmState::Idle);
        assert_eq!(fsm.local_routes.len(), 1);
    }

    /// How the peer's OPEN describes its Graceful Restart support
    #[derive(Clone, Copy)]
    enum PeerGr {
        None,
        /// RFC 4724 only
        Plain,
        /// With the N bit of RFC 8538
        WithNotifications,
    }

    /// An FSM in Established with Graceful Restart on or off locally
    fn established(local_gr: bool, peer_gr: PeerGr) -> Fsm {
        let mut config = test_config();
        config.graceful_restart_time = local_gr.then_some(120);
        let mut fsm = Fsm::new(config);

        let mut peer_open = Open::new(65002, 90, 0x0A000002);
        peer_open.opt_params = match peer_gr {
            PeerGr::None => vec![],
            // Restart time 120, IPv4 FlowSpec with the forwarding bit
            PeerGr::Plain => vec![2, 8, 64, 6, 0x00, 0x78, 0, 1, 133, 0x80],
            PeerGr::WithNotifications => vec![2, 8, 64, 6, 0x40, 0x78, 0, 1, 133, 0x80],
        };

        fsm.handle_event(FsmEvent::ManualStart);
        fsm.handle_event(FsmEvent::TcpConnectionConfirmed);
        fsm.handle_event(FsmEvent::BgpOpen(peer_open));
        fsm.handle_event(FsmEvent::KeepAliveMsg);
        assert_eq!(fsm.state(), FsmState::Established);
        fsm
    }

    fn cease(subcode: u8) -> FsmEvent {
        FsmEvent::NotifMsg(Notification::new(ErrorCode::Cease, subcode))
    }

    /// Whether the session ending with `event` allows rules to be retained
    fn graceful(local_gr: bool, peer_gr: PeerGr, event: FsmEvent) -> bool {
        let mut fsm = established(local_gr, peer_gr);
        fsm.handle_event(event);
        assert_eq!(fsm.state(), FsmState::Idle);
        let down = fsm.take_session_down().expect("the session ended");
        // It is handed out once
        assert!(fsm.take_session_down().is_none());
        down.graceful
    }

    #[test]
    fn test_lost_connection_is_graceful_with_a_gr_peer() {
        assert!(graceful(true, PeerGr::Plain, FsmEvent::TcpConnectionFails));
        assert!(graceful(
            true,
            PeerGr::WithNotifications,
            FsmEvent::TcpConnectionFails
        ));
        // Not if the peer does not do Graceful Restart, or we do not
        assert!(!graceful(true, PeerGr::None, FsmEvent::TcpConnectionFails));
        assert!(!graceful(
            false,
            PeerGr::Plain,
            FsmEvent::TcpConnectionFails
        ));
    }

    #[test]
    fn test_notifications_are_graceful_only_with_the_n_bit() {
        // RFC 4724: a NOTIFICATION in either direction ends retention
        assert!(!graceful(true, PeerGr::Plain, cease(6)));
        assert!(!graceful(true, PeerGr::Plain, FsmEvent::HoldTimerExpires));
        assert!(!graceful(
            true,
            PeerGr::Plain,
            FsmEvent::UpdateMsgErr {
                subcode: 1,
                data: vec![]
            }
        ));

        // RFC 8538: with the N bit on both sides they are graceful...
        assert!(graceful(true, PeerGr::WithNotifications, cease(6)));
        assert!(graceful(
            true,
            PeerGr::WithNotifications,
            FsmEvent::HoldTimerExpires
        ));
        assert!(graceful(
            true,
            PeerGr::WithNotifications,
            FsmEvent::UpdateMsgErr {
                subcode: 1,
                data: vec![]
            }
        ));
        // ...except a Hard Reset
        assert!(!graceful(
            true,
            PeerGr::WithNotifications,
            cease(CEASE_HARD_RESET)
        ));
    }

    #[test]
    fn test_operator_stop_is_never_graceful() {
        use crate::bgp::command::PipeCommand;
        for peer_gr in [PeerGr::Plain, PeerGr::WithNotifications] {
            assert!(!graceful(true, peer_gr, FsmEvent::ManualStop));
            assert!(!graceful(
                true,
                peer_gr,
                FsmEvent::CommandReceived(PipeCommand::Shutdown)
            ));
        }
    }

    #[test]
    fn test_operator_stop_is_a_hard_reset_where_notifications_are_graceful() {
        let mut fsm = established(true, PeerGr::WithNotifications);
        let action = fsm.handle_event(FsmEvent::ManualStop);
        // Cease / Hard Reset, carrying Cease / Administrative Shutdown
        assert!(matches!(
            action,
            FsmAction::SendNotification { error_code: ErrorCode::Cease, subcode: 9, ref data }
                if data == &[6, 2]
        ));

        // A peer without the N bit gets the plain Cease
        let mut fsm = established(true, PeerGr::Plain);
        assert!(matches!(
            fsm.handle_event(FsmEvent::ManualStop),
            FsmAction::SendNotification { error_code: ErrorCode::Cease, subcode: 2, ref data }
                if data.is_empty()
        ));
    }

    #[test]
    fn test_session_down_reports_the_peer_capabilities() {
        let mut fsm = established(true, PeerGr::WithNotifications);
        fsm.handle_event(FsmEvent::TcpConnectionFails);
        let down = fsm.take_session_down().unwrap();
        assert!(down.notification_graceful);
        let gr = down.peer.graceful_restart.unwrap();
        assert_eq!(gr.restart_time, 120);
        assert!(gr.preserved(Afi::Ipv4, Safi::FlowSpec));
        assert!(!gr.covers(Afi::Ipv6, Safi::FlowSpec));
    }

    #[test]
    fn test_events_that_keep_the_session_report_nothing() {
        use crate::bgp::command::{parse_pipe_command, PipeCommand};
        let mut fsm = established(true, PeerGr::WithNotifications);

        fsm.handle_event(FsmEvent::KeepAliveMsg);
        fsm.handle_event(FsmEvent::KeepaliveTimerExpires);
        fsm.handle_event(FsmEvent::Wakeup);
        fsm.handle_event(FsmEvent::RouteRefreshMsg { afi: 1, safi: 133 });
        fsm.handle_event(FsmEvent::CommandReceived(PipeCommand::Refresh));
        fsm.handle_event(FsmEvent::CommandReceived(
            parse_pipe_command("announce flowspec destination-port =80").unwrap(),
        ));

        assert_eq!(fsm.state(), FsmState::Established);
        assert!(fsm.take_session_down().is_none());
    }

    #[test]
    fn test_route_refresh() {
        use crate::bgp::command::PipeCommand;
        let mut fsm = established(false, PeerGr::None);

        // From the peer: send our routes of that family again
        let action = fsm.handle_event(FsmEvent::RouteRefreshMsg { afi: 2, safi: 133 });
        assert!(matches!(
            action,
            FsmAction::ResendLocalRoutes { afi: 2, safi: 133 }
        ));
        assert_eq!(fsm.state(), FsmState::Established);

        // From the operator: ask the peer
        let action = fsm.handle_event(FsmEvent::CommandReceived(PipeCommand::Refresh));
        assert!(matches!(action, FsmAction::RequestRefresh));

        // Without a session there is nobody to ask
        let mut idle = Fsm::new(test_config());
        idle.handle_event(FsmEvent::ManualStartWithPassiveTcp);
        let action = idle.handle_event(FsmEvent::CommandReceived(PipeCommand::Refresh));
        assert!(matches!(action, FsmAction::None));
        assert_eq!(idle.state(), FsmState::Active);
    }

    #[test]
    fn test_wakeup_changes_nothing() {
        for state_setup in [false, true] {
            let mut fsm = if state_setup {
                established(true, PeerGr::Plain)
            } else {
                Fsm::new(test_config())
            };
            let before = fsm.state();
            assert!(matches!(
                fsm.handle_event(FsmEvent::Wakeup),
                FsmAction::Wakeup
            ));
            assert_eq!(fsm.state(), before);
        }
    }

    #[test]
    fn test_restart_state_is_cleared_by_the_first_session() {
        let mut fsm = Fsm::new(test_config());
        assert!(fsm.restarted);
        fsm.handle_event(FsmEvent::ManualStart);
        fsm.handle_event(FsmEvent::TcpConnectionConfirmed);
        fsm.handle_event(FsmEvent::BgpOpen(Open::new(65002, 90, 0x0A000002)));
        // Still the restart until a session is really up
        assert!(fsm.restarted);
        fsm.handle_event(FsmEvent::KeepAliveMsg);
        assert!(!fsm.restarted);
        // ...and it stays cleared when that session is lost
        fsm.handle_event(FsmEvent::TcpConnectionFails);
        assert!(!fsm.restarted);
    }

    #[test]
    fn test_manual_stop_from_any_state() {
        // Test ManualStop from Connect state
        let mut fsm = Fsm::new(test_config());
        fsm.handle_event(FsmEvent::ManualStart);
        assert_eq!(fsm.state(), FsmState::Connect);

        let action = fsm.handle_event(FsmEvent::ManualStop);
        assert_eq!(fsm.state(), FsmState::Idle);
        assert!(matches!(action, FsmAction::ReleaseResources));

        // Test ManualStop from Active state
        let mut fsm = Fsm::new(test_config());
        fsm.handle_event(FsmEvent::ManualStartWithPassiveTcp);
        assert_eq!(fsm.state(), FsmState::Active);

        let action = fsm.handle_event(FsmEvent::ManualStop);
        assert_eq!(fsm.state(), FsmState::Idle);
        assert!(matches!(action, FsmAction::ReleaseResources));
    }

    #[test]
    fn test_bgp_open_msg_err_in_opensent() {
        let mut fsm = Fsm::new(test_config());
        fsm.handle_event(FsmEvent::ManualStart);
        fsm.handle_event(FsmEvent::TcpConnectionConfirmed);
        assert_eq!(fsm.state(), FsmState::OpenSent);

        // Simulate receiving invalid OPEN (bad hold time)
        let action = fsm.handle_event(FsmEvent::BgpOpenMsgErr {
            subcode: 6, // Unacceptable Hold Time
            data: vec![],
        });

        assert_eq!(fsm.state(), FsmState::Idle);
        assert!(matches!(
            action,
            FsmAction::SendNotification {
                error_code: ErrorCode::OpenMessage,
                subcode: 6,
                ..
            }
        ));
    }

    #[test]
    fn test_bgp_open_msg_err_bad_bgp_id() {
        let mut fsm = Fsm::new(test_config());
        fsm.handle_event(FsmEvent::ManualStart);
        fsm.handle_event(FsmEvent::TcpConnectionConfirmed);
        assert_eq!(fsm.state(), FsmState::OpenSent);

        // Simulate receiving invalid OPEN (bad BGP identifier)
        let action = fsm.handle_event(FsmEvent::BgpOpenMsgErr {
            subcode: 3, // Bad BGP Identifier
            data: vec![],
        });

        assert_eq!(fsm.state(), FsmState::Idle);
        assert!(matches!(
            action,
            FsmAction::SendNotification {
                error_code: ErrorCode::OpenMessage,
                subcode: 3,
                ..
            }
        ));
    }

    #[test]
    fn test_update_msg_err_in_established() {
        let mut fsm = Fsm::new(test_config());
        fsm.handle_event(FsmEvent::ManualStart);
        fsm.handle_event(FsmEvent::TcpConnectionConfirmed);
        let peer_open = Open::new(65002, 90, 0x0A000002);
        fsm.handle_event(FsmEvent::BgpOpen(peer_open));
        fsm.handle_event(FsmEvent::KeepAliveMsg);
        assert_eq!(fsm.state(), FsmState::Established);

        // Simulate receiving malformed UPDATE
        let action = fsm.handle_event(FsmEvent::UpdateMsgErr {
            subcode: 1, // Malformed Attribute List
            data: vec![],
        });

        assert_eq!(fsm.state(), FsmState::Idle);
        assert!(matches!(
            action,
            FsmAction::SendNotification {
                error_code: ErrorCode::UpdateMessage,
                subcode: 1,
                ..
            }
        ));
    }

    #[test]
    fn test_update_msg_err_invalid_origin() {
        let mut fsm = Fsm::new(test_config());
        fsm.handle_event(FsmEvent::ManualStart);
        fsm.handle_event(FsmEvent::TcpConnectionConfirmed);
        let peer_open = Open::new(65002, 90, 0x0A000002);
        fsm.handle_event(FsmEvent::BgpOpen(peer_open));
        fsm.handle_event(FsmEvent::KeepAliveMsg);
        assert_eq!(fsm.state(), FsmState::Established);

        // Simulate receiving UPDATE with invalid ORIGIN
        let action = fsm.handle_event(FsmEvent::UpdateMsgErr {
            subcode: 6,    // Invalid ORIGIN Attribute
            data: vec![5], // The invalid origin value
        });

        assert_eq!(fsm.state(), FsmState::Idle);
        assert!(matches!(
            action,
            FsmAction::SendNotification {
                error_code: ErrorCode::UpdateMessage,
                subcode: 6,
                ..
            }
        ));
    }
}
