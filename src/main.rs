mod backend;
mod bgp;
mod graceful;
mod metrics;
mod rib;
mod rule;
mod sample;

use backend::nftables::Nftables;
use backend::xdp::XdpBackend;
use backend::Backend;
use bgp::attributes::PathAttribute;
use bgp::command::{parse_pipe_command, PipeCommand};
use bgp::fsm::{Fsm, FsmAction, FsmConfig, FsmEvent, FsmState};
use bgp::session::extract_flowspec;
use bgp::session::extract_flowspec_withdrawals;
use bgp::validate::{check_attributes, AttrCheck, AttrContext};
use bgp::{Afi, Open, PeerCapabilities, Safi, Update};
use clap::Parser;
use graceful::Retention;
use log::{debug, error, info, warn};
use rib::Rib;
use rule::Rule;
use sample::Sampling;
use std::error::Error;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::unix::pipe;
use tokio::signal::unix::{signal, Signal, SignalKind};
use tokio::sync::mpsc;

#[derive(Parser, Debug)]
#[command(name = "flowspecd")]
#[command(about = "BGP FlowSpec daemon with nftables and XDP backends")]
struct Args {
    /// Where rules are enforced
    #[arg(long, value_enum, default_value_t = BackendKind::Nftables)]
    backend: BackendKind,

    /// Interface to attach the XDP program to (repeat for several)
    #[arg(long = "xdp-interface", value_name = "NAME")]
    xdp_interfaces: Vec<String>,

    /// How the XDP program is attached: default lets the kernel choose
    /// (native if the driver supports it), skb is the slower generic mode
    #[arg(long, value_enum, default_value_t = XdpModeArg::Default)]
    xdp_mode: XdpModeArg,

    /// Local AS number (2- or 4-octet)
    #[arg(long, default_value_t = 65001)]
    my_as: u32,

    /// Required AS number of the peer; any AS is accepted if not set
    #[arg(long)]
    peer_as: Option<u32>,

    /// BGP router ID (IPv4 address as dotted decimal or hex)
    #[arg(long, default_value = "10.0.0.1", value_parser = parse_bgp_id)]
    bgp_id: u32,

    /// Hold time in seconds: 0 (no keepalives) or at least 3
    #[arg(long, default_value_t = 180, value_parser = parse_hold_time)]
    hold_time: u16,

    /// Listen address (ip:port) - mutually exclusive with --connect
    #[arg(long, default_value = "127.0.0.1:1179")]
    listen: String,

    /// Connect to peer (ip:port) instead of listening
    #[arg(long)]
    connect: Option<String>,

    /// Dry run mode - print nft commands without executing
    #[arg(long)]
    dry_run: bool,

    /// Prometheus metrics port (if not set, metrics are disabled)
    #[arg(long)]
    metrics_port: Option<u16>,

    /// Path to command pipe (FIFO) for runtime FlowSpec injection
    #[arg(long)]
    pipe: Option<String>,

    /// Log verbosity: off, error, warn, info, debug or trace.
    /// The RUST_LOG environment variable, if set, takes precedence.
    #[arg(long, default_value = "info")]
    log_level: log::LevelFilter,

    /// Address the metrics server binds to
    #[arg(long, default_value = "0.0.0.0")]
    metrics_address: String,

    /// Seconds between connection attempts in --connect mode
    #[arg(long, default_value_t = 120)]
    connect_retry: u64,

    /// Seconds to wait before starting a new session after one ends
    #[arg(long, default_value_t = 5)]
    restart_delay: u64,

    /// Graceful Restart: the Restart Time in seconds advertised to the
    /// peer. With Graceful Restart on, the peer's rules stay installed
    /// while a lost session is re-established. 0 turns it off.
    #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u16).range(0..=4095))]
    graceful_restart_time: u16,

    /// Graceful Restart: the longest that rules of a lost session are
    /// kept, in seconds, whatever Restart Time the peer advertised
    #[arg(long, default_value_t = 180, value_parser = clap::value_parser!(u64).range(0..=31_536_000))]
    stale_time: u64,

    /// Sampling: the most packets per second reported in the log for one
    /// rule that asks for sampling (the S bit of the traffic-action
    /// community). 0 turns sampling off.
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u32).range(0..=10_000))]
    sample_rate: u32,

    /// Sampling with the nftables backend: the NFLOG group the sampled
    /// packets are logged to. No other program may be listening on it.
    #[arg(long, default_value_t = 8955)]
    sample_nflog_group: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum BackendKind {
    Nftables,
    Xdp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum XdpModeArg {
    Default,
    Skb,
    Driver,
}

/// Create the backend chosen on the command line
fn create_backend(args: &Args) -> Result<Box<dyn Backend>, Box<dyn Error>> {
    let sampling = (args.sample_rate > 0).then_some(Sampling {
        rate: args.sample_rate,
        nflog_group: args.sample_nflog_group,
    });
    match args.backend {
        BackendKind::Nftables => Ok(Box::new(Nftables::new(args.dry_run, sampling))),
        BackendKind::Xdp if args.dry_run => Ok(Box::new(XdpBackend::dry_run(sampling))),
        BackendKind::Xdp => {
            if args.xdp_interfaces.is_empty() {
                return Err("--backend xdp needs at least one --xdp-interface".into());
            }
            let mode = match args.xdp_mode {
                XdpModeArg::Default => aya::programs::XdpMode::Default,
                XdpModeArg::Skb => aya::programs::XdpMode::Skb,
                XdpModeArg::Driver => aya::programs::XdpMode::Driver,
            };
            let backend = XdpBackend::attach(&args.xdp_interfaces, mode, sampling)
                .map_err(|e| format!("{} (XDP needs root, or CAP_BPF and CAP_NET_ADMIN)", e))?;
            Ok(Box::new(backend))
        }
    }
}

/// "The Hold Time MUST be either zero or at least three seconds"
/// (RFC 4271 Section 4.2)
fn parse_hold_time(s: &str) -> Result<u16, String> {
    match s.parse::<u16>().map_err(|e| e.to_string())? {
        1 | 2 => Err("must be 0 or at least 3".to_string()),
        seconds => Ok(seconds),
    }
}

/// Parse BGP ID from dotted decimal (10.0.0.1) or hex (0x0A000001)
fn parse_bgp_id(s: &str) -> Result<u32, String> {
    if s.starts_with("0x") || s.starts_with("0X") {
        u32::from_str_radix(&s[2..], 16).map_err(|e| e.to_string())
    } else if s.contains('.') {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 4 {
            return Err("Invalid IPv4 format".to_string());
        }
        let octets: Result<Vec<u8>, _> = parts.iter().map(|p| p.parse::<u8>()).collect();
        let octets = octets.map_err(|e| e.to_string())?;
        Ok(((octets[0] as u32) << 24)
            | ((octets[1] as u32) << 16)
            | ((octets[2] as u32) << 8)
            | (octets[3] as u32))
    } else {
        s.parse::<u32>().map_err(|e| e.to_string())
    }
}

/// Create a named pipe (FIFO) at the given path, or reuse one already there
fn create_fifo(path: &str) -> Result<(), Box<dyn Error>> {
    use nix::sys::stat::Mode;
    use nix::unistd::mkfifo;
    use std::os::unix::fs::FileTypeExt;

    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_fifo() => Ok(()),
        // Never delete something that is not ours
        Ok(_) => Err(format!("{} exists and is not a FIFO", path).into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Read/write for the owner only: whoever can write can inject rules
            mkfifo(path, Mode::S_IRUSR | Mode::S_IWUSR)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Command reader task - reads from FIFO and sends parsed commands to channel
async fn command_reader_loop(path: String, tx: mpsc::Sender<PipeCommand>) {
    // Opening the FIFO read-write means we hold a writer ourselves: the open
    // does not wait for one, and reads do not hit EOF each time an external
    // writer closes. It is also a real async read, so nothing blocks exit.
    let receiver = match pipe::OpenOptions::new()
        .read_write(true)
        .open_receiver(&path)
    {
        Ok(receiver) => receiver,
        Err(e) => {
            error!("Pipe: Failed to open {}: {}", path, e);
            return;
        }
    };
    let mut lines = BufReader::new(receiver).lines();

    loop {
        let line = match lines.next_line().await {
            Ok(Some(line)) => line,
            Ok(None) => return,
            // A line that is not UTF-8 is skipped, not fatal
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                warn!("Pipe: Ignoring line: {}", e);
                continue;
            }
            Err(e) => {
                warn!("Pipe: Read error: {}", e);
                return;
            }
        };

        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        match parse_pipe_command(trimmed) {
            Ok(cmd) => {
                debug!("Pipe: Received command: {:?}", cmd);
                if tx.send(cmd).await.is_err() {
                    return;
                }
            }
            Err(e) => warn!("Pipe: Parse error: {}", e),
        }
    }
}

/// Feed one event to the FSM and run the resulting actions to completion
async fn drive(fsm: &mut Fsm, event: FsmEvent) -> Result<(), bgp::fsm::FsmError> {
    let mut action = fsm.handle_event(event);
    while let Some(follow_up) = fsm.execute_action(action).await? {
        action = fsm.handle_event(follow_up);
    }
    Ok(())
}

/// Make the backend enforce exactly the rules in the table. Returns false
/// if the backend refused, in which case the caller should try again later.
fn commit_rules<B: Backend + ?Sized>(rib: &Rib, backend: &mut B) -> bool {
    match backend.commit(&rib.ordered()) {
        Ok(()) => true,
        Err(e) => {
            error!("Failed to update the installed rules: {}", e);
            false
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    env_logger::Builder::new()
        .filter_level(args.log_level)
        .parse_default_env()
        .init();

    // Start from an empty ruleset. This also clears rules left behind by a
    // previous run, and fails early if the backend cannot be programmed.
    let mut backend = create_backend(&args)?;
    if let Err(e) = backend.commit(&[]) {
        return Err(format!("cannot initialize the {:?} backend: {}", args.backend, e).into());
    }

    // Start metrics server if port is configured
    if let Some(port) = args.metrics_port {
        metrics::start_server(&args.metrics_address, port, backend.stats_source());
    }

    // Create FSM configuration
    let mut config = if let Some(ref peer_addr) = args.connect {
        info!("Mode: Active (connecting to {})", peer_addr);
        FsmConfig::new(args.my_as, args.bgp_id, args.hold_time).with_peer(peer_addr.clone())
    } else {
        info!("Mode: Passive (listening on {})", args.listen);
        FsmConfig::new(args.my_as, args.bgp_id, args.hold_time).with_listen(args.listen.clone())
    };
    config.peer_as = args.peer_as;
    config.connect_retry_time = Duration::from_secs(args.connect_retry);
    config.graceful_restart_time =
        (args.graceful_restart_time > 0).then_some(args.graceful_restart_time);

    let mut fsm = Fsm::new(config);

    // Set up command pipe if configured
    if let Some(ref pipe_path) = args.pipe {
        create_fifo(pipe_path)?;
        info!("Command pipe: {}", pipe_path);

        let (cmd_tx, cmd_rx) = mpsc::channel(100);
        tokio::spawn(command_reader_loop(pipe_path.clone(), cmd_tx));
        fsm.set_command_receiver(cmd_rx);
    }

    let mut rib = Rib::new();
    let result = run(&args, &mut fsm, &mut rib, backend.as_mut()).await;

    // Whatever ended the daemon, do not leave filtering behind that nothing
    // is maintaining any more
    info!("Removing installed rules");
    rib.clear();
    commit_rules(&rib, backend.as_mut());
    if let Some(ref pipe_path) = args.pipe {
        let _ = std::fs::remove_file(pipe_path);
    }

    result
}

/// Wait for SIGINT or SIGTERM
async fn shutdown_signal(sigint: &mut Signal, sigterm: &mut Signal) {
    tokio::select! {
        _ = sigint.recv() => {}
        _ = sigterm.recv() => {}
    }
}

/// Run BGP sessions one after another until told to stop.
///
/// When a session ends, the rules learned from it are removed (the routes
/// are gone, RFC 4271 Section 8.2.2) unless Graceful Restart applies, in
/// which case they stay installed while the peer reconnects (see
/// [`Retention`]). A new session is started after `--restart-delay`.
/// Returns on SIGINT/SIGTERM or a `shutdown` command.
async fn run<B: Backend + ?Sized>(
    args: &Args,
    fsm: &mut Fsm,
    rib: &mut Rib,
    backend: &mut B,
) -> Result<(), Box<dyn Error>> {
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;

    let start_event = if args.connect.is_some() {
        FsmEvent::ManualStart
    } else {
        FsmEvent::ManualStartWithPassiveTcp
    };
    let restart_delay = Duration::from_secs(args.restart_delay);
    let mut retention = Retention::new(
        args.graceful_restart_time > 0,
        Duration::from_secs(args.stale_time),
    );

    let mut first_start = true;
    // True while the backend is behind the rule table after a failed commit
    let mut commit_pending = false;

    loop {
        if let Err(e) = drive(fsm, start_event.clone()).await {
            // A bad listen address is a configuration error, not something
            // to retry forever
            if first_start {
                return Err(format!("cannot start BGP session: {}", e).into());
            }
            error!("Failed to start session: {}", e);
        }
        first_start = false;

        if fsm.state() != FsmState::Idle {
            info!("Waiting for BGP session ({})...", fsm.state());
        }

        while fsm.state() != FsmState::Idle {
            if commit_pending {
                commit_pending = !commit_rules(rib, backend);
            }
            // The FSM hands control back when the stale timer is due
            fsm.set_wakeup(retention.deadline());

            let result = tokio::select! {
                _ = shutdown_signal(&mut sigint, &mut sigterm) => {
                    info!("Signal received, shutting down");
                    // Tell the peer before going away (NOTIFICATION Cease)
                    let _ = drive(fsm, FsmEvent::ManualStop).await;
                    return Ok(());
                }
                result = fsm.run_once() => result,
            };

            match result {
                Ok(FsmAction::ProcessUpdate(update)) => {
                    let peer = fsm.peer_open().map(Open::capabilities).unwrap_or_default();
                    // An UPDATE only arrives on an established session
                    if let Some(ctx) = fsm.attr_context() {
                        commit_pending |=
                            !handle_update(&update, &ctx, &peer, rib, backend, &mut retention);
                    }
                }
                Ok(FsmAction::SessionEstablished) => {
                    if let Some(peer) = fsm.peer_open() {
                        let kind = if peer.asn() == args.my_as {
                            "iBGP"
                        } else {
                            "eBGP"
                        };
                        info!("Session established!");
                        info!("  Peer AS: {} ({})", peer.asn(), kind);
                        info!("  Peer BGP ID: {:08X}", peer.bgp_id);
                        let caps = peer.capabilities();
                        for (afi, name) in [(Afi::Ipv4, "IPv4"), (Afi::Ipv6, "IPv6")] {
                            if !caps.supports(afi, Safi::FlowSpec) {
                                warn!("  Peer did not negotiate {} FlowSpec", name);
                            }
                        }
                        match &caps.graceful_restart {
                            Some(gr) => info!(
                                "  Peer does Graceful Restart: restart time {} s{}",
                                gr.restart_time,
                                if gr.restarted {
                                    ", it has restarted"
                                } else {
                                    ""
                                }
                            ),
                            None => info!("  Peer does not do Graceful Restart"),
                        }

                        // Rules kept from the previous session survive only
                        // if the peer says its state for them was preserved
                        let stale = rib.stale_count(None);
                        if retention.session_established(rib, &caps) {
                            info!(
                                "  Removing {} of {} retained rules: the peer did not preserve them",
                                stale - rib.stale_count(None),
                                stale
                            );
                            commit_pending |= !commit_rules(rib, backend);
                        }
                        if rib.stale_count(None) > 0 {
                            info!(
                                "  {} retained rules wait for the peer to announce them again",
                                rib.stale_count(None)
                            );
                        }
                    }
                    if let Some(hold_time) = fsm.negotiated_hold_time() {
                        info!("  Negotiated hold time: {} seconds", hold_time.as_secs());
                    }
                    if let Err(e) = fsm.advertise_local_routes().await {
                        error!("Failed to announce local routes: {}", e);
                        let _ = drive(fsm, FsmEvent::TcpConnectionFails).await;
                    }
                }
                Ok(FsmAction::PeerNotification(notification)) => {
                    info!("Peer sent NOTIFICATION: {}", notification);
                }
                Ok(FsmAction::Wakeup) => {
                    commit_pending |= !expire_retained(&mut retention, rib, backend);
                }
                Ok(_) => {
                    // Other actions handled internally
                }
                Err(e) => {
                    // Typically a failed write: the connection is gone but
                    // the FSM has not seen that yet
                    error!("FSM error: {}", e);
                    // If the peer said why before closing, that decides
                    // how the session ended, not our failed write
                    let event = match fsm.pending_notification().await {
                        Some(notification) => FsmEvent::NotifMsg(notification),
                        None => FsmEvent::TcpConnectionFails,
                    };
                    let _ = drive(fsm, event).await;
                }
            }
        }

        // The session is over: remove its rules, or keep them as stale
        // If an established session has just ended, remove its rules or
        // keep them as stale. A connection attempt that failed before
        // getting that far changes nothing: rules retained from the last
        // session stay until their timer runs out.
        let mut changed = false;
        if let Some(down) = fsm.take_session_down() {
            let before = rib.len();
            changed = retention.session_ended(rib, &down, tokio::time::Instant::now());
            if rib.is_empty() {
                if before > 0 {
                    info!("Session ended, removing {} rules", before);
                }
            } else {
                info!(
                    "Session ended, keeping {} rules while the peer restarts ({} removed)",
                    rib.len(),
                    before - rib.len()
                );
            }
        }
        if changed || commit_pending {
            commit_pending = !commit_rules(rib, backend);
        }

        if fsm.shutdown_requested() {
            info!("Shutdown requested");
            return Ok(());
        }

        // Wait before the next session, unless the peer has already
        // connected. The stale timer keeps running meanwhile.
        if fsm.has_pending_connection() {
            continue;
        }
        info!(
            "Session ended, restarting in {} seconds",
            args.restart_delay
        );
        let restart_at = tokio::time::Instant::now() + restart_delay;
        loop {
            let stale_deadline = retention.deadline();
            tokio::select! {
                _ = shutdown_signal(&mut sigint, &mut sigterm) => {
                    info!("Signal received, shutting down");
                    return Ok(());
                }
                _ = tokio::time::sleep_until(restart_at) => break,
                _ = async {
                    match stale_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => {
                    commit_pending |= !expire_retained(&mut retention, rib, backend);
                }
            }
        }
    }
}

/// Remove retained rules whose time is up. Returns false if the backend
/// could not be updated.
fn expire_retained<B: Backend + ?Sized>(
    retention: &mut Retention,
    rib: &mut Rib,
    backend: &mut B,
) -> bool {
    let before = rib.len();
    if !retention.expire(rib, tokio::time::Instant::now()) {
        return true;
    }
    warn!(
        "The peer did not confirm {} retained rules in time; removing them",
        before - rib.len()
    );
    commit_rules(rib, backend)
}

/// Handle a received UPDATE message. Returns false if the rule table
/// changed but the backend could not be updated.
fn handle_update<B: Backend + ?Sized>(
    update: &Update,
    ctx: &AttrContext,
    peer: &PeerCapabilities,
    rib: &mut Rib,
    backend: &mut B,
    retention: &mut Retention,
) -> bool {
    info!("Received UPDATE");
    // The FSM has already reset the session for errors that call for it.
    // What is left is either sound, or bad in a way that costs only the
    // routes this UPDATE announces (RFC 7606 treat-as-withdraw).
    let (attrs, withdraw_reason) = match check_attributes(&update.path_attributes, ctx) {
        AttrCheck::Accept(attrs) => (attrs, None),
        AttrCheck::TreatAsWithdraw { attrs, reason } => (attrs, Some(reason)),
        AttrCheck::Reset { reason, .. } => {
            warn!("  Ignoring UPDATE: {}", reason);
            return true;
        }
    };
    // Syntax was checked with the attributes, so these cannot fail
    let (Ok(announced), Ok(withdrawn)) = (
        extract_flowspec(&attrs),
        extract_flowspec_withdrawals(&attrs),
    ) else {
        warn!("  Ignoring UPDATE: FlowSpec NLRI could not be read");
        return true;
    };

    // End-of-RIB: an UPDATE holding nothing but an MP_UNREACH_NLRI with no
    // routes (RFC 4724 Section 2). The peer has finished its initial update
    // for that family, so rules it has not announced again are gone.
    let end_of_rib = match attrs.as_slice() {
        [PathAttribute::MpUnreachNlri(unreach)]
            if unreach.is_flowspec()
                && unreach.withdrawn.is_empty()
                && update.withdrawn_routes.is_empty()
                && update.nlri.is_empty() =>
        {
            Some(unreach.afi)
        }
        _ => None,
    };

    for reason in announced.malformed.iter().chain(&withdrawn.malformed) {
        warn!("  Skipping malformed FlowSpec NLRI: {}", reason);
    }
    let (mut announced, mut withdrawn) = (announced.nlris, withdrawn.nlris);

    // Treat-as-withdraw: the routes this UPDATE announces are handled as
    // if it had withdrawn them, so a rule never stays in force on the
    // strength of an UPDATE that could not be trusted
    if let Some(reason) = withdraw_reason {
        warn!(
            "  Malformed UPDATE ({}): treating its {} announced rule(s) as withdrawn",
            reason,
            announced.len()
        );
        withdrawn.append(&mut announced);
    }

    // A family the peer did not advertise cannot be used in either
    // direction (RFC 5492 Section 3)
    announced.retain(|nlri| {
        let negotiated = peer.supports(nlri.afi, Safi::FlowSpec);
        if !negotiated {
            warn!(
                "  Ignoring {:?} FlowSpec rule, the peer did not advertise that family: {}",
                nlri.afi, nlri
            );
        }
        negotiated
    });

    // rt-redirect-ipv6 travels in the IPv6-Address-Specific Extended
    // Communities attribute (25): 20-octet communities, type 0x00 sub-type
    // 0x0d (RFC 8956 Section 6.1). Like the other redirects it cannot be
    // enforced here.
    let redirect_ipv6 = attrs.iter().any(|attr| match attr {
        PathAttribute::Unknown {
            type_code: 25,
            data,
        } => data
            .chunks_exact(20)
            .any(|community| community[0] & 0x3f == 0x00 && community[1] == 0x0d),
        _ => false,
    });

    let mut changed = false;

    if let Some(afi) = end_of_rib {
        let stale = rib.stale_count(Some(afi));
        info!("  End-of-RIB for {:?} FlowSpec", afi);
        if retention.end_of_rib(rib, afi) {
            info!(
                "  Removing {} retained rules the peer did not announce again",
                stale
            );
            changed = true;
        }
    }

    for nlri in &withdrawn {
        info!("  FlowSpec WITHDRAW: {}", nlri);
        match rib.withdraw(nlri) {
            Some(rule) => {
                info!("  Removing rule {}", rule.id);
                changed = true;
            }
            None => info!("  No rule installed for this NLRI"),
        }
    }

    // The actions travel in the extended communities shared by every NLRI
    // announced in this UPDATE
    let communities: Vec<u8> = attrs
        .iter()
        .filter_map(|attr| match attr {
            PathAttribute::ExtendedCommunities(data) => Some(data.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect();

    for nlri in &announced {
        info!("  FlowSpec ADD: {}", nlri);

        // A rule enters the table only if it compiles and the backend can
        // enforce it exactly; otherwise the route is treated as absent
        let compiled = match redirect_ipv6 {
            true => Err(rule::CompileError::Unsupported(
                "redirect action".to_string(),
            )),
            false => Rule::compile(nlri, &communities),
        };
        let rule = match compiled {
            Ok(rule) => match backend.check(&rule) {
                Ok(()) => {
                    info!("  Rule {}: {:?}", rule.id, rule.action);
                    Some(rule)
                }
                Err(e) => {
                    warn!("  Not installing {}: {}", rule.id, e);
                    None
                }
            },
            Err(e) => {
                warn!("  Not installing: {}", e);
                None
            }
        };

        // A backend with a fixed capacity cannot take one more new rule
        let rule = match (rule, backend.max_rules()) {
            (Some(rule), Some(max)) if !rib.contains(nlri) && rib.len() >= max => {
                warn!(
                    "  Not installing {}: the backend holds at most {} rules",
                    rule.id, max
                );
                None
            }
            (rule, _) => rule,
        };

        if !rib.announce(nlri, rule).is_noop() {
            changed = true;
        }
    }

    if !changed {
        info!("  No change");
        return true;
    }

    match backend.commit(&rib.ordered()) {
        Ok(()) => {
            info!("  Committed {} rules", rib.len());
            true
        }
        // The rule table stays as the desired state; the caller retries
        Err(e) => {
            error!("  Commit failed, installed rules are unchanged: {}", e);
            false
        }
    }
}
