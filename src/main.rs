mod backend;
mod bgp;
mod cli;
mod enforcer;
mod graceful;
mod metrics;
mod pipe;
mod rib;
mod rule;
mod sample;

use std::error::Error;
use std::time::Duration;

use clap::Parser;
use log::{error, info, warn};
use tokio::signal::unix::{signal, Signal, SignalKind};

use backend::nftables::Nftables;
#[cfg(feature = "xdp")]
use backend::xdp::XdpBackend;
use backend::Backend;
use bgp::fsm::{Fsm, FsmAction, FsmConfig, FsmError, FsmEvent, FsmState};
use bgp::{Afi, Open, PeerCapabilities, Safi};
#[cfg(feature = "xdp")]
use cli::XdpModeArg;
use cli::{Args, BackendKind};
use enforcer::Enforcer;
use graceful::Retention;
use sample::Sampling;

/// Create the backend chosen on the command line
fn create_backend(args: &Args) -> Result<Box<dyn Backend>, Box<dyn Error>> {
    let sampling = (args.sample_rate > 0).then_some(Sampling {
        rate: args.sample_rate,
        nflog_group: args.sample_nflog_group,
    });
    match args.backend {
        BackendKind::Nftables => Ok(Box::new(Nftables::new(args.dry_run, sampling))),
        #[cfg(feature = "xdp")]
        BackendKind::Xdp if args.dry_run => Ok(Box::new(XdpBackend::dry_run(sampling))),
        #[cfg(feature = "xdp")]
        BackendKind::Xdp => {
            use aya::programs::XdpMode;

            if args.xdp_interfaces.is_empty() {
                return Err("--backend xdp needs at least one --xdp-interface".into());
            }
            let mode = match args.xdp_mode {
                XdpModeArg::Default => XdpMode::Default,
                XdpModeArg::Skb => XdpMode::Skb,
                XdpModeArg::Driver => XdpMode::Driver,
            };
            let backend = XdpBackend::attach(&args.xdp_interfaces, mode, sampling)
                .map_err(|e| format!("{} (XDP needs root, or CAP_BPF and CAP_NET_ADMIN)", e))?;
            Ok(Box::new(backend))
        }
    }
}

/// Feed one event to the FSM and run the resulting actions to completion
async fn drive(fsm: &mut Fsm, event: FsmEvent) -> Result<(), FsmError> {
    let mut action = fsm.handle_event(event);
    while let Some(follow_up) = fsm.execute_action(action).await? {
        action = fsm.handle_event(follow_up);
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    env_logger::Builder::new()
        .filter_level(args.log_level)
        .parse_default_env()
        .init();

    let backend = create_backend(&args)?;
    let stats = backend.stats_source();
    let retention = Retention::new(
        args.graceful_restart_time > 0,
        Duration::from_secs(args.stale_time),
    );
    let mut enforcer = Enforcer::new(backend, retention)
        .map_err(|e| format!("cannot initialize the {:?} backend: {}", args.backend, e))?;

    if let Some(port) = args.metrics_port {
        metrics::start_server(&args.metrics_address, port, stats);
    }

    let mut config = match &args.connect {
        Some(peer_addr) => {
            info!("Mode: Active (connecting to {})", peer_addr);
            FsmConfig::new(args.my_as, args.bgp_id, args.hold_time).with_peer(peer_addr.clone())
        }
        None => {
            info!("Mode: Passive (listening on {})", args.listen);
            FsmConfig::new(args.my_as, args.bgp_id, args.hold_time).with_listen(args.listen.clone())
        }
    };
    config.peer_as = args.peer_as;
    config.connect_retry_time = Duration::from_secs(args.connect_retry);
    config.graceful_restart_time =
        (args.graceful_restart_time > 0).then_some(args.graceful_restart_time);

    let mut fsm = Fsm::new(config);

    if let Some(path) = &args.pipe {
        fsm.set_command_receiver(pipe::open(path)?);
        info!("Command pipe: {}", path);
    }

    let result = run(&args, &mut fsm, &mut enforcer).await;

    info!("Removing installed rules");
    enforcer.clear();
    if let Some(path) = &args.pipe {
        let _ = std::fs::remove_file(path);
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

/// Report who the session is with and what was negotiated
fn log_peer(peer: &Open, caps: &PeerCapabilities, my_as: u32) {
    let kind = if peer.asn() == my_as { "iBGP" } else { "eBGP" };
    info!("Session established!");
    info!("  Peer AS: {} ({})", peer.asn(), kind);
    info!("  Peer BGP ID: {:08X}", peer.bgp_id);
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
}

/// Run BGP sessions one after another until told to stop.
///
/// When a session ends, the rules learned from it are removed unless
/// Graceful Restart applies, in which case they stay installed while the
/// peer reconnects (see [`Retention`]). A new session is started after
/// `--restart-delay`.
/// Returns on SIGINT/SIGTERM or a `shutdown` command.
async fn run(args: &Args, fsm: &mut Fsm, enforcer: &mut Enforcer) -> Result<(), Box<dyn Error>> {
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;

    let start_event = if args.connect.is_some() {
        FsmEvent::ManualStart
    } else {
        FsmEvent::ManualStartWithPassiveTcp
    };
    let restart_delay = Duration::from_secs(args.restart_delay);
    let mut first_start = true;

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
            enforcer.retry();
            // The FSM hands control back when the stale timer is due
            fsm.set_wakeup(enforcer.stale_deadline());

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
                        enforcer.apply_update(&update, &ctx, &peer);
                    }
                }
                Ok(FsmAction::SessionEstablished) => {
                    if let Some(peer) = fsm.peer_open() {
                        let caps = peer.capabilities();
                        log_peer(peer, &caps, args.my_as);
                        enforcer.session_established(&caps);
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
                    enforcer.expire_stale();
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

        // If an established session has just ended, its rules are removed
        // or kept as stale. A connection attempt that failed before getting
        // that far changes nothing: rules retained from the last session
        // stay until their timer runs out.
        if let Some(down) = fsm.take_session_down() {
            enforcer.session_ended(&down);
        }
        enforcer.retry();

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
            let stale_deadline = enforcer.stale_deadline();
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
                    enforcer.expire_stale();
                }
            }
        }
    }
}
