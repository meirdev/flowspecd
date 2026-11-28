mod backend;
mod bgp;
mod metrics;

use backend::nftables::Nftables;
use backend::{Action, Backend, Rule};
use bgp::attributes::PathAttribute;
use bgp::command::{parse_pipe_command, PipeCommand};
use bgp::flowspec::TrafficAction;
use bgp::fsm::{Fsm, FsmAction, FsmConfig, FsmEvent, FsmState};
use bgp::session::extract_flowspec;
use bgp::session::extract_flowspec_withdrawals;
use bgp::Update;
use clap::Parser;
use deku::DekuContainerRead;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;

#[derive(Parser, Debug)]
#[command(name = "rust-router")]
#[command(about = "BGP FlowSpec router with nftables backend")]
struct Args {
    /// Local AS number
    #[arg(long, default_value_t = 65001)]
    my_as: u16,

    /// BGP router ID (IPv4 address as dotted decimal or hex)
    #[arg(long, default_value = "10.0.0.1", value_parser = parse_bgp_id)]
    bgp_id: u32,

    /// Hold time in seconds
    #[arg(long, default_value_t = 180)]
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

/// Create a named pipe (FIFO) at the given path
fn create_fifo(path: &str) -> Result<(), Box<dyn std::error::Error>> {
    use nix::sys::stat::Mode;
    use nix::unistd::mkfifo;

    // Remove existing file if present
    let _ = std::fs::remove_file(path);

    // Create FIFO with read/write permissions for owner
    mkfifo(path, Mode::S_IRUSR | Mode::S_IWUSR)?;

    Ok(())
}

/// Command reader task - reads from FIFO and sends parsed commands to channel
async fn command_reader_loop(path: String, tx: mpsc::Sender<PipeCommand>) {
    loop {
        // Open FIFO for reading (blocks until a writer connects)
        match tokio::fs::File::open(&path).await {
            Ok(file) => {
                let mut reader = BufReader::new(file);
                let mut line = String::new();

                loop {
                    line.clear();
                    match reader.read_line(&mut line).await {
                        Ok(0) => {
                            // EOF - writer closed, reopen the FIFO
                            eprintln!("Pipe: Writer disconnected, waiting for new writer...");
                            break;
                        }
                        Ok(_) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() || trimmed.starts_with('#') {
                                continue;
                            }

                            match parse_pipe_command(trimmed) {
                                Ok(cmd) => {
                                    eprintln!("Pipe: Received command: {:?}", cmd);
                                    if tx.send(cmd).await.is_err() {
                                        eprintln!("Pipe: Receiver dropped, stopping reader");
                                        return;
                                    }
                                }
                                Err(e) => {
                                    eprintln!("Pipe: Parse error: {}", e);
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("Pipe: Read error: {}", e);
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("Pipe: Failed to open {}: {}", path, e);
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Initialize nftables backend
    let mut nft = Nftables::new();
    if !args.dry_run {
        if let Err(e) = nft.init() {
            eprintln!("Warning: Failed to initialize nftables: {}", e);
            eprintln!("Running in dry-run mode");
        }
    }

    // Start metrics server if port is configured
    if let Some(port) = args.metrics_port {
        metrics::start_server(port);
    }

    // Create FSM configuration
    let config = if let Some(ref peer_addr) = args.connect {
        println!("Mode: Active (connecting to {})", peer_addr);
        FsmConfig::new(args.my_as, args.bgp_id, args.hold_time).with_peer(peer_addr.clone())
    } else {
        println!("Mode: Passive (listening on {})", args.listen);
        FsmConfig::new(args.my_as, args.bgp_id, args.hold_time).with_listen(args.listen.clone())
    };

    // Create FSM
    let mut fsm = Fsm::new(config);

    // Set up command pipe if configured
    if let Some(ref pipe_path) = args.pipe {
        create_fifo(pipe_path)?;
        println!("Command pipe created at: {}", pipe_path);

        // Create channel for commands
        let (cmd_tx, cmd_rx) = mpsc::channel(100);

        // Spawn command reader task
        let path = pipe_path.clone();
        tokio::spawn(async move {
            command_reader_loop(path, cmd_tx).await;
        });

        // Set command receiver on FSM
        fsm.set_command_receiver(cmd_rx);
    }

    // Send initial start event
    let start_event = if args.connect.is_some() {
        FsmEvent::ManualStart
    } else {
        FsmEvent::ManualStartWithPassiveTcp
    };

    // Process initial start event and any follow-up events
    let mut action = fsm.handle_event(start_event);
    loop {
        match fsm.execute_action(action).await? {
            Some(follow_up_event) => {
                action = fsm.handle_event(follow_up_event);
            }
            None => break,
        }
    }

    println!("FSM started in state: {}", fsm.state());
    println!("Waiting for BGP session...\n");

    // Main FSM event loop
    loop {
        match fsm.run_once().await {
            Ok(FsmAction::ProcessUpdate(update)) => {
                handle_update(&update, &mut nft, args.dry_run);
            }
            Ok(FsmAction::SessionEstablished) => {
                if let Some(peer) = fsm.peer_open() {
                    println!("Session established!");
                    println!("  Peer AS: {}", peer.my_as);
                    println!("  Peer BGP ID: {:08X}", peer.bgp_id);
                    if let Some(hold_time) = fsm.negotiated_hold_time() {
                        println!("  Negotiated hold time: {} seconds", hold_time.as_secs());
                    }
                    if let Some(ref pipe_path) = args.pipe {
                        println!("\nReady to receive commands via: {}", pipe_path);
                        println!("Example: echo 'announce flowspec destination-port =80 then discard' > {}", pipe_path);
                    }
                    println!("\nWaiting for UPDATE messages...\n");
                }
            }
            Ok(FsmAction::PeerNotification(notification)) => {
                println!("Peer sent NOTIFICATION: {}", notification);
                break;
            }
            Ok(_) => {
                // Other actions handled internally
            }
            Err(e) => {
                eprintln!("FSM error: {}", e);
                break;
            }
        }

        // Check if we've transitioned back to Idle (session ended)
        if fsm.state() == FsmState::Idle {
            println!("Session ended, FSM returned to Idle state");
            break;
        }
    }

    Ok(())
}

/// Handle received UPDATE message
fn handle_update(update: &Update, nft: &mut Nftables, dry_run: bool) {
    println!("Received UPDATE");
    let parsed = update.parse_attributes().and_then(|attrs| {
        let announced = extract_flowspec(&attrs)?;
        let withdrawn = extract_flowspec_withdrawals(&attrs)?;
        Ok((attrs, announced, withdrawn))
    });

    // The FSM validates UPDATEs before handing them over, so this is a
    // safety net: never act on a partially understood message.
    let (attrs, flowspecs, withdrawals) = match parsed {
        Ok(parsed) => parsed,
        Err(e) => {
            eprintln!("  Ignoring UPDATE, parse error: {}", e);
            return;
        }
    };

    // Handle announcements
    let action = extract_action(&attrs);

    for fs in &flowspecs {
        println!("  FlowSpec ADD: {:?}", fs.components);
        println!("  Action: {:?}", action);

        let rule = Rule::new(fs, action.clone());

        if dry_run {
            println!("  [dry-run] {}", nft.command_for_rule(&rule));
        } else {
            match nft.apply(&rule) {
                Ok(()) => println!("  Applied to nftables"),
                Err(e) => eprintln!("  Failed to apply: {}", e),
            }
        }
    }

    // Handle withdrawals
    for fs in &withdrawals {
        println!("  FlowSpec WITHDRAW: {:?}", fs.components);

        let rule = Rule::new(fs, Action::Drop);

        if dry_run {
            println!("  [dry-run] {}", nft.command_for_remove(&rule));
        } else {
            match nft.remove(&rule) {
                Ok(()) => println!("  Removed from nftables"),
                Err(e) => eprintln!("  Failed to remove: {}", e),
            }
        }
    }
}

/// Extract action from extended communities in path attributes
fn extract_action(attrs: &[PathAttribute]) -> Action {
    for attr in attrs {
        if let PathAttribute::ExtendedCommunities(data) = attr {
            // Parse extended communities (8 bytes each)
            for chunk in data.chunks(8) {
                if chunk.len() == 8 {
                    if let Ok((_, action)) = TrafficAction::from_bytes((chunk, 0)) {
                        match action {
                            TrafficAction::RateBytes { rate, .. } => {
                                if rate == 0.0 {
                                    return Action::Drop;
                                }
                                return Action::RateLimit {
                                    bytes_per_sec: rate,
                                };
                            }
                            TrafficAction::RatePackets { rate, .. } => {
                                if rate == 0.0 {
                                    return Action::Drop;
                                }
                                // Convert packets/sec to approximate bytes/sec
                                return Action::RateLimit {
                                    bytes_per_sec: rate * 1500.0,
                                };
                            }
                            TrafficAction::Action { terminal, .. } => {
                                if terminal {
                                    return Action::Accept;
                                }
                            }
                            TrafficAction::TrafficMarking { dscp, .. } => {
                                return Action::Mark { dscp };
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    // Default action: drop (common for FlowSpec DDoS mitigation)
    Action::Drop
}
