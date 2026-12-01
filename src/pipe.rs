//! The command pipe: a FIFO that local programs write FlowSpec commands to,
//! one per line (see [`crate::bgp::command`] for the syntax).

use std::error::Error;

use log::{debug, error, warn};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::unix::pipe;
use tokio::sync::mpsc;

use crate::bgp::command::{parse_pipe_command, PipeCommand};

/// Commands waiting between the reader and the session
const QUEUE_LEN: usize = 100;

/// Create the FIFO at `path`, or take over one already there, and start
/// reading it. The commands arrive on the returned channel.
pub fn open(path: &str) -> Result<mpsc::Receiver<PipeCommand>, Box<dyn Error>> {
    create_fifo(path)?;
    let (tx, rx) = mpsc::channel(QUEUE_LEN);
    tokio::spawn(read_commands(path.to_string(), tx));
    Ok(rx)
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

/// Read lines from the FIFO for as long as it lasts and send the commands
/// they parse to on `tx`
async fn read_commands(path: String, tx: mpsc::Sender<PipeCommand>) {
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
