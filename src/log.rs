//! Minimal leveled logging to stderr.
//!
//! Lines are `LEVEL message`; timestamps are left to whatever collects the
//! output (journald, a container runtime). Use the `error!`, `warn!`,
//! `info!` and `debug!` macros.

use std::str::FromStr;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error = 0,
    Warn = 1,
    Info = 2,
    /// Per-message protocol detail, including hex dumps
    Debug = 3,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN ",
            Level::Info => "INFO ",
            Level::Debug => "DEBUG",
        }
    }
}

impl FromStr for Level {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "error" => Ok(Level::Error),
            "warn" | "warning" => Ok(Level::Warn),
            "info" => Ok(Level::Info),
            "debug" => Ok(Level::Debug),
            other => Err(format!(
                "unknown log level '{}' (expected error, warn, info or debug)",
                other
            )),
        }
    }
}

static MAX_LEVEL: AtomicU8 = AtomicU8::new(Level::Info as u8);

pub fn set_level(level: Level) {
    MAX_LEVEL.store(level as u8, Ordering::Relaxed);
}

pub fn enabled(level: Level) -> bool {
    level as u8 <= MAX_LEVEL.load(Ordering::Relaxed)
}

macro_rules! log_at {
    ($level:expr, $($arg:tt)*) => {
        if $crate::log::enabled($level) {
            eprintln!("{} {}", $level.label(), format_args!($($arg)*));
        }
    };
}

macro_rules! error {
    ($($arg:tt)*) => { log_at!($crate::log::Level::Error, $($arg)*) };
}

macro_rules! warn {
    ($($arg:tt)*) => { log_at!($crate::log::Level::Warn, $($arg)*) };
}

macro_rules! info {
    ($($arg:tt)*) => { log_at!($crate::log::Level::Info, $($arg)*) };
}

macro_rules! debug {
    ($($arg:tt)*) => { log_at!($crate::log::Level::Debug, $($arg)*) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_level_parsing_and_order() {
        assert_eq!("debug".parse::<Level>(), Ok(Level::Debug));
        assert_eq!("WARN".parse::<Level>(), Ok(Level::Warn));
        assert!("verbose".parse::<Level>().is_err());
        assert!(Level::Error < Level::Warn && Level::Info < Level::Debug);
    }
}
