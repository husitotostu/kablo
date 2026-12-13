use serde::{Deserialize, Serialize};
use std::error::Error;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tracing_subscriber::EnvFilter;

pub const DROP_SUMMARY_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    Malformed,
    Authentication,
    Replay,
    Policy,
    Bogon,
}

impl DropReason {
    fn index(self) -> usize {
        match self {
            Self::Malformed => 0,
            Self::Authentication => 1,
            Self::Replay => 2,
            Self::Policy => 3,
            Self::Bogon => 4,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropSummary {
    pub malformed: u64,
    pub authentication: u64,
    pub replay: u64,
    pub policy: u64,
    pub bogon: u64,
}

impl DropSummary {
    pub fn is_empty(self) -> bool {
        self.malformed == 0
            && self.authentication == 0
            && self.replay == 0
            && self.policy == 0
            && self.bogon == 0
    }
}

pub struct DropCounters {
    counts: [AtomicU64; 5],
}

impl DropCounters {
    pub fn new() -> Self {
        Self {
            counts: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    pub fn record(&self, reason: DropReason) {
        if let Some(counter) = self.counts.get(reason.index()) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn take_summary(&self) -> DropSummary {
        let mut values = [0u64; 5];
        for (value, counter) in values.iter_mut().zip(self.counts.iter()) {
            *value = counter.swap(0, Ordering::Relaxed);
        }
        let [malformed, authentication, replay, policy, bogon] = values;
        DropSummary {
            malformed,
            authentication,
            replay,
            policy,
            bogon,
        }
    }

    pub fn snapshot(&self) -> DropSummary {
        let [malformed, authentication, replay, policy, bogon] = self
            .counts
            .each_ref()
            .map(|counter| counter.load(Ordering::Relaxed));
        DropSummary {
            malformed,
            authentication,
            replay,
            policy,
            bogon,
        }
    }

    pub fn log_summary(&self) {
        let summary = self.take_summary();
        tracing::info!(
            malformed = summary.malformed,
            authentication = summary.authentication,
            replay = summary.replay,
            policy = summary.policy,
            bogon = summary.bogon,
            "dropped packet summary"
        );
    }
}

impl Default for DropCounters {
    fn default() -> Self {
        Self::new()
    }
}

pub struct SummaryReporter {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl SummaryReporter {
    pub fn start(counters: Arc<DropCounters>) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name("kablo-drop-summary".to_string())
            .spawn(move || {
                let mut next_log = Instant::now() + DROP_SUMMARY_INTERVAL;
                while !worker_stop.load(Ordering::Acquire) {
                    let now = Instant::now();
                    if now < next_log {
                        thread::park_timeout(next_log.saturating_duration_since(now));
                        continue;
                    }
                    if !worker_stop.load(Ordering::Acquire) {
                        counters.log_summary();
                    }
                    next_log = Instant::now() + DROP_SUMMARY_INTERVAL;
                }
            })?;
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }
}

impl Drop for SummaryReporter {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            if worker.join().is_err() {
                tracing::error!("drop summary reporter stopped unexpectedly");
            }
        }
    }
}

pub fn init_tracing() -> Result<(), Box<dyn Error + Send + Sync>> {
    let filter = match std::env::var("RUST_LOG") {
        Ok(value) => filter_from_value(Some(&value))?,
        Err(std::env::VarError::NotPresent) => filter_from_value(None)?,
        Err(error) => return Err(Box::new(error)),
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(!cfg!(windows))
        .try_init()?;
    Ok(())
}

fn filter_from_value(value: Option<&str>) -> Result<EnvFilter, Box<dyn Error + Send + Sync>> {
    match value {
        Some(value) => Ok(EnvFilter::try_new(value)?),
        None => Ok(EnvFilter::new("info")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropped_packet_counts_are_aggregated_and_reset() {
        let counters = DropCounters::new();
        counters.record(DropReason::Malformed);
        counters.record(DropReason::Malformed);
        counters.record(DropReason::Authentication);
        counters.record(DropReason::Replay);
        let summary = counters.take_summary();
        assert_eq!(
            summary,
            DropSummary {
                malformed: 2,
                authentication: 1,
                replay: 1,
                policy: 0,
                bogon: 0,
            }
        );
        assert!(counters.take_summary().is_empty());
    }

    #[test]
    fn absent_log_filter_defaults_to_info() -> Result<(), Box<dyn Error + Send + Sync>> {
        let filter = filter_from_value(None)?;
        assert_eq!(filter.to_string(), "info");
        Ok(())
    }

    #[test]
    fn summary_reporter_stops_without_waiting_for_interval() -> io::Result<()> {
        let reporter = SummaryReporter::start(Arc::new(DropCounters::new()))?;
        drop(reporter);
        Ok(())
    }
}
