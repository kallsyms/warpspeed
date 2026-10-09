use anyhow::Result;
use appbox::guest::GuestEnd;
use log::debug;
use prost::Message;

use crate::cli;
use crate::recordable::Trace;
use crate::replayer;

pub fn replay(args: &cli::ReplayArgs) -> Result<()> {
    // The memory the kernel mapped for the guest when recording goes back where it was, which
    // the recording loaded here mustn't have taken.
    let low = appbox::guest::LowReservation::take().unwrap_or_default();
    let trace_file = std::fs::read(&args.trace_filename)?;
    let trace = Trace::decode(trace_file.as_slice())?;
    drop(trace_file);
    debug!("Loaded trace with {} events", trace.events.len());
    let ranges = host_mapping_ranges(&trace);
    if log::log_enabled!(log::Level::Debug) {
        for (index, event) in trace.events.iter().enumerate() {
            let (kind, side_effects) = match &event.event {
                Some(crate::recordable::log_event::Event::Syscall(syscall)) => {
                    ("syscall", syscall.side_effects.as_ref())
                }
                Some(crate::recordable::log_event::Event::Preemption(preemption)) => {
                    ("preemption", preemption.side_effects.as_ref())
                }
                _ => continue,
            };
            for mapping in side_effects.iter().flat_map(|s| &s.host_mappings) {
                debug!(
                    "host mapping {:#x}+{:#x} at {kind} event {index}",
                    mapping.address,
                    mapping.contents.len()
                );
            }
        }
    }
    low.keep_only(&ranges);

    // For testing recovering from overshooting a preemption point.
    let first_attempt_rate = std::env::var("WARPSPEED_TEST_FIRST_ATTEMPT_INSTRUCTIONS_PER_NS")
        .ok()
        .and_then(|rate| rate.parse().ok());

    let end = replayer::replay(trace, args.gdb_port, first_attempt_rate)?;
    if let (GuestEnd::Crashed { reason, .. }, None) = (end, args.gdb_port) {
        anyhow::bail!("guest crashed: {reason}");
    }
    Ok(())
}

/// Where the recording's host mappings (see `SideEffects.host_mappings`) go, as address and size.
fn host_mapping_ranges(trace: &Trace) -> Vec<(u64, u64)> {
    trace
        .events
        .iter()
        .filter_map(|event| match &event.event {
            Some(crate::recordable::log_event::Event::Syscall(syscall)) => {
                syscall.side_effects.as_ref()
            }
            Some(crate::recordable::log_event::Event::Preemption(preemption)) => {
                preemption.side_effects.as_ref()
            }
            _ => None,
        })
        .flat_map(|side_effects| &side_effects.host_mappings)
        .map(|mapping| (mapping.address, mapping.contents.len() as u64))
        .collect()
}

