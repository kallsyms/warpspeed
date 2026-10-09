use anyhow::Result;
use appbox::guest::GuestEnd;
use log::debug;
use std::path::Path;

use crate::cli;
use crate::replayer;
use crate::trace_file::{EventReader, Events};

pub fn replay(args: &cli::ReplayArgs) -> Result<()> {
    if args.show {
        let replaying = args.clone();
        return crate::viewer::run(Path::new(&args.trace_filename), move || {
            replay_trace(&replaying)
        });
    }
    replay_trace(args)
}

fn replay_trace(args: &cli::ReplayArgs) -> Result<()> {
    // The memory the kernel mapped for the guest when recording goes back where it was, which
    // the recording loaded here mustn't have taken.
    let low = appbox::guest::LowReservation::take().unwrap_or_default();
    let (trace, events) = EventReader::open(Path::new(&args.trace_filename))?;
    debug!("Loaded trace with {} events", events.len());
    let ranges: Vec<(u64, u64)> = trace
        .host_mapping_ranges
        .iter()
        .map(|range| (range.address, range.size))
        .collect();
    for (address, size) in &ranges {
        debug!("host mapping {address:#x}+{size:#x}");
    }
    low.keep_only(&ranges);

    // For testing recovering from overshooting a preemption point.
    let first_attempt_rate = std::env::var("WARPSPEED_TEST_FIRST_ATTEMPT_INSTRUCTIONS_PER_NS")
        .ok()
        .and_then(|rate| rate.parse().ok());

    let end = replayer::replay(trace, Events::Reading(events), args.gdb_port, first_attempt_rate)?;
    if let (GuestEnd::Crashed { reason, .. }, None) = (end, args.gdb_port) {
        anyhow::bail!("guest crashed: {reason}");
    }
    Ok(())
}

