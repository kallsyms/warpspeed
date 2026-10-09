use anyhow::Result;
use appbox::gdb::GdbHooks;
use appbox::guest::{
    Decision, ExecRequest, ForkChild, Guest, GuestEnd, GuestFault, Hooks, Outcome, Preemption,
    Program, Resume, SignalDelivery, Syscall, ThreadCx,
};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::capture::Capturer;
use crate::cli;
use crate::recordable;
use crate::trace_file::{EventWriter, Events};
use crate::warpspeed::{self, Warpspeed};

use recordable::{trace::Target, Trace};

/// Records what the guest does into a trace.
struct Recorder {
    warpspeed: Arc<Mutex<Warpspeed>>,
    /// The guest's last fault, to report if it kills it (rather than its handler taking it).
    fault: Option<GuestFault>,
}

impl Recorder {
    fn warpspeed(&self) -> MutexGuard<'_, Warpspeed> {
        self.warpspeed.lock().unwrap()
    }
}

impl Hooks for Recorder {
    fn start(&mut self, t: &mut ThreadCx) -> Result<Resume> {
        warpspeed::ensure_time_shared(t)?;
        Ok(Resume::Continue)
    }

    fn syscall(&mut self, t: &mut ThreadCx, call: &Syscall) -> Result<Decision> {
        self.warpspeed().record_syscall(t, call)?;
        Ok(Decision::Default)
    }

    fn syscall_done(&mut self, t: &mut ThreadCx, call: &Syscall, outcome: &Outcome) -> Result<()> {
        self.warpspeed().record_syscall_done(t, call, outcome)
    }

    fn preempted(&mut self, t: &mut ThreadCx, preemption: &Preemption) -> Result<()> {
        self.warpspeed().record_preemption(t, preemption)
    }

    fn fault(&mut self, _t: &mut ThreadCx, fault: &GuestFault) -> Result<Resume> {
        // Left to appbox: the guest's handler takes it, if it has one (see Self::signal).
        self.fault = Some(fault.clone());
        Ok(Resume::End(fault.crash()))
    }

    fn signal(&mut self, t: &mut ThreadCx, delivery: &SignalDelivery) -> Result<()> {
        self.fault = None;
        self.warpspeed().record_signal(t, delivery)
    }

    fn ending(&mut self, t: &mut ThreadCx, end: &GuestEnd) -> Result<Resume> {
        if let (GuestEnd::Crashed { .. }, Some(fault)) = (end, self.fault.take()) {
            warpspeed::log_fault(t, &fault);
        }
        Ok(Resume::End(end.clone()))
    }

    /// The recording is the parent's.
    fn fork_child(&mut self, _t: &mut ThreadCx) -> Result<ForkChild> {
        Ok(ForkChild::Drop)
    }

    fn exec(&mut self, t: &mut ThreadCx, _request: &ExecRequest) -> Result<()> {
        self.warpspeed().exec_done(t);
        Ok(())
    }
}

pub fn record(args: &cli::RecordArgs) -> Result<()> {
    let mut argv = vec![args.executable.clone()];
    argv.extend_from_slice(&args.arguments);
    let env = vec![]; // TODO

    let target = Target {
        path: args.executable.clone(),
        arguments: argv.clone(),
        environment: env.clone(),
    };

    // Events go to the file as they're recorded, the rest of the trace once it ends.
    let events = EventWriter::create(Path::new(&args.trace_filename))?;
    let warpspeed = Arc::new(Mutex::new(Warpspeed::new(
        Trace {
            target: Some(target),
            ..Default::default()
        },
        Events::Writing(events),
    )?));

    let mut guest = Guest::builder(Program::new(&args.executable, argv, env))
        .count_instructions()
        .report_host_mappings(true)
        .hooks(Recorder {
            warpspeed: warpspeed.clone(),
            fault: None,
        });
    if let Some(port) = args.gdb_port {
        guest = guest.hooks(GdbHooks::new(port, args.gdb_wait)?);
    }
    let pid = std::process::id();
    let guest = guest.build()?;
    if let Some(entropy) = guest.malloc_entropy() {
        warpspeed.lock().unwrap().trace.malloc_entropy = entropy.to_vec();
    }
    let capturer = (!args.no_frames).then(|| Capturer::start(warpspeed.clone()));
    let end = guest.run();
    if std::process::id() == pid {
        if let Some(capturer) = capturer {
            capturer.stop();
        }
    }
    let end = end?;
    // A child the guest forked, which isn't recorded (its hooks dropped themselves): the trace is
    // the parent's to write.
    if std::process::id() != pid {
        end.end_process();
    }

    let mut warpspeed = warpspeed.lock().unwrap();
    let trace = warpspeed.trace.clone();
    let Events::Writing(events) = &mut warpspeed.events else {
        unreachable!("recording");
    };
    events.finish(&trace)?;

    if let GuestEnd::Crashed { reason, .. } = end {
        anyhow::bail!("guest crashed: {reason}");
    }
    Ok(())
}
