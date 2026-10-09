//! Traces on disk, written as they're recorded and read as they're replayed, rather than held in
//! memory whole (a GUI app's can be gigabytes).
//!
//! The file is [`MAGIC`], then each event as a little-endian `u32` length and the encoded
//! `LogEvent`, then the rest of the trace (a `Trace` without its events, e.g. the files the guest
//! shared, which recording only knows at the end), its length as a little-endian `u64`, and
//! [`END_MAGIC`].

use std::fs::File;
use std::io::{BufWriter, Write};
use std::num::NonZeroUsize;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use prost::Message;

use crate::recordable::{LogEvent, Trace};

const MAGIC: &[u8; 8] = b"WSTRACE\x02";
const END_MAGIC: &[u8; 8] = b"WSTREND\x02";

/// How many decoded events reading keeps, as replay looks at the next one several times.
const DECODED_KEPT: usize = 4;

/// A trace's events: being written as they're recorded, or read from a recording.
pub enum Events {
    Writing(EventWriter),
    Reading(EventReader),
}

impl Events {
    /// How many events there are (so far, recording).
    pub fn len(&self) -> usize {
        match self {
            Events::Writing(writer) => writer.len,
            Events::Reading(reader) => reader.offsets.len(),
        }
    }

    /// Event `index`, if there is one. Recording, they're on disk only.
    pub fn get(&self, index: usize) -> Option<Arc<LogEvent>> {
        match self {
            Events::Writing(_) => None,
            Events::Reading(reader) => reader.get(index),
        }
    }

    /// Records `event`, after the others.
    pub fn push(&mut self, event: LogEvent) -> Result<()> {
        match self {
            Events::Writing(writer) => writer.push(&event),
            Events::Reading(_) => anyhow::bail!("recording into a trace being replayed"),
        }
    }
}

/// Writes a trace's events as they're recorded.
pub struct EventWriter {
    /// Taken by [`Self::finish`].
    out: Option<BufWriter<File>>,
    len: usize,
    /// The process writing: a fork's child, which shares the file, mustn't.
    pid: u32,
}

impl EventWriter {
    /// Starts the trace at `path`.
    pub fn create(path: &Path) -> Result<Self> {
        let file = File::create(path).with_context(|| format!("creating {}", path.display()))?;
        // Replaying, there's no trace open.
        let file = crate::shared_files::out_of_the_guests_way(file)?;
        let mut out = BufWriter::with_capacity(1 << 20, file);
        out.write_all(MAGIC)?;
        Ok(Self {
            out: Some(out),
            len: 0,
            pid: std::process::id(),
        })
    }

    fn out(&mut self) -> Result<&mut BufWriter<File>> {
        anyhow::ensure!(
            std::process::id() == self.pid,
            "writing the trace from a forked child"
        );
        self.out.as_mut().context("the trace is finished")
    }

    fn push(&mut self, event: &LogEvent) -> Result<()> {
        let encoded = event.encode_to_vec();
        let len = u32::try_from(encoded.len()).context("an event over 4 GiB")?;
        let out = self.out()?;
        out.write_all(&len.to_le_bytes())?;
        out.write_all(&encoded)?;
        self.len += 1;
        Ok(())
    }

    /// Ends the trace with the rest of it, `trace` (whose events are what was pushed).
    pub fn finish(&mut self, trace: &Trace) -> Result<()> {
        let encoded = trace.encode_to_vec();
        let out = self.out()?;
        out.write_all(&encoded)?;
        out.write_all(&(encoded.len() as u64).to_le_bytes())?;
        out.write_all(END_MAGIC)?;
        out.flush()?;
        self.out = None;
        Ok(())
    }
}

impl Drop for EventWriter {
    fn drop(&mut self) {
        // Not a fork's child's to flush (it has a copy of what's buffered, and the same file).
        if std::process::id() != self.pid {
            std::mem::forget(self.out.take());
        }
    }
}

/// A recorded trace's events, mapped from its file and decoded as they're asked for.
pub struct EventReader {
    map: *const u8,
    map_len: usize,
    /// Where each event's encoding is in the file, and how long it is.
    offsets: Vec<(usize, usize)>,
    decoded: Mutex<Vec<(usize, Arc<LogEvent>)>>,
}

// SAFETY: the mapping is read-only and lives as long as the reader.
unsafe impl Send for EventReader {}
unsafe impl Sync for EventReader {}

impl EventReader {
    /// Opens the trace at `path`: returns the rest of it (a `Trace` without events) and its
    /// events.
    pub fn open(path: &Path) -> Result<(Trace, Self)> {
        let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let map_len = file.metadata()?.len() as usize;
        anyhow::ensure!(
            map_len >= MAGIC.len() + 16,
            "{} is too short for a trace",
            path.display()
        );
        let map = unsafe {
            nix::sys::mman::mmap(
                None,
                NonZeroUsize::new(map_len).expect("checked above"),
                nix::sys::mman::ProtFlags::PROT_READ,
                nix::sys::mman::MapFlags::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )?
        } as *const u8;
        let mut reader = Self {
            map,
            map_len,
            offsets: Vec::new(),
            decoded: Mutex::new(Vec::new()),
        };
        let trace = reader.index().with_context(|| format!("reading {}", path.display()))?;
        Ok((trace, reader))
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: mapped for `map_len` bytes until dropped.
        unsafe { std::slice::from_raw_parts(self.map, self.map_len) }
    }

    /// Finds where the events are, and decodes the rest of the trace.
    fn index(&mut self) -> Result<Trace> {
        let bytes = self.bytes();
        anyhow::ensure!(bytes.starts_with(MAGIC), "not a trace (or one in an older format)");
        anyhow::ensure!(bytes.ends_with(END_MAGIC), "the trace is unfinished");
        let end = bytes.len() - END_MAGIC.len();
        let footer_len = u64::from_le_bytes(bytes[end - 8..end].try_into()?) as usize;
        let footer_start = (end - 8)
            .checked_sub(footer_len)
            .context("the trace's end is corrupt")?;
        let trace = Trace::decode(&bytes[footer_start..end - 8])?;
        let mut offsets = Vec::new();
        let mut at = MAGIC.len();
        while at < footer_start {
            let len = u32::from_le_bytes(
                bytes
                    .get(at..at + 4)
                    .context("an event's length is cut off")?
                    .try_into()?,
            ) as usize;
            anyhow::ensure!(at + 4 + len <= footer_start, "an event is cut off");
            offsets.push((at + 4, len));
            at += 4 + len;
        }
        self.offsets = offsets;
        Ok(trace)
    }

    pub fn len(&self) -> usize {
        self.offsets.len()
    }

    fn get(&self, index: usize) -> Option<Arc<LogEvent>> {
        let &(offset, len) = self.offsets.get(index)?;
        let mut decoded = self.decoded.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, event)) = decoded.iter().find(|(i, _)| *i == index) {
            return Some(event.clone());
        }
        let event = Arc::new(LogEvent::decode(&self.bytes()[offset..offset + len]).ok()?);
        if decoded.len() == DECODED_KEPT {
            decoded.remove(0);
        }
        decoded.push((index, event.clone()));
        Some(event)
    }
}

impl Drop for EventReader {
    fn drop(&mut self) {
        unsafe {
            let _ = nix::sys::mman::munmap(self.map as *mut _, self.map_len);
        }
    }
}
