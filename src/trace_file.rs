//! Traces on disk, written as they're recorded and read as they're replayed, rather than held in
//! memory whole (a GUI app's can be gigabytes).
//!
//! The file is [`MAGIC`], then records, each a little-endian `u32` length and that much: an
//! encoded `LogEvent`, or, with [`PAGE_RECORD`] set in the length, a page of memory contents, or
//! with [`FRAME_RECORD`], an encoded `Frame` (what the guest's windows looked like).
//! Then the rest of the trace (a `Trace` without its events, e.g. the files the guest shared,
//! which recording only knows at the end), its length as a little-endian `u64`, and
//! [`END_MAGIC`].
//!
//! Large memory contents (a write, or a host mapping's) are stored a page at a time, each distinct
//! page once, and refer to their pages by number (the order they're in the file), rather than
//! repeated: a GUI app can be given the same many megabytes again and again (e.g. LaunchServices'
//! database, copied every time it's refreshed). Reading puts them back together.

use std::collections::HashMap;
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::io::{BufWriter, Write};
use std::num::NonZeroUsize;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use prost::Message;

use crate::recordable::{log_event, scheduling, Frame, LogEvent, SideEffects, Trace};

const MAGIC: &[u8; 8] = b"WSTRACE\x03";
const END_MAGIC: &[u8; 8] = b"WSTREND\x03";
/// The format before pages, which is this one without them, so still read.
const MAGICS_WITHOUT_PAGES: (&[u8; 8], &[u8; 8]) = (b"WSTRACE\x02", b"WSTREND\x02");

/// Set in a record's length if it's a page.
const PAGE_RECORD: u32 = 1 << 31;
/// Set in a record's length if it's a frame.
const FRAME_RECORD: u32 = 1 << 30;
const RECORD_KINDS: u32 = PAGE_RECORD | FRAME_RECORD;
/// How much of memory contents a page has (but the last of them, which has the rest).
const PAGE_SIZE: usize = 0x4000;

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

    /// Records what the guest's windows look like now (see `Frame`).
    pub fn push_frame(&mut self, frame: Frame) -> Result<()> {
        match self {
            Events::Writing(writer) => writer.push_frame(frame),
            Events::Reading(_) => anyhow::bail!("recording into a trace being replayed"),
        }
    }
}

/// Writes a trace's events as they're recorded.
pub struct EventWriter {
    /// Taken by [`Self::finish`].
    out: Option<BufWriter<File>>,
    len: usize,
    /// The pages written, by their contents' hash (see [`page_hash`]).
    pages: HashMap<(u64, u64), u64>,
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
            pages: HashMap::new(),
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
        let mut event = event.clone();
        for_each_contents(&mut event, &mut |address, contents, pages| {
            self.store_pages(address, contents, pages)
        })?;
        let encoded = event.encode_to_vec();
        let len = u32::try_from(encoded.len())
            .ok()
            .filter(|&len| len & RECORD_KINDS == 0)
            .context("an event over 1 GiB")?;
        let out = self.out()?;
        out.write_all(&len.to_le_bytes())?;
        out.write_all(&encoded)?;
        self.len += 1;
        Ok(())
    }

    /// Records `frame`, what the guest's windows look like as of the events so far.
    pub fn push_frame(&mut self, mut frame: Frame) -> Result<()> {
        frame.event = self.len as u64;
        let mut pixels = std::mem::take(&mut frame.pixels);
        self.store_pages(0, &mut pixels, &mut frame.pages)?;
        frame.pixels = pixels;
        let encoded = frame.encode_to_vec();
        let len = u32::try_from(encoded.len())
            .ok()
            .filter(|&len| len & RECORD_KINDS == 0)
            .context("a frame over 1 GiB")?;
        let out = self.out()?;
        out.write_all(&(len | FRAME_RECORD).to_le_bytes())?;
        out.write_all(&encoded)?;
        Ok(())
    }

    /// Moves `contents` (of memory at `address`) to pages, if it's large enough to: its pages'
    /// numbers go in `pages`, any not written before to the file. Pages are split where memory's
    /// are, so that the same contents in the same place in a page split the same way.
    fn store_pages(
        &mut self,
        address: u64,
        contents: &mut Vec<u8>,
        pages: &mut Vec<u64>,
    ) -> Result<()> {
        if contents.len() < PAGE_SIZE {
            return Ok(());
        }
        let first = (PAGE_SIZE - (address as usize % PAGE_SIZE)) % PAGE_SIZE;
        let (head, rest) = contents.split_at(first.min(contents.len()));
        for page in std::iter::once(head)
            .filter(|head| !head.is_empty())
            .chain(rest.chunks(PAGE_SIZE))
        {
            let next = self.pages.len() as u64;
            let number = *self.pages.entry(page_hash(page)).or_insert(next);
            if number == next {
                let out = self.out()?;
                out.write_all(&(page.len() as u32 | PAGE_RECORD).to_le_bytes())?;
                out.write_all(page)?;
            }
            pages.push(number);
        }
        *contents = Vec::new();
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
    /// Where each page is in the file, and how long it is.
    pages: Vec<(usize, usize)>,
    /// The frames, by the event they're from (their pixels still pages).
    frames: Vec<Frame>,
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
            pages: Vec::new(),
            frames: Vec::new(),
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
        let (magic, end_magic) = if bytes.starts_with(MAGICS_WITHOUT_PAGES.0) {
            MAGICS_WITHOUT_PAGES
        } else {
            (MAGIC, END_MAGIC)
        };
        anyhow::ensure!(bytes.starts_with(magic), "not a trace (or one in an older format)");
        anyhow::ensure!(bytes.ends_with(end_magic), "the trace is unfinished");
        let end = bytes.len() - END_MAGIC.len();
        let footer_len = u64::from_le_bytes(bytes[end - 8..end].try_into()?) as usize;
        let footer_start = (end - 8)
            .checked_sub(footer_len)
            .context("the trace's end is corrupt")?;
        let trace = Trace::decode(&bytes[footer_start..end - 8])?;
        let (mut offsets, mut pages, mut frames) = (Vec::new(), Vec::new(), Vec::new());
        let mut at = MAGIC.len();
        while at < footer_start {
            let header = u32::from_le_bytes(
                bytes
                    .get(at..at + 4)
                    .context("a record's length is cut off")?
                    .try_into()?,
            );
            let len = (header & !RECORD_KINDS) as usize;
            anyhow::ensure!(at + 4 + len <= footer_start, "a record is cut off");
            if header & PAGE_RECORD != 0 {
                pages.push((at + 4, len));
            } else if header & FRAME_RECORD != 0 {
                frames.push(Frame::decode(&bytes[at + 4..at + 4 + len])?);
            } else {
                offsets.push((at + 4, len));
            }
            at += 4 + len;
        }
        self.offsets = offsets;
        self.pages = pages;
        self.frames = frames;
        Ok(trace)
    }

    pub fn len(&self) -> usize {
        self.offsets.len()
    }

    /// Whether the recording has frames (see [`Self::frame_at`]).
    pub fn has_frames(&self) -> bool {
        !self.frames.is_empty()
    }

    /// Which frame the guest's windows showed at event `event` (the last one recorded by then),
    /// if there was one yet.
    pub fn frame_index_at(&self, event: usize) -> Option<usize> {
        self.frames
            .partition_point(|frame| frame.event <= event as u64)
            .checked_sub(1)
    }

    /// Frame `index`, with its pixels.
    pub fn frame(&self, index: usize) -> Option<Frame> {
        let mut frame = self.frames.get(index)?.clone();
        let mut pixels = std::mem::take(&mut frame.pixels);
        self.load_pages(&mut pixels, &mut frame.pages).ok()?;
        frame.pixels = pixels;
        Some(frame)
    }

    fn get(&self, index: usize) -> Option<Arc<LogEvent>> {
        let &(offset, len) = self.offsets.get(index)?;
        let mut decoded = self.decoded.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, event)) = decoded.iter().find(|(i, _)| *i == index) {
            return Some(event.clone());
        }
        let mut event = LogEvent::decode(&self.bytes()[offset..offset + len]).ok()?;
        for_each_contents(&mut event, &mut |_, contents, pages| self.load_pages(contents, pages))
            .ok()?;
        let event = Arc::new(event);
        if decoded.len() == DECODED_KEPT {
            decoded.remove(0);
        }
        decoded.push((index, event.clone()));
        Some(event)
    }
}

impl EventReader {
    /// Puts contents stored as `pages` back in `contents`.
    fn load_pages(&self, contents: &mut Vec<u8>, pages: &mut Vec<u64>) -> Result<()> {
        if pages.is_empty() {
            return Ok(());
        }
        let mut whole = Vec::with_capacity(pages.len() * PAGE_SIZE);
        for &number in pages.iter() {
            let &(offset, len) = self
                .pages
                .get(number as usize)
                .with_context(|| format!("no page {number}"))?;
            whole.extend_from_slice(&self.bytes()[offset..offset + len]);
        }
        *contents = whole;
        pages.clear();
        Ok(())
    }
}

/// A page's contents' hash, for telling pages apart: two 64-bit SipHashes, so that two different
/// pages getting the same is out of the question.
fn page_hash(page: &[u8]) -> (u64, u64) {
    let mut first = std::collections::hash_map::DefaultHasher::new();
    page.hash(&mut first);
    let mut second = std::collections::hash_map::DefaultHasher::new();
    0x9e37_79b9_7f4a_7c15u64.hash(&mut second);
    page.hash(&mut second);
    (first.finish(), second.finish())
}

/// What [`for_each_contents`] calls: with memory contents' address, the contents, and its pages.
type ContentsFn<'a> = dyn FnMut(u64, &mut Vec<u8>, &mut Vec<u64>) -> Result<()> + 'a;

/// Calls `f` with each memory contents in `event` (written, or a host mapping's).
fn for_each_contents(event: &mut LogEvent, f: &mut ContentsFn) -> Result<()> {
    fn side_effects(side_effects: &mut SideEffects, f: &mut ContentsFn) -> Result<()> {
        for memory in &mut side_effects.memory {
            f(memory.address, &mut memory.value, &mut memory.pages)?;
        }
        for mapping in &mut side_effects.host_mappings {
            f(mapping.address, &mut mapping.contents, &mut mapping.pages)?;
        }
        Ok(())
    }
    match &mut event.event {
        Some(log_event::Event::Syscall(syscall)) => {
            if let Some(effects) = &mut syscall.side_effects {
                side_effects(effects, f)?;
            }
        }
        Some(log_event::Event::Preemption(preemption)) => {
            if let Some(effects) = &mut preemption.side_effects {
                side_effects(effects, f)?;
            }
        }
        Some(log_event::Event::Signal(signal)) => {
            for memory in &mut signal.memory {
                f(memory.address, &mut memory.value, &mut memory.pages)?;
            }
        }
        Some(log_event::Event::Scheduling(scheduling::Scheduling {
            event: Some(scheduling::scheduling::Event::Switch(switch)),
            ..
        })) => {
            for memory in &mut switch.memory {
                f(memory.address, &mut memory.value, &mut memory.pages)?;
            }
        }
        _ => {}
    }
    Ok(())
}

impl Drop for EventReader {
    fn drop(&mut self) {
        unsafe {
            let _ = nix::sys::mman::munmap(self.map as *mut _, self.map_len);
        }
    }
}
