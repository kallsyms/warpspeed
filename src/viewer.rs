//! A window showing what the guest's windows looked like when recorded (see `Frame`), at the
//! event replay is at: the replayed guest doesn't draw (the window server and GPU did, outside
//! it), so it's the recording's frames that are shown, rather than the guest's own windows. It's
//! a picture, not the app: nothing in it can be clicked.
//!
//! AppKit has to run on the main thread, so replay runs on another while it does.

use std::ffi::{c_char, c_void, CString};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use log::warn;

use crate::recordable::Frame;
use crate::replayer::CURRENT_EVENT;
use crate::trace_file::EventReader;

/// How often the window catches up with replay.
const REFRESH_NS: i64 = 50_000_000;
/// How much bigger frames are than the window they're shown in at first (Retina's points).
const FRAME_SCALE: f64 = 2.0;

type Id = *mut c_void;
type Sel = *const c_void;

#[repr(C)]
#[derive(Clone, Copy)]
struct NSRect {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NSSize {
    width: f64,
    height: f64,
}

const NS_WINDOW_STYLE: u64 = 1 | 2 | 4 | 8; // titled, closable, miniaturizable, resizable
const NS_BACKING_STORE_BUFFERED: u64 = 2;
const NS_APPLICATION_ACTIVATION_POLICY_REGULAR: i64 = 0;
/// `kCGImageAlphaPremultipliedFirst | kCGBitmapByteOrder32Little`, as frames are.
const BGRA_PREMULTIPLIED: u32 = 2 | (2 << 12);

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn sel_registerName(name: *const c_char) -> Sel;
    fn objc_msgSend();
}

#[link(name = "AppKit", kind = "framework")]
unsafe extern "C" {}

#[link(name = "QuartzCore", kind = "framework")]
unsafe extern "C" {
    static kCAGravityResizeAspect: Id;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFDataCreate(allocator: *const c_void, bytes: *const u8, length: isize) -> *const c_void;
    fn CFRelease(object: *const c_void);
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGColorSpaceCreateDeviceRGB() -> *const c_void;
    fn CGColorSpaceRelease(space: *const c_void);
    fn CGDataProviderCreateWithCFData(data: *const c_void) -> *const c_void;
    fn CGDataProviderRelease(provider: *const c_void);
    #[allow(clippy::too_many_arguments)]
    fn CGImageCreate(
        width: usize,
        height: usize,
        bits_per_component: usize,
        bits_per_pixel: usize,
        bytes_per_row: usize,
        space: *const c_void,
        bitmap_info: u32,
        provider: *const c_void,
        decode: *const f64,
        should_interpolate: bool,
        intent: i32,
    ) -> *const c_void;
    fn CGImageRelease(image: *const c_void);
}

unsafe extern "C" {
    static _dispatch_main_q: c_void;
    fn dispatch_time(when: u64, delta: i64) -> u64;
    fn dispatch_after_f(
        when: u64,
        queue: *const c_void,
        context: *mut c_void,
        work: extern "C" fn(*mut c_void),
    );
}

/// Sends `$sel` to `$obj`, with arguments of the types given, returning `$ret`.
macro_rules! msg {
    ($obj:expr, $sel:expr $(, $arg:expr => $ty:ty)* ; $ret:ty) => {{
        let send: unsafe extern "C" fn(Id, Sel $(, $ty)*) -> $ret =
            std::mem::transmute(objc_msgSend as *const ());
        send($obj, sel($sel) $(, $arg)*)
    }};
}

fn sel(name: &str) -> Sel {
    let name = CString::new(name).expect("selector names have no nul");
    unsafe { sel_registerName(name.as_ptr()) }
}

fn class(name: &str) -> Id {
    let name = CString::new(name).expect("class names have no nul");
    unsafe { objc_getClass(name.as_ptr()) }
}

fn ns_string(text: &str) -> Id {
    let text = CString::new(text.replace('\0', "")).expect("nuls removed");
    unsafe { msg!(class("NSString"), "stringWithUTF8String:", text.as_ptr() => *const c_char; Id) }
}

/// What the window's showing, for [`refresh`].
struct Viewer {
    frames: EventReader,
    events: usize,
    window: Id,
    layer: Id,
    /// The frame shown, by its index.
    shown: Option<usize>,
    sized: bool,
    title: String,
    /// How replay ended, once it has: what to say, and the exit status.
    ended: Arc<Mutex<Option<(String, i32)>>>,
}

/// Replays with `replay` on another thread while showing the frames of the trace at `path` in a
/// window, until the window's closed (replay having ended), then exits the process.
pub fn run(path: &Path, replay: impl FnOnce() -> Result<()> + Send + 'static) -> Result<()> {
    let (_, frames) = EventReader::open(path)?;
    if !frames.has_frames() {
        warn!("the recording has no frames (its target had no windows, or was recorded with --no-frames)");
    }
    let events = frames.len();
    let ended = Arc::new(Mutex::new(None));
    {
        let ended = ended.clone();
        std::thread::Builder::new()
            .name("warpspeed-replay".into())
            .stack_size(64 << 20)
            .spawn(move || {
                let result = replay();
                let outcome = match &result {
                    Ok(()) => ("replay finished".to_string(), 0),
                    Err(e) => {
                        eprintln!("Error: {e:?}");
                        (format!("replay failed: {e}"), 1)
                    }
                };
                *ended.lock().unwrap() = Some(outcome);
            })
            .context("starting replay")?;
    }

    unsafe {
        let app: Id = msg!(class("NSApplication"), "sharedApplication"; Id);
        msg!(app, "setActivationPolicy:", NS_APPLICATION_ACTIVATION_POLICY_REGULAR => i64; bool);
        let window: Id = msg!(class("NSWindow"), "alloc"; Id);
        let rect = NSRect { x: 200.0, y: 200.0, width: 320.0, height: 480.0 };
        let window: Id = msg!(window, "initWithContentRect:styleMask:backing:defer:",
            rect => NSRect, NS_WINDOW_STYLE => u64, NS_BACKING_STORE_BUFFERED => u64,
            false => bool; Id);
        msg!(window, "setReleasedWhenClosed:", false => bool; ());
        let view: Id = msg!(window, "contentView"; Id);
        msg!(view, "setWantsLayer:", true => bool; ());
        let layer: Id = msg!(view, "layer"; Id);
        msg!(layer, "setContentsGravity:", kCAGravityResizeAspect => Id; ());
        let black: Id = msg!(class("NSColor"), "blackColor"; Id);
        msg!(window, "setBackgroundColor:", black => Id; ());
        msg!(window, "center"; ());
        msg!(window, "makeKeyAndOrderFront:", std::ptr::null_mut::<c_void>() => Id; ());
        msg!(app, "activateIgnoringOtherApps:", true => bool; ());

        let viewer = Box::into_raw(Box::new(Viewer {
            frames,
            events,
            window,
            layer,
            shown: None,
            sized: false,
            title: String::new(),
            ended,
        }));
        refresh(viewer.cast());
        msg!(app, "run"; ());
    }
    Ok(())
}

/// Shows the frame for the event replay's at, says where it is, and comes back in a moment;
/// once the window's closed, exits.
extern "C" fn refresh(context: *mut c_void) {
    // SAFETY: the viewer `run` leaked, only ever used here, on the main thread.
    let viewer = unsafe { &mut *(context as *mut Viewer) };
    let ended = viewer.ended.lock().unwrap().clone();
    unsafe {
        let visible: bool = msg!(viewer.window, "isVisible"; bool);
        if !visible {
            std::process::exit(ended.map_or(0, |(_, status)| status));
        }
    }
    let event = CURRENT_EVENT.load(Ordering::Relaxed);
    if let Some(index) = viewer.frames.frame_index_at(event) {
        if viewer.shown != Some(index) {
            if let Some(frame) = viewer.frames.frame(index) {
                show(viewer, &frame);
                viewer.shown = Some(index);
            }
        }
    }
    let title = match ended {
        Some((how, _)) => format!("{how} (event {event} of {})", viewer.events),
        None => format!("Replaying: event {event} of {}", viewer.events),
    };
    if title != viewer.title {
        unsafe { msg!(viewer.window, "setTitle:", ns_string(&title) => Id; ()) };
        viewer.title = title;
    }
    unsafe {
        let when = dispatch_time(0, REFRESH_NS);
        dispatch_after_f(when, &_dispatch_main_q as *const _, context, refresh);
    }
}

fn show(viewer: &mut Viewer, frame: &Frame) {
    let (width, height) = (frame.width as usize, frame.height as usize);
    let bytes_per_row = frame.bytes_per_row as usize;
    if frame.pixels.len() < bytes_per_row * height {
        warn!("frame from event {} is cut short", frame.event);
        return;
    }
    unsafe {
        let data = CFDataCreate(std::ptr::null(), frame.pixels.as_ptr(), frame.pixels.len() as isize);
        let provider = CGDataProviderCreateWithCFData(data);
        let space = CGColorSpaceCreateDeviceRGB();
        let image = CGImageCreate(
            width,
            height,
            8,
            32,
            bytes_per_row,
            space,
            BGRA_PREMULTIPLIED,
            provider,
            std::ptr::null(),
            false,
            0,
        );
        CGColorSpaceRelease(space);
        CGDataProviderRelease(provider);
        CFRelease(data);
        if image.is_null() {
            warn!("couldn't make an image of the frame from event {}", frame.event);
            return;
        }
        msg!(viewer.layer, "setContents:", image as Id => Id; ());
        CGImageRelease(image);
        // At first, the size the guest's windows were.
        if !viewer.sized {
            let size = NSSize {
                width: width as f64 / FRAME_SCALE,
                height: height as f64 / FRAME_SCALE,
            };
            msg!(viewer.window, "setContentSize:", size => NSSize; ());
            msg!(viewer.window, "center"; ());
            viewer.sized = true;
        }
    }
}
