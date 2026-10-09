//! Captures what the guest's windows look like while it's recorded (see `Frame`), for replay to
//! show: replay doesn't draw them (the window server and GPU do, outside the guest).
//!
//! The guest's windows are this process's, which it may capture without asking (unlike other
//! processes'), with `CGWindowListCreateImage`. The SDK has it unavailable in favour of
//! ScreenCaptureKit, which would ask, but it's still there.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use log::{debug, warn};

use crate::recordable::Frame;
use crate::warpspeed::Warpspeed;

/// How often the windows are captured (a frame is recorded only if they've changed).
const CAPTURE_EVERY: Duration = Duration::from_millis(100);

type CFTypeRef = *const c_void;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CGPoint {
    x: f64,
    y: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CGSize {
    width: f64,
    height: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CGRect {
    origin: CGPoint,
    size: CGSize,
}

const CG_NULL_WINDOW_ID: u32 = 0;
const CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY: u32 = 1 << 0;
const CG_WINDOW_LIST_OPTION_INCLUDING_WINDOW: u32 = 1 << 3;
const CG_WINDOW_IMAGE_BOUNDS_IGNORE_FRAMING: u32 = 1 << 0;
const CF_NUMBER_SINT64_TYPE: i32 = 4;
/// `kCGImageAlphaPremultipliedFirst | kCGBitmapByteOrder32Little`: BGRA in memory.
const BGRA_PREMULTIPLIED: u32 = 2 | (2 << 12);

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFArrayGetCount(array: CFTypeRef) -> isize;
    fn CFArrayGetValueAtIndex(array: CFTypeRef, index: isize) -> CFTypeRef;
    fn CFDictionaryGetValue(dict: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
    fn CFNumberGetValue(number: CFTypeRef, kind: i32, value: *mut c_void) -> bool;
    fn CFRelease(object: CFTypeRef);
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    static kCGWindowOwnerPID: CFTypeRef;
    static kCGWindowNumber: CFTypeRef;
    static kCGWindowLayer: CFTypeRef;
    static kCGWindowBounds: CFTypeRef;

    fn CGWindowListCopyWindowInfo(option: u32, relative_to: u32) -> CFTypeRef;
    fn CGWindowListCreateImage(bounds: CGRect, option: u32, window: u32, image: u32) -> CFTypeRef;
    fn CGRectMakeWithDictionaryRepresentation(dict: CFTypeRef, rect: *mut CGRect) -> bool;
    fn CGImageGetWidth(image: CFTypeRef) -> usize;
    fn CGImageRelease(image: CFTypeRef);
    fn CGColorSpaceCreateDeviceRGB() -> CFTypeRef;
    fn CGColorSpaceRelease(space: CFTypeRef);
    fn CGBitmapContextCreate(
        data: *mut c_void,
        width: usize,
        height: usize,
        bits_per_component: usize,
        bytes_per_row: usize,
        space: CFTypeRef,
        bitmap_info: u32,
    ) -> CFTypeRef;
    fn CGBitmapContextGetData(context: CFTypeRef) -> *mut c_void;
    fn CGBitmapContextGetBytesPerRow(context: CFTypeRef) -> usize;
    fn CGContextDrawImage(context: CFTypeRef, rect: CGRect, image: CFTypeRef);
    fn CGContextRelease(context: CFTypeRef);
}

/// Captures the guest's windows every [`CAPTURE_EVERY`] into `warpspeed`'s trace, while it runs.
pub struct Capturer {
    running: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Capturer {
    pub fn start(warpspeed: Arc<Mutex<Warpspeed>>) -> Self {
        let running = Arc::new(AtomicBool::new(true));
        let thread = {
            let running = running.clone();
            std::thread::Builder::new()
                .name("warpspeed-capture".into())
                .spawn(move || capture_while(&running, &warpspeed))
                .map_err(|e| warn!("not capturing the guest's windows: {e}"))
                .ok()
        };
        Self { running, thread }
    }

    /// Stops capturing, once the guest's done.
    pub fn stop(mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn capture_while(running: &AtomicBool, warpspeed: &Mutex<Warpspeed>) {
    let mut last: Option<(u32, u32, Vec<u8>)> = None;
    while running.load(Ordering::Relaxed) {
        std::thread::sleep(CAPTURE_EVERY);
        let Some(frame) = capture_windows() else {
            continue;
        };
        let same = last.as_ref().is_some_and(|(width, height, pixels)| {
            (*width, *height) == (frame.width, frame.height) && *pixels == frame.pixels
        });
        if same {
            continue;
        }
        last = Some((frame.width, frame.height, frame.pixels.clone()));
        let pushed = warpspeed.lock().unwrap().events.push_frame(frame);
        if let Err(e) = pushed {
            warn!("recording a frame: {e:#}");
            return;
        }
    }
}

/// This process's on-screen windows (the guest's), where they are on screen.
fn own_windows() -> Vec<(u32, CGRect)> {
    let pid = std::process::id() as i64;
    let mut windows = Vec::new();
    unsafe {
        let list =
            CGWindowListCopyWindowInfo(CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY, CG_NULL_WINDOW_ID);
        if list.is_null() {
            return windows;
        }
        for index in 0..CFArrayGetCount(list) {
            let window = CFArrayGetValueAtIndex(list, index);
            let number = |key| {
                let mut value = 0i64;
                let found = CFDictionaryGetValue(window, key);
                (!found.is_null()
                    && CFNumberGetValue(found, CF_NUMBER_SINT64_TYPE, &mut value as *mut _ as _))
                .then_some(value)
            };
            if number(kCGWindowOwnerPID) != Some(pid) || number(kCGWindowLayer) != Some(0) {
                continue;
            }
            let Some(id) = number(kCGWindowNumber) else {
                continue;
            };
            let mut bounds = CGRect::default();
            let dict = CFDictionaryGetValue(window, kCGWindowBounds);
            if !dict.is_null() && CGRectMakeWithDictionaryRepresentation(dict, &mut bounds) {
                windows.push((id as u32, bounds));
            }
        }
        CFRelease(list);
    }
    windows
}

/// The guest's windows, drawn where they are relative to each other (in the smallest rectangle
/// around them), if it has any on screen.
fn capture_windows() -> Option<Frame> {
    let windows = own_windows();
    if windows.is_empty() {
        return None;
    }
    let images: Vec<(CGRect, CFTypeRef)> = windows
        .iter()
        .filter_map(|&(id, bounds)| {
            let image = unsafe {
                CGWindowListCreateImage(
                    CGRect::default(),
                    CG_WINDOW_LIST_OPTION_INCLUDING_WINDOW,
                    id,
                    CG_WINDOW_IMAGE_BOUNDS_IGNORE_FRAMING,
                )
            };
            (!image.is_null()).then_some((bounds, image))
        })
        .collect();
    let frame = compose(&images);
    for &(_, image) in &images {
        unsafe { CGImageRelease(image) };
    }
    frame
}

fn compose(images: &[(CGRect, CFTypeRef)]) -> Option<Frame> {
    let &(first_bounds, first_image) = images.first()?;
    // Points to pixels (e.g. 2 on a Retina display).
    let scale = unsafe { CGImageGetWidth(first_image) } as f64 / first_bounds.size.width.max(1.0);
    let (mut left, mut top, mut right, mut bottom) = (f64::MAX, f64::MAX, f64::MIN, f64::MIN);
    for (bounds, _) in images {
        left = left.min(bounds.origin.x);
        top = top.min(bounds.origin.y);
        right = right.max(bounds.origin.x + bounds.size.width);
        bottom = bottom.max(bounds.origin.y + bounds.size.height);
    }
    let width = ((right - left) * scale).round() as usize;
    let height = ((bottom - top) * scale).round() as usize;
    if width == 0 || height == 0 {
        return None;
    }
    unsafe {
        let space = CGColorSpaceCreateDeviceRGB();
        let context =
            CGBitmapContextCreate(std::ptr::null_mut(), width, height, 8, 0, space, BGRA_PREMULTIPLIED);
        CGColorSpaceRelease(space);
        if context.is_null() {
            debug!("couldn't make a {width}x{height} bitmap for the guest's windows");
            return None;
        }
        // Bottom to top, as the windows are front to back: the first is in front.
        for &(bounds, image) in images.iter().rev() {
            let rect = CGRect {
                origin: CGPoint {
                    x: (bounds.origin.x - left) * scale,
                    // The context's origin is at the bottom.
                    y: (bottom - bounds.origin.y - bounds.size.height) * scale,
                },
                size: CGSize {
                    width: bounds.size.width * scale,
                    height: bounds.size.height * scale,
                },
            };
            CGContextDrawImage(context, rect, image);
        }
        let bytes_per_row = CGBitmapContextGetBytesPerRow(context);
        let data = CGBitmapContextGetData(context) as *const u8;
        let pixels = std::slice::from_raw_parts(data, bytes_per_row * height).to_vec();
        CGContextRelease(context);
        Some(Frame {
            event: 0,
            width: width as u32,
            height: height as u32,
            bytes_per_row: bytes_per_row as u32,
            pixels,
            pages: Vec::new(),
        })
    }
}
