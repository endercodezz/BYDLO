//! Loader of `libbydlo-engines.so`, the Go library with the Android engines (ADR-0016).
//!
//! The library is opened at the first engine start, never at application start. The runtime
//! checks its safety policy before it calls [`EngineLibrary::load`].
use libloading::Library;
use std::{
    ffi::{CStr, c_char},
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};
use zeroize::Zeroizing;

const NAME: &str = "libbydlo-engines.so";

/// Receives raw engine lines. They may contain secrets and must pass the log redactor.
pub type Sink = Box<dyn Fn(&str) + Send>;

type LogFn = extern "C" fn(*const c_char);
type CancelledFn = extern "C" fn() -> i32;
type StartFn = unsafe extern "C" fn(i32, *const c_char, i32, LogFn, CancelledFn) -> i32;
type StopFn = unsafe extern "C" fn() -> i32;
type VersionFn = unsafe extern "C" fn() -> *const c_char;

// The C callback has no context argument: the library runs at most one engine.
static SINK: Mutex<Option<Sink>> = Mutex::new(None);

// Only one native start can be in progress. The signal stays independent
// from the engine lock held across that blocking call.
static START: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);

extern "C" fn cancelled() -> i32 {
    let current = START.lock().unwrap_or_else(PoisonError::into_inner);
    i32::from(
        current
            .as_ref()
            .is_none_or(|flag| flag.load(Ordering::Acquire)),
    )
}

extern "C" fn forward(line: *const c_char) {
    if line.is_null() {
        return;
    }
    // SAFETY: the library passes a NUL-terminated string that stays valid during this call.
    #[allow(unsafe_code)]
    let line = unsafe { CStr::from_ptr(line) }.to_string_lossy();
    if let Some(sink) = &*SINK.lock().unwrap_or_else(PoisonError::into_inner) {
        sink(&line);
    }
}

#[derive(Debug)]
pub struct EngineLibrary {
    start: StartFn,
    stop: StopFn,
    version: VersionFn,
}

impl EngineLibrary {
    /// Opens the library packaged in the APK. It stays loaded until the process ends, because
    /// a Go runtime cannot be unloaded.
    pub fn load() -> Option<&'static Self> {
        static LOADED: OnceLock<Option<EngineLibrary>> = OnceLock::new();
        LOADED.get_or_init(Self::open).as_ref()
    }

    #[allow(unsafe_code)]
    fn open() -> Option<Self> {
        // SAFETY: the linker finds this name only in the signed APK. Its initialisers start the
        // only Go runtime of the process.
        let library = unsafe { Library::new(NAME) }.ok()?;
        // SAFETY: the signatures match the exports in components/android-engines/main.go.
        let loaded = unsafe {
            Self {
                start: *library.get::<StartFn>(b"bydlo_engines_start\0").ok()?,
                stop: *library.get::<StopFn>(b"bydlo_engines_stop\0").ok()?,
                version: *library.get::<VersionFn>(b"bydlo_engines_version\0").ok()?,
            }
        };
        // The function pointers above stay valid only while the library is loaded.
        std::mem::forget(library);
        // Older bundles used a four-argument start function. Refuse a stale
        // locally packaged library before invoking its incompatible ABI.
        loaded
            .version()
            .lines()
            .any(|line| line == "bydlo-abi 2")
            .then_some(loaded)
    }

    /// Blocks until the engine is ready or has failed and returns the result code of the
    /// library, or `None` if `config` contains a NUL byte. The library duplicates `tun`.
    pub fn start(
        &self,
        engine: i32,
        config: &str,
        tun: i32,
        sink: Sink,
        cancel: Arc<AtomicBool>,
    ) -> Option<i32> {
        // Keep the secrets of the configuration out of freed memory.
        let mut text = Zeroizing::new(Vec::with_capacity(config.len() + 1));
        text.extend_from_slice(config.as_bytes());
        text.push(0);
        let text = CStr::from_bytes_with_nul(&text).ok()?;
        *SINK.lock().unwrap_or_else(PoisonError::into_inner) = Some(sink);
        *START.lock().unwrap_or_else(PoisonError::into_inner) = Some(cancel);
        // SAFETY: `text` outlives the call and `forward` is a valid callback for ever.
        #[allow(unsafe_code)]
        let code = unsafe { (self.start)(engine, text.as_ptr(), tun, forward, cancelled) };
        *START.lock().unwrap_or_else(PoisonError::into_inner) = None;
        Some(code)
    }

    /// Blocks until the running engine has stopped. Returns the result code of the library.
    pub fn stop(&self) -> i32 {
        // SAFETY: the export takes no arguments and may be called at any time.
        #[allow(unsafe_code)]
        let code = unsafe { (self.stop)() };
        *SINK.lock().unwrap_or_else(PoisonError::into_inner) = None;
        code
    }

    /// `name version` lines of the engines in the library.
    pub fn version(&self) -> String {
        // SAFETY: the export returns a NUL-terminated string that is never freed.
        #[allow(unsafe_code)]
        let text = unsafe { CStr::from_ptr((self.version)()) };
        text.to_string_lossy().into_owned()
    }
}
