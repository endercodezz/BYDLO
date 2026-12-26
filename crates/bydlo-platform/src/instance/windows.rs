//! A named event of the login session. Its default rights let in only the same user.
#![allow(unsafe_code)]
use sha2::{Digest, Sha256};
use std::{
    io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::null,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use windows_sys::Win32::{
    Foundation::{HANDLE, WAIT_OBJECT_0},
    System::Threading::{
        CreateEventW, EVENT_MODIFY_STATE, INFINITE, OpenEventW, SetEvent, WaitForSingleObject,
    },
    UI::WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow},
};

/// `data` is canonical. The name of an event has no room for a long path.
fn name(data: &Path) -> Vec<u16> {
    let mut hash = Sha256::new();
    for unit in data.as_os_str().encode_wide() {
        hash.update(unit.to_le_bytes());
    }
    let mut name = String::from("Local\\BYDLO-show-");
    for byte in hash.finalize().iter().take(16) {
        name.push_str(&format!("{byte:02x}"));
    }
    name.encode_utf16().chain([0]).collect()
}

fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new valid handle that nothing else closes.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn set(event: &OwnedHandle) -> io::Result<()> {
    // SAFETY: the handle is open for the whole call.
    if unsafe { SetEvent(event.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[derive(Debug)]
pub(super) struct Listener {
    event: Arc<OwnedHandle>,
    closed: Arc<AtomicBool>,
}

impl Listener {
    pub(super) fn open(data: &Path) -> io::Result<Self> {
        let name = name(data);
        // SAFETY: the name is a NUL-terminated string that outlives the call; default rights.
        // The event resets itself after one wait and is not set.
        let event = owned(unsafe { CreateEventW(null(), 0, 0, name.as_ptr()) })?;
        Ok(Self {
            event: Arc::new(event),
            closed: Arc::default(),
        })
    }

    pub(super) fn run(&self, show: impl Fn() + Send + 'static) {
        let (event, closed) = (self.event.clone(), self.closed.clone());
        std::thread::spawn(move || {
            // SAFETY: this thread owns a reference to the open handle.
            while unsafe { WaitForSingleObject(event.as_raw_handle(), INFINITE) } == WAIT_OBJECT_0
                && !closed.load(Ordering::SeqCst)
            {
                show();
            }
        });
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // The event exists while the thread holds it.
        self.closed.store(true, Ordering::SeqCst);
        let _ = set(&self.event);
    }
}

pub(super) fn send(data: &Path) -> io::Result<()> {
    let name = name(data);
    // SAFETY: the name is a NUL-terminated string that outlives the call.
    let event = owned(unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr()) })?;
    // The user started this process, so it may let the other one bring its window forward.
    // SAFETY: the call takes no pointers. A refusal only leaves the window behind others.
    unsafe { AllowSetForegroundWindow(ASFW_ANY) };
    set(&event)
}
