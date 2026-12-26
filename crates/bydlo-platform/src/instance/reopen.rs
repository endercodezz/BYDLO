//! macOS does not start an application twice. A click on its icon asks the running one to
//! show its window, and winit leaves the application delegate to us.
#![allow(unsafe_code)]
use objc2::{
    DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send,
    rc::Retained,
    runtime::{NSObject, NSObjectProtocol, ProtocolObject},
};
use objc2_app_kit::{NSApplication, NSApplicationDelegate};

define_class!(
    // SAFETY: `NSObject` has no requirements for subclasses, and the type has no `Drop`.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = Box<dyn Fn()>]
    struct Delegate;

    // SAFETY: the protocol has no requirements of its own.
    unsafe impl NSObjectProtocol for Delegate {}

    // SAFETY: the method has the signature of the protocol.
    unsafe impl NSApplicationDelegate for Delegate {
        #[unsafe(method(applicationShouldHandleReopen:hasVisibleWindows:))]
        fn reopen(&self, _app: &NSApplication, _visible: bool) -> bool {
            (self.ivars())();
            true
        }
    }
);

/// Keep it while the application runs: AppKit holds only a weak reference.
#[allow(missing_debug_implementations)]
pub struct Reopen(#[allow(dead_code)] Retained<Delegate>);

impl Reopen {
    /// `None` outside the main thread. Call it after the event loop of winit exists.
    pub fn new(show: impl Fn() + 'static) -> Option<Self> {
        let main = MainThreadMarker::new()?;
        let this = Delegate::alloc(main).set_ivars(Box::new(show));
        // SAFETY: `init` of `NSObject` takes no arguments and returns the object.
        let delegate: Retained<Delegate> = unsafe { msg_send![super(this), init] };
        NSApplication::sharedApplication(main)
            .setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        Some(Self(delegate))
    }
}
