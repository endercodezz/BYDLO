//! BYDLO orchestration: engines and their supervisor, Mock, safety policy, storage, network client.
//!
//! The UI talks only to this crate; it never starts processes or touches the OS directly.

#[cfg(not(target_os = "android"))]
pub mod amneziawg;
#[cfg(not(target_os = "android"))]
pub mod components;
#[cfg_attr(target_os = "android", path = "engines/shared.rs")]
pub mod engines;
pub mod safety;
#[cfg(not(target_os = "android"))]
pub mod tg_ws;

pub use bydlo_core::{VERSION, color, generate::Routing, limits::IMPORT_BYTES, share};
/// Android: read `Context.getFilesDir()` and connect Android Keystore. Call in every
/// `android_main`, before [`storage::Store::local`] and [`vault::Vault::system`].
#[cfg(target_os = "android")]
pub use bydlo_platform::android::init as init_android;
pub mod desktop;
pub mod diagnostics;
#[cfg(not(target_os = "android"))]
pub mod helper_setup;
pub mod import;
pub mod latency;
#[cfg(not(target_os = "android"))]
pub mod migration;
pub mod network;
pub mod profiles;
#[cfg(not(target_os = "android"))]
pub mod recovery;
pub mod storage;
pub mod theme;
pub mod transfer;
pub mod updates;
pub mod vault;
#[cfg(any(target_os = "android", test))]
pub mod vpn;
#[cfg(not(target_os = "android"))]
pub mod zapret;
