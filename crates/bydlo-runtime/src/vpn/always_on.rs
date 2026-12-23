//! Android starts the service without a window or an index. Only a previously connected
//! device profile can be restored. Never choose the first server as a fallback.
use super::{GuardedAction, ImportedProfile, Native, Routing, Tunnel};
use crate::{
    storage::{Loaded, Store, writer_lock},
    vault::Vault,
};
use bydlo_platform::KeyStore;

pub(super) fn remember(
    store: &Store,
    keys: impl KeyStore,
    index: usize,
    profile: &ImportedProfile,
) {
    let Ok(_guard) = writer_lock(store.directory()) else {
        return;
    };
    let Ok(Loaded::Current(mut state)) = store.load_locked() else {
        return;
    };
    // Verify the complete binding, including credentials, if the list changed during consent.
    let id = state
        .profiles
        .get(index)
        .filter(|saved| {
            Vault::new(store, keys).unlock_profile(saved).as_ref().ok() == Some(profile)
        })
        .map(|saved| saved.id.clone());
    if state.settings.last_android_vpn != id {
        state.settings.last_android_vpn = id;
        let _ = store.save_locked(&state);
    }
}

pub(super) fn restore<N: Native>(
    tunnel: &Tunnel<N>,
    store: &Store,
    keys: impl KeyStore,
) -> Option<usize> {
    tunnel
        .policy
        .ensure_allowed(GuardedAction::StartEngine)
        .ok()?;
    tunnel
        .policy
        .ensure_allowed(GuardedAction::PrivilegedOperation)
        .ok()?;
    let _guard = writer_lock(store.directory()).ok()?;
    let Loaded::Current(state) = store.load_locked().ok()? else {
        return None;
    };
    let id = state.settings.last_android_vpn.as_deref()?;
    let (index, saved) = state
        .profiles
        .iter()
        .enumerate()
        .find(|(_, saved)| saved.id == id)?;
    let profile = Vault::new(store, keys).unlock_profile(saved).ok()?;
    let rules = state.settings.rules(false);
    let mut options = state.settings.android.unwrap_or_default();
    // A later local proxy session must not replace the system's VPN.
    options.proxy = false;
    tunnel
        .prepare(&profile, Routing::Custom(&rules), &options, false)
        .ok()?
        .then_some(index)
}
