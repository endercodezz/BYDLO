//! JNI bridge to the activity: `getFilesDir()`, the Android Keystore wrap and unwrap methods
//! of `org.bydlo.preview.MainActivity`, document requests and the VPN request.
use super::{WRAPPED_KEY, Wrap, WrappedKey};
use crate::{KeyStore, KeyringUnavailable};
use android_activity::AndroidApp;
use jni::{
    Env, JavaVM, jni_sig, jni_str,
    objects::{JByteArray, JObject, JString, JValue},
    refs::Global,
    strings::JNIStr,
};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
};
use zeroize::Zeroizing;

struct Context {
    files: PathBuf,
    vm: JavaVM,
    activity: Global<JObject<'static>>,
}

// Android may destroy the activity and create a new one in the same process.
static CONTEXT: Mutex<Option<Arc<Context>>> = Mutex::new(None);

struct Window(Arc<Context>);

impl Drop for Window {
    fn drop(&mut self) {
        let mut current = CONTEXT.lock().unwrap_or_else(PoisonError::into_inner);
        // An older activity may finish after its replacement has registered.
        if current
            .as_ref()
            .is_some_and(|ctx| Arc::ptr_eq(ctx, &self.0))
        {
            *current = None;
        }
    }
}

fn context() -> Result<Arc<Context>, KeyringUnavailable> {
    CONTEXT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .ok_or(KeyringUnavailable)
}

/// Reads the files directory and keeps a reference to the activity. Call from every
/// `android_main` before the runtime opens its store: the new activity replaces the old one.
/// `ndk-context` cannot be used here because it holds the `Application` object.
/// Keep the returned guard until the window has finished saving its state.
pub fn init(app: &AndroidApp) -> Result<impl Drop + use<>, KeyringUnavailable> {
    if app.vm_as_ptr().is_null() || app.activity_as_ptr().is_null() {
        return Err(KeyringUnavailable);
    }
    // SAFETY: the pointer is the JavaVM of this process and stays valid until it ends.
    #[allow(unsafe_code)]
    let vm = unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) };
    let (files, activity) = vm
        .attach_current_thread(|env| -> jni::errors::Result<_> {
            // SAFETY: a global reference owned by `app`, which outlives this call. `JObject`
            // does not delete it; a new global reference is kept below.
            #[allow(unsafe_code)]
            let activity = unsafe { JObject::from_raw(env, app.activity_as_ptr().cast()) };
            let files = env
                .call_method(
                    &activity,
                    jni_str!("getFilesDir"),
                    jni_sig!("()Ljava/io/File;"),
                    &[],
                )?
                .l()?;
            let path = env
                .call_method(
                    &files,
                    jni_str!("getAbsolutePath"),
                    jni_sig!("()Ljava/lang/String;"),
                    &[],
                )?
                .l()?;
            let path = env.cast_local::<JString>(path)?.try_to_string(env)?;
            Ok((PathBuf::from(path), env.new_global_ref(&activity)?))
        })
        .map_err(|_| KeyringUnavailable)?;
    let context = Arc::new(Context {
        files,
        vm,
        activity,
    });
    *CONTEXT.lock().unwrap_or_else(PoisonError::into_inner) = Some(context.clone());
    Ok(Window(context))
}

/// A system-started service can precede NativeActivity. Keep its JNI reference scoped
/// to the vault read, without replacing the activity used for document and UI requests.
pub fn service_storage(
    env: &mut Env,
    service: &JObject<'_>,
) -> jni::errors::Result<Option<(PathBuf, impl KeyStore + use<>)>> {
    let files = env
        .call_method(
            service,
            jni_str!("getFilesDir"),
            jni_sig!("()Ljava/io/File;"),
            &[],
        )?
        .l()?;
    let path = env
        .call_method(
            &files,
            jni_str!("getAbsolutePath"),
            jni_sig!("()Ljava/lang/String;"),
            &[],
        )?
        .l()?;
    let files = PathBuf::from(env.cast_local::<JString>(path)?.try_to_string(env)?);
    let Some(directory) = super::resolve_data(std::env::var_os("BYDLO_DATA_DIR"), Some(&files))
    else {
        return Ok(None);
    };
    let wrapped = files.join(WRAPPED_KEY);
    let context = Arc::new(Context {
        files,
        vm: env.get_java_vm()?,
        activity: env.new_global_ref(service)?,
    });
    Ok(Some((directory, WrappedKey::new(wrapped, context))))
}

pub fn vpn_settings() -> Result<(), KeyringUnavailable> {
    call(jni_str!("openVpnSettings"), &[]).map(drop)
}

/// Ask the activity for the VPN consent and then start `TunnelService`.
pub fn request_vpn() -> Result<(), KeyringUnavailable> {
    call(jni_str!("connectVpn"), &[]).map(drop)
}

/// Those of the packages (one per line) that Android does not show to this app.
pub fn missing_packages(names: &str) -> Result<Vec<u8>, KeyringUnavailable> {
    call(jni_str!("missingPackages"), names.as_bytes())
}

/// Start `LocalProxyService`. A local proxy needs no VPN consent.
pub fn request_local_proxy() -> Result<(), KeyringUnavailable> {
    call(jni_str!("startLocalProxy"), &[]).map(drop)
}

/// Start `ProxyService`. TgWsProxy needs no VPN consent.
pub fn start_proxy() -> Result<(), KeyringUnavailable> {
    call(jni_str!("startProxy"), &[]).map(drop)
}

/// Call a `byte[] name(byte[])` method of the activity.
pub(crate) fn call(method: &JNIStr, input: &[u8]) -> Result<Vec<u8>, KeyringUnavailable> {
    context()?.call(method, input)
}

pub(crate) fn files_directory() -> Option<PathBuf> {
    context().ok().map(|context| context.files.clone())
}

impl Context {
    fn call(&self, method: &JNIStr, input: &[u8]) -> Result<Vec<u8>, KeyringUnavailable> {
        self.vm
            .attach_current_thread(|env: &mut Env| -> jni::errors::Result<Vec<u8>> {
                let input = env.byte_array_from_slice(input)?;
                let output = env
                    .call_method(
                        self.activity.as_obj(),
                        method,
                        jni_sig!("([B)[B"),
                        &[JValue::Object(&input)],
                    )?
                    .l()?;
                let output = env.cast_local::<JByteArray>(output)?;
                let bytes = env.convert_byte_array(&output);
                // Either array may hold the plain key: clear both before the JVM frees them.
                for array in [&input, &output] {
                    let zeros = vec![0; array.len(env)?];
                    array.set_region(env, 0, &zeros)?;
                }
                bytes
            })
            // A Java exception (locked or invalidated key) is caught by the JNI layer.
            .map_err(|_| KeyringUnavailable)
    }
}

impl Wrap for Arc<Context> {
    fn wrap(&self, key: &[u8]) -> Result<Vec<u8>, KeyringUnavailable> {
        self.call(jni_str!("wrapVaultKey"), key)
    }
    fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyringUnavailable> {
        self.call(jni_str!("unwrapVaultKey"), wrapped)
            .map(Zeroizing::new)
    }
}

/// The secret store key in Android Keystore. Unavailable until [`init`] succeeded.
#[derive(Debug)]
pub struct OsKeyring;

impl OsKeyring {
    fn store() -> Result<WrappedKey<Arc<Context>>, KeyringUnavailable> {
        let context = context()?;
        Ok(WrappedKey::new(context.files.join(WRAPPED_KEY), context))
    }
}

impl KeyStore for OsKeyring {
    fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
        Self::store()?.load()
    }
    fn save(&self, key: &[u8]) -> Result<(), KeyringUnavailable> {
        Self::store()?.save(key)
    }
}
