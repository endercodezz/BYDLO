//! Trusted certificates of Android. `rustls-native-certs` does not know their directory.
use super::{Error, Result};
use rustls::pki_types::CertificateDer;
use std::{path::Path, sync::Arc};
use tokio_tungstenite::Connector;

/// The updatable store of Android 14 and newer comes first.
const STORES: [&str; 2] = [
    "/apex/com.android.conscrypt/cacerts",
    "/system/etc/security/cacerts",
];

pub(super) fn certificates() -> Result<Vec<CertificateDer<'static>>> {
    STORES
        .iter()
        .map(|dir| {
            let mut certs =
                rustls_native_certs::load_certs_from_paths(None, Some(Path::new(dir))).certs;
            // One certificate that rustls cannot read must not fail the HTTP client.
            certs.retain(|cert| rustls::RootCertStore::empty().add(cert.clone()).is_ok());
            certs
        })
        .find(|certs| !certs.is_empty())
        .ok_or(Error::Certificate)
}

pub(super) fn connector(certificates: &[CertificateDer<'static>]) -> Result<Connector> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(certificates.iter().cloned());
    // Deprecated only for having no post-quantum key exchange. reqwest and tokio-tungstenite use the
    // same provider here; aws-lc-rs would add a second native crypto library to the APK.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Tls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Connector::Rustls(Arc::new(config)))
}
