//! Input and decoder limits shared by importers and their callers.

/// Maximum file or clipboard input before format-specific checks.
pub const IMPORT_BYTES: usize = 8 * 1024 * 1024;
pub const CONFIG_BYTES: usize = 4 * 1024 * 1024;
pub const WIREGUARD_BYTES: usize = 1024 * 1024;
/// One AmneziaWG signature packet (`I1`–`I5`). Larger than any packet a network carries whole.
pub const SIGNATURE_BYTES: usize = 4096;
pub const OPENVPN_BYTES: usize = 256 * 1024;
pub const DOMAIN_LIST_BYTES: usize = 256 * 1024;
pub const QR_DIMENSION: u32 = 4096;
pub const QR_ALLOC_BYTES: u64 = 64 * 1024 * 1024;
