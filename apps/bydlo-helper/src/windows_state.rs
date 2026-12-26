//! Access to `helper-state`: journals, unpacked engines and, for a moment, an OpenVPN profile
//! with keys. Program Files lets every user read, so the directory needs its own list (#902).
#![allow(unsafe_code)]
use std::{io, os::windows::ffi::OsStrExt, path::Path, ptr};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
            SetNamedSecurityInfoW,
        },
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR,
    },
};

/// Full control for SYSTEM and administrators, also below. Nothing comes from Program Files.
const ACCESS: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Create the directory if necessary and close it to other users, together with everything
/// that an earlier version left there.
pub(super) fn protect(state: &Path) -> io::Result<()> {
    match std::fs::create_dir(state) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
        _ => apply(state, ACCESS),
    }
}

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the system for this process and freed once.
        unsafe { LocalFree(self.0) };
    }
}

fn apply(path: &Path, access: &str) -> io::Result<()> {
    let access: Vec<u16> = access.encode_utf16().chain([0]).collect();
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut raw: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: a NUL-terminated string and a valid out pointer. The result is freed by Descriptor.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            access.as_ptr(),
            SDDL_REVISION_1,
            &mut raw,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let descriptor = Descriptor(raw);
    let (mut present, mut defaulted, mut list) = (0, 0, ptr::null_mut());
    // SAFETY: a live descriptor and valid out pointers. The list lives inside the descriptor.
    if unsafe { GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut list, &mut defaulted) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    // A missing list would open the directory to everyone.
    if present == 0 || list.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: a NUL-terminated path and the list of the live descriptor. Owner, group and audit
    // list are not changed. The system also updates the inherited entries of existing files.
    match unsafe {
        SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            list,
            ptr::null(),
        )
    } {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
    };

    fn access(path: &Path) -> String {
        let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut raw: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: a NUL-terminated path. Only the descriptor is requested.
        let code = unsafe {
            GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut raw,
            )
        };
        assert_eq!(code, 0);
        let descriptor = Descriptor(raw);
        let (mut text, mut len) = (ptr::null_mut(), 0);
        // SAFETY: a live descriptor and valid out pointers. The text is freed below.
        unsafe {
            assert_ne!(
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    descriptor.0,
                    SDDL_REVISION_1,
                    DACL_SECURITY_INFORMATION,
                    &mut text,
                    &mut len,
                ),
                0
            );
            let result = String::from_utf16_lossy(std::slice::from_raw_parts(text, len as usize));
            LocalFree(text.cast());
            result.trim_end_matches('\0').to_owned()
        }
    }

    #[test]
    fn only_the_system_and_administrators_reach_new_and_old_files() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("helper-state");
        // A profile left by a version without the list.
        std::fs::create_dir(&state).unwrap();
        let profile = state.join("bydlo.ovpn");
        std::fs::write(&profile, "fake-key").unwrap();
        for _ in 0..2 {
            protect(&state).unwrap();
            let directory = access(&state);
            assert!(directory.starts_with("D:P"), "{directory}");
            for path in [&state, &profile] {
                let list = access(path);
                let entries: Vec<_> = list.split('(').skip(1).collect();
                assert_eq!(entries.len(), 2, "{list}");
                for entry in entries {
                    assert!(entry.starts_with("A;"), "{list}");
                    assert!(
                        entry.ends_with(";FA;;;SY)") || entry.ends_with(";FA;;;BA)"),
                        "{list}"
                    );
                }
            }
        }
        // Let a test without administrator rights remove its own directory.
        apply(&state, "D:(A;OICI;FA;;;WD)").unwrap();
    }

    #[test]
    fn a_missing_directory_is_created_closed() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("helper-state");
        protect(&state).unwrap();
        assert!(access(&state).starts_with("D:P"));
        assert!(protect(&root.path().join("a").join("b")).is_err());
        apply(&state, "D:(A;OICI;FA;;;WD)").unwrap();
    }
}
