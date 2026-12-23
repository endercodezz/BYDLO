//! Files, images and text through the Android activity (ADR-0012, ADR-0014). It opens the
//! system file picker, the save dialog and the share sheet and reads the clipboard; content
//! the user sends to BYDLO from other apps arrives the same way. Results wait in the activity
//! until `take` reads them, so Java never calls into Rust.

/// What the user picks, and the type of the content that arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Links, subscriptions or a tunnel configuration. Other apps may also send `.bydlo` here.
    Config = 0,
    Image = 1,
    Transfer = 2,
    Theme = 3,
}

/// Content of a file or the clipboard.
#[derive(PartialEq, Eq)]
pub struct Opened {
    pub kind: Kind,
    /// Sent by another app, so the user must confirm the import.
    pub shared: bool,
    /// File name, if the provider gave one.
    pub name: Option<String>,
    /// At most `IMPORT_BYTES` + 1.
    pub bytes: Vec<u8>,
}
// The content may hold credentials.
impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened")
            .field("kind", &self.kind)
            .field("shared", &self.shared)
            .finish_non_exhaustive()
    }
}

/// Result of a request to the activity, or content from another app.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Opened(Opened),
    /// The file could not be read.
    ReadFailed,
    Saved,
    SaveFailed,
    /// The user closed the picker or the save dialog.
    Cancelled,
}

/// Decode the activity's reply: one tag byte. [`Event::Opened`] adds the kind, the shared flag,
/// the file name with a NUL byte, and the content.
pub fn decode(reply: &[u8]) -> Option<Event> {
    let (&tag, rest) = reply.split_first()?;
    match tag {
        1 => {
            let (&[kind, shared], rest) = rest.split_first_chunk()?;
            let end = rest.iter().position(|&b| b == 0)?;
            let name = String::from_utf8_lossy(&rest[..end]).into_owned();
            Some(Event::Opened(Opened {
                kind: match kind {
                    0 => Kind::Config,
                    1 => Kind::Image,
                    2 => Kind::Transfer,
                    3 => Kind::Theme,
                    _ => return None,
                },
                shared: shared != 0,
                name: (!name.is_empty()).then_some(name),
                bytes: rest[end + 1..].to_vec(),
            }))
        }
        2 => Some(Event::Saved),
        3 => Some(Event::SaveFailed),
        4 => Some(Event::ReadFailed),
        5 => Some(Event::Cancelled),
        _ => None,
    }
}

#[cfg(target_os = "android")]
pub use bridge::{copy, open, paste, save, save_theme, share, take};

#[cfg(target_os = "android")]
mod bridge {
    use super::{Event, Kind, decode};
    use crate::KeyringUnavailable as Unavailable;
    use jni::jni_str;

    /// Show the system file picker. The result arrives through [`take`].
    pub fn open(kind: Kind) -> Result<(), Unavailable> {
        crate::android::call(jni_str!("openDocument"), &[kind as u8]).map(drop)
    }
    /// Read the text in the clipboard. The result arrives through [`take`].
    pub fn paste() -> Result<(), Unavailable> {
        crate::android::call(jni_str!("readClipboard"), &[]).map(drop)
    }
    /// Put an access key in the clipboard, hidden from its preview.
    pub fn copy(text: &[u8]) -> Result<(), Unavailable> {
        crate::android::call(jni_str!("writeClipboard"), text).map(drop)
    }
    /// Ask where to save `bytes` as `profiles.bydlo`. The result arrives through [`take`].
    pub fn save(bytes: &[u8]) -> Result<(), Unavailable> {
        crate::android::call(jni_str!("saveTransfer"), bytes).map(drop)
    }
    pub fn save_theme(bytes: &[u8]) -> Result<(), Unavailable> {
        crate::android::call(jni_str!("saveTheme"), bytes).map(drop)
    }
    /// Offer `bytes` as `profiles.bydlo` to other apps through the share sheet.
    pub fn share(bytes: &[u8]) -> Result<(), Unavailable> {
        crate::android::call(jni_str!("shareTransfer"), bytes).map(drop)
    }
    /// The next pending result, if any.
    pub fn take() -> Option<Event> {
        decode(&crate::android::call(jni_str!("takeTransfer"), &[]).ok()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_decode_to_events() {
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[0]), None);
        assert_eq!(decode(&[9, 1]), None);
        let opened = |kind, shared, name: Option<&str>, bytes: &[u8]| {
            Some(Event::Opened(Opened {
                kind,
                shared,
                name: name.map(Into::into),
                bytes: bytes.to_vec(),
            }))
        };
        let file = [&[1, 0, 1], "дом.conf".as_bytes(), &[0, 7, 0]].concat();
        assert_eq!(
            decode(&file),
            opened(Kind::Config, true, Some("дом.conf"), &[7, 0])
        );
        assert_eq!(decode(&[1, 1, 0, 0]), opened(Kind::Image, false, None, &[]));
        assert_eq!(
            decode(&[1, 2, 0, 0, 9]),
            opened(Kind::Transfer, false, None, &[9])
        );
        assert_eq!(decode(&[1, 3, 0, 0]), opened(Kind::Theme, false, None, &[]));
        for damaged in [&[1][..], &[1, 0], &[1, 0, 0], &[1, 0, 0, 65], &[1, 4, 0, 0]] {
            assert_eq!(decode(damaged), None);
        }
        assert_eq!(decode(&[2]), Some(Event::Saved));
        assert_eq!(decode(&[3]), Some(Event::SaveFailed));
        assert_eq!(decode(&[4]), Some(Event::ReadFailed));
        assert_eq!(decode(&[5]), Some(Event::Cancelled));
    }
}
