//! JSON of values that hold secrets. A plain `Vec` leaves its old allocation behind when it
//! grows; this buffer zeroizes every allocation it abandons.
use serde::Serialize;
use std::io;
use zeroize::Zeroizing;

const INITIAL: usize = 4096;

struct Buffer(Zeroizing<Vec<u8>>);

impl io::Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let needed = self
            .0
            .len()
            .checked_add(bytes.len())
            .ok_or(io::ErrorKind::OutOfMemory)?;
        if needed > self.0.capacity() {
            let capacity = needed.max(self.0.capacity().saturating_mul(2)).max(INITIAL);
            let mut larger = Zeroizing::new(Vec::with_capacity(capacity));
            larger.extend_from_slice(&self.0);
            // The replaced buffer is zeroized as it is dropped.
            self.0 = larger;
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serialize without leaving partial copies of the output in freed memory.
pub fn to_vec(value: &impl Serialize) -> serde_json::Result<Zeroizing<Vec<u8>>> {
    let mut buffer = Buffer(Zeroizing::new(Vec::new()));
    serde_json::to_writer(&mut buffer, value)?;
    Ok(buffer.0)
}

#[cfg(test)]
mod tests {
    #[test]
    fn output_equals_serde_json_across_growth() {
        for len in [0, 1, 4095, 4096, 100_000] {
            let value = vec!["x".repeat(len), "\"quoted\"".into()];
            assert_eq!(
                *super::to_vec(&value).unwrap(),
                serde_json::to_vec(&value).unwrap()
            );
        }
    }
}
