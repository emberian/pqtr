//! Frames of an established connection: a length, then a sealed category
//! byte and body.
//!
//! `u32 length | ChaCha20-Poly1305(category | body)`, where the length is
//! that of the ciphertext with its tag and is authenticated with it. The
//! nonce is the number of the frame in its direction, so a frame that is
//! changed, dropped, repeated or moved ends the connection.
use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305, KeyInit};
use pqtr_core::Hash;

pub const TAG: usize = 16;
/// Bytes a frame adds to its body.
pub const OVERHEAD: usize = 4 + 1 + TAG;

fn nonce(count: u64) -> [u8; 12] {
    let mut n = [0; 12];
    n[..8].copy_from_slice(&count.to_le_bytes());
    n
}

pub struct Sealer {
    cipher: ChaCha20Poly1305,
    count: u64,
}

impl Sealer {
    pub fn new(key: &Hash) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
            count: 0,
        }
    }

    /// Append one frame. The body is shorter than 2^32 - 32 bytes.
    pub fn seal(&mut self, category: u8, body: &[u8], out: &mut Vec<u8>) {
        let len = u32::try_from(1 + body.len() + TAG).expect("a bounded body");
        let header = len.to_le_bytes();
        out.reserve(OVERHEAD + body.len());
        out.extend(header);
        let start = out.len();
        out.push(category);
        out.extend_from_slice(body);
        let tag = self
            .cipher
            .encrypt_in_place_detached(&nonce(self.count).into(), &header, &mut out[start..])
            .expect("shorter than the cipher's limit");
        out.extend(tag);
        self.count += 1;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Length,
    Forged,
}

pub struct Opener {
    cipher: ChaCha20Poly1305,
    count: u64,
    max_body: usize,
}

impl Opener {
    pub fn new(key: &Hash, max_body: usize) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
            count: 0,
            max_body,
        }
    }

    /// The first frame of the buffer: its category, body and size on the
    /// wire. None if it is not all there yet. A length out of range is an
    /// error before anything of that size is stored.
    pub fn open(&mut self, buf: &[u8]) -> Result<Option<(u8, Vec<u8>, usize)>, Error> {
        let Some((header, rest)) = buf.split_first_chunk::<4>() else {
            return Ok(None);
        };
        let len = u32::from_le_bytes(*header) as usize;
        if len < 1 + TAG || len > 1 + TAG + self.max_body {
            return Err(Error::Length);
        }
        let Some(sealed) = rest.get(..len) else {
            return Ok(None);
        };
        let (text, tag) = sealed.split_at(len - TAG);
        let mut body = text.to_vec();
        self.cipher
            .decrypt_in_place_detached(&nonce(self.count).into(), header, &mut body, tag.into())
            .map_err(|_| Error::Forged)?;
        self.count += 1;
        let category = body.remove(0);
        Ok(Some((category, body, 4 + len)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_open_once_in_order_and_unchanged() {
        let key = [7; 32];
        let (mut s, mut buf) = (Sealer::new(&key), vec![]);
        s.seal(3, b"first", &mut buf);
        let first = buf.len();
        assert_eq!(first, OVERHEAD + 5);
        s.seal(4, b"", &mut buf);
        let opener = || Opener::new(&key, 5);
        let mut o = opener();
        assert_eq!(o.open(&buf[..first - 1]), Ok(None));
        assert_eq!(o.open(&buf), Ok(Some((3, b"first".to_vec(), first))));
        assert_eq!(o.open(&buf[first..]), Ok(Some((4, vec![], OVERHEAD))));
        // Out of order, and twice.
        assert_eq!(opener().open(&buf[first..]), Err(Error::Forged));
        let mut o = opener();
        o.open(&buf).unwrap();
        assert_eq!(o.open(&buf), Err(Error::Forged));
        for i in 0..first {
            let mut bad = buf[..first].to_vec();
            bad[i] ^= 1;
            assert!(!matches!(opener().open(&bad), Ok(Some(_))), "byte {i}");
        }
        // A length beyond the limit is refused from the header alone.
        assert_eq!(opener().open(&23u32.to_le_bytes()), Err(Error::Length));
        assert_eq!(opener().open(&16u32.to_le_bytes()), Err(Error::Length));
        assert_eq!(opener().open(&22u32.to_le_bytes()), Ok(None));
    }
}
