use super::*;
use crate::{
    field::interpolate,
    ring::inner,
    wire::{compress, decompress},
};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};

const TAG: usize = 16;

// Rounded continuous normals as in the models. Pin libm so opening
// can deterministically reproduce all sender coins.
fn normals(rng: &mut impl XofReader, std: f64, out: &mut [i32]) {
    let mut uniform = || ((u64::from_le_bytes(read(rng)) >> 12) as f64 + 0.5) / (1u64 << 52) as f64;
    for pair in out.as_chunks_mut::<2>().0 {
        let radius = libm::sqrt(-2.0 * libm::log(uniform())) * std;
        let (sin, cos) = libm::sincos(std::f64::consts::TAU * uniform());
        pair[0] = (radius * cos).round_ties_even() as i32;
        pair[1] = (radius * sin).round_ties_even() as i32;
    }
}

fn words(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&w| u16::from_le_bytes(w))
        .collect()
}

impl Committee<'_> {
    fn inputs(&self) -> Vec<u16> {
        (1..=self.t).map(|i| (self.setup.n + i) as u16).collect()
    }
    fn header_len(&self) -> usize {
        self.setup.k * D * self.setup.du / 8 + self.setup.n * self.mode.width() * 4
    }

    /// The private random tape consists of kappa, then *independent*
    /// uniform masks. All t input rows are reconstructible, so the
    /// entire wrap stream can be checked, even for absent members.
    fn header(&self, id: &Hash, tape: &[u8]) -> Vec<u8> {
        let s = self.setup;
        let width = self.mode.width();
        let shares = interpolate(
            &self.inputs(),
            &words(tape),
            &(1..=s.n as u16).collect::<Vec<_>>(),
            width,
        );
        let mut rng = xof(&[b"srpw/1/coins", &self.domain, id, tape]);
        let std = 15.9 / libm::sqrt(std::f64::consts::TAU);
        let flood = std * libm::sqrt((s.n * 2 * s.k) as f64) * (2 * D) as f64;
        let mut sample = || {
            let mut v = vec![[0; D]; s.k];
            normals(&mut rng, std, v.as_flattened_mut());
            v
        };
        let r = sample();
        let e = sample();
        let q = s.ring.q;
        let c1 = s.product_plus(&r, &e, false);
        let mut raw = pack(
            c1.into_iter()
                .flatten()
                .map(|x| compress(x as i64, q, s.du)),
            s.du,
        );
        raw.reserve(s.n * width * 4);
        let bits = width * 16;
        let mut noise = [0; 128];
        for (i, share) in shares.chunks_exact(width).enumerate() {
            let dot = inner(&self.public_key(i, id), &r, bits);
            normals(&mut rng, flood, &mut noise[..bits]);
            for j in (0..bits).step_by(4) {
                let mut byte = 0;
                for h in j..j + 4 {
                    let bit = (share[h / 16] >> (h % 16)) & 1;
                    let v = dot[h] + noise[h] as i64 + (q / 2) as i64 * bit as i64;
                    byte |= (compress(v, q, 2) as u8) << (2 * (h - j));
                }
                raw.push(byte);
            }
        }
        raw
    }

    fn aad(&self, id: &Hash, header: &[u8]) -> Hash {
        read(&mut xof(&[b"srpw/1/payload", &self.domain, id, header]))
    }

    /// Fresh single-use key per ciphertext, so no nonce on the wire.
    /// Format is c1 || wraps in member order || payload || Poly1305 tag.
    pub fn encrypt(&self, id: &Hash, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut tape = vec![0; 2 * self.t * self.mode.width()];
        getrandom::fill(&mut tape).map_err(|_| Error::Entropy)?;
        self.seal(id, plaintext, &tape)
    }

    pub(super) fn seal(&self, id: &Hash, plaintext: &[u8], tape: &[u8]) -> Result<Vec<u8>, Error> {
        let mut ct = self.header(id, tape);
        let aead = ChaCha20Poly1305::new((&tape[..32]).into());
        let body = aead
            .encrypt(
                &Nonce::default(),
                Payload {
                    msg: plaintext,
                    aad: &self.aad(id, &ct),
                },
            )
            .map_err(|_| Error::Ciphertext)?;
        ct.extend(body);
        Ok(ct)
    }
}

impl Combined<'_, '_> {
    fn reconstruct(&self, header: &[u8]) -> Vec<u8> {
        let c = self.committee;
        let s = c.setup;
        let q = s.ring.q;
        let width = c.mode.width();
        let (raw, wraps) = header.split_at(s.k * D * s.du / 8);
        let c1 = vectors(unpack(raw, s.du).map(|x| decompress(x, q, s.du)), s.k);
        let mut xs = Vec::with_capacity(c.t);
        let mut shares = vec![0u16; width * c.t];
        for ((i, z), share) in self.keys.iter().zip(shares.chunks_exact_mut(width)) {
            xs.push((i + 1) as u16);
            let dot = inner(&c1, z, width * 16);
            let start = i * width * 4;
            for (h, v) in unpack(&wraps[start..start + width * 4], 2).enumerate() {
                let w = decompress(v, q, 2) as i64 - dot[h];
                share[h / 16] |= (compress(w, q, 1) as u16) << (h % 16);
            }
        }
        interpolate(&xs, &shares, &c.inputs(), width)
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    pub fn decrypt(&self, ct: &[u8]) -> Result<Vec<u8>, Error> {
        self.open(ct).map(|(_, plaintext)| plaintext)
    }

    /// The tape and the plaintext of a ciphertext that some tape re-encrypts
    /// to exactly, or `Error::Ciphertext`. The verdict is a function of the
    /// ciphertext: a consistent ciphertext is the honest encryption of its
    /// tape, which every set of t valid keys recovers, and an inconsistent
    /// one fails the comparison under every set of keys.
    pub fn open(&self, ct: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let c = self.committee;
        let len = c.header_len();
        if ct.len() < len + TAG {
            return Err(Error::Ciphertext);
        }
        let tape = self.reconstruct(&ct[..len]);
        let plaintext = c.reopen(&self.id, ct, &tape)?;
        Ok((tape, plaintext))
    }
}

impl Committee<'_> {
    /// Bytes of a tape: the 32-byte key and the mask words, 2 bytes per
    /// input of the sharing.
    pub fn tape_len(&self) -> usize {
        2 * self.t * self.mode.width()
    }

    /// What a validator checks for an opened ciphertext, with no key: the
    /// tape re-encrypts to the whole header, every member's wrap included,
    /// and opens the body.
    pub fn reopen(&self, id: &Hash, ct: &[u8], tape: &[u8]) -> Result<Vec<u8>, Error> {
        let len = self.header_len();
        if tape.len() != self.tape_len() || ct.len() < len + TAG {
            return Err(Error::Ciphertext);
        }
        let (header, body) = ct.split_at(len);
        if self.header(id, tape) != header {
            return Err(Error::Ciphertext);
        }
        let aead = ChaCha20Poly1305::new((&tape[..32]).into());
        aead.decrypt(
            &Nonce::default(),
            Payload {
                msg: body,
                aad: &self.aad(id, header),
            },
        )
        .map_err(|_| Error::Ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reauthenticated_absent_wrap() {
        let s = crate::tests::quick([1; 32], 20, crate::RANK);
        let (pairs, secrets) = crate::tests::roster(&s);
        let id = [7; 32];
        let c = s.committee(42, &pairs, 17, Mode::Ramp).unwrap();
        let rs: Vec<_> = secrets.into_iter().map(|sk| sk.release(&id)).collect();
        let key = c.combine(&id, &rs[..17]).unwrap();
        let tape = [11; 34];
        let mut header = c.header(&id, &tape);
        *header.last_mut().unwrap() ^= 2;
        assert_eq!(key.reconstruct(&header), tape);
        // A sender able to authenticate this header must still provide
        // consistent wraps for the other possible quorums.
        let aead = ChaCha20Poly1305::new((&tape[..32]).into());
        let tag = aead
            .encrypt(
                &Nonce::default(),
                Payload {
                    msg: b"",
                    aad: &c.aad(&id, &header),
                },
            )
            .unwrap();
        header.extend(tag);
        assert_eq!(key.decrypt(&header), Err(Error::Ciphertext));
    }
}
