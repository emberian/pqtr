//! Messages, and what a node writes to disk, as bytes.
//!
//! Integers are little-endian, an option is a byte 0 or 1 and then the
//! value, a list is a 32-bit count and then its parts. [decode] accepts
//! what [encode] returns and nothing else: a value has one encoding.
//! Every length is checked against the bytes that are there before
//! anything is stored, so a decoder never holds more than a constant times
//! its input.
use crate::chain::Decided;
use crate::machine::{Control, Kind, Once, Step, Timer};
use crate::msg::{Block, Commit, Extension, Handoff, Header, Msg, Proposal, Ratify, Record, Vote};
use pqtr_core::{Hash, sig::SIG_LEN};
use std::collections::BTreeSet;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecError {
    /// The input ends inside a value, or a length goes beyond it.
    Short,
    /// Bytes after the value.
    Long,
    /// A tag that is not defined, or a value in a form [encode] does not
    /// use.
    Tag,
}

/// What is left of an input.
pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(CodecError::Short)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let (head, rest) = self.0.split_first_chunk().ok_or(CodecError::Short)?;
        self.0 = rest;
        Ok(*head)
    }
}

pub trait Wire: Sized {
    /// No encoding of a value is shorter.
    const LEAST: usize;
    fn put(&self, out: &mut Vec<u8>);
    fn take(r: &mut Reader) -> Result<Self, CodecError>;
}

pub fn encode<T: Wire>(value: &T) -> Vec<u8> {
    let mut out = vec![];
    value.put(&mut out);
    out
}

pub fn decode<T: Wire>(bytes: &[u8]) -> Result<T, CodecError> {
    let mut r = Reader(bytes);
    let value = T::take(&mut r)?;
    if r.0.is_empty() {
        Ok(value)
    } else {
        Err(CodecError::Long)
    }
}

macro_rules! integers {
    ($($t:ty),*) => {$(
        impl Wire for $t {
            const LEAST: usize = size_of::<$t>();
            fn put(&self, out: &mut Vec<u8>) {
                out.extend(self.to_le_bytes());
            }
            fn take(r: &mut Reader) -> Result<Self, CodecError> {
                Ok(Self::from_le_bytes(r.array()?))
            }
        }
    )*};
}
integers!(u32, u64);

/// Fieldless enums by an explicit number.
macro_rules! numbered {
    ($t:ty { $($v:ident = $n:literal),* }) => {
        impl Wire for $t {
            const LEAST: usize = 1;
            fn put(&self, out: &mut Vec<u8>) {
                out.push(match self { $(Self::$v => $n),* });
            }
            fn take(r: &mut Reader) -> Result<Self, CodecError> {
                match r.array::<1>()?[0] {
                    $($n => Ok(Self::$v),)*
                    _ => Err(CodecError::Tag),
                }
            }
        }
    };
}
numbered!(Kind { Prevote = 0, Precommit = 1 });
numbered!(Step { Propose = 0, Prevote = 1, Precommit = 2 });
numbered!(Timer { Propose = 0, Prevote = 1, Precommit = 2, Commit = 3 });
numbered!(Once { L34 = 0, L36 = 1, L47 = 2 });

/// Structs field by field, in the order given.
macro_rules! fields {
    ($t:ident { $($f:ident: $ft:ty),* }) => {
        impl Wire for $t {
            const LEAST: usize = 0 $(+ <$ft as Wire>::LEAST)*;
            fn put(&self, out: &mut Vec<u8>) {
                $(self.$f.put(out);)*
            }
            fn take(r: &mut Reader) -> Result<Self, CodecError> {
                Ok(Self { $($f: Wire::take(r)?),* })
            }
        }
    };
}

impl Wire for bool {
    const LEAST: usize = 1;
    fn put(&self, out: &mut Vec<u8>) {
        out.push(u8::from(*self));
    }
    fn take(r: &mut Reader) -> Result<Self, CodecError> {
        match r.array::<1>()?[0] {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CodecError::Tag),
        }
    }
}

impl Wire for Hash {
    const LEAST: usize = 32;
    fn put(&self, out: &mut Vec<u8>) {
        out.extend(self);
    }
    fn take(r: &mut Reader) -> Result<Self, CodecError> {
        r.array()
    }
}

impl<T: Wire> Wire for Option<T> {
    const LEAST: usize = 1;
    fn put(&self, out: &mut Vec<u8>) {
        self.is_some().put(out);
        if let Some(x) = self {
            x.put(out);
        }
    }
    fn take(r: &mut Reader) -> Result<Self, CodecError> {
        Ok(if bool::take(r)? {
            Some(T::take(r)?)
        } else {
            None
        })
    }
}

impl<A: Wire, B: Wire> Wire for (A, B) {
    const LEAST: usize = A::LEAST + B::LEAST;
    fn put(&self, out: &mut Vec<u8>) {
        self.0.put(out);
        self.1.put(out);
    }
    fn take(r: &mut Reader) -> Result<Self, CodecError> {
        Ok((A::take(r)?, B::take(r)?))
    }
}

/// A 32-bit count that the rest of the input can hold.
fn count(r: &mut Reader, least: usize) -> Result<usize, CodecError> {
    let n = u32::take(r)? as usize;
    match n.checked_mul(least.max(1)) {
        Some(bytes) if bytes <= r.0.len() => Ok(n),
        _ => Err(CodecError::Short),
    }
}

fn put_count(n: usize, out: &mut Vec<u8>) {
    u32::try_from(n).expect("fewer than 2^32 parts").put(out);
}

impl<T: Wire> Wire for Vec<T> {
    const LEAST: usize = 4;
    fn put(&self, out: &mut Vec<u8>) {
        put_count(self.len(), out);
        self.iter().for_each(|x| x.put(out));
    }
    fn take(r: &mut Reader) -> Result<Self, CodecError> {
        let n = count(r, T::LEAST)?;
        (0..n).map(|_| T::take(r)).collect()
    }
}

/// In ascending order.
impl<T: Wire + Ord> Wire for BTreeSet<T> {
    const LEAST: usize = 4;
    fn put(&self, out: &mut Vec<u8>) {
        put_count(self.len(), out);
        self.iter().for_each(|x| x.put(out));
    }
    fn take(r: &mut Reader) -> Result<Self, CodecError> {
        let all = Vec::<T>::take(r)?;
        if !all.windows(2).all(|w| w[0] < w[1]) {
            return Err(CodecError::Tag);
        }
        Ok(all.into_iter().collect())
    }
}

impl<T: Wire> Wire for Arc<T> {
    const LEAST: usize = T::LEAST;
    fn put(&self, out: &mut Vec<u8>) {
        (**self).put(out);
    }
    fn take(r: &mut Reader) -> Result<Self, CodecError> {
        T::take(r).map(Arc::new)
    }
}

fn put_bytes(b: &[u8], out: &mut Vec<u8>) {
    put_count(b.len(), out);
    out.extend(b);
}

fn take_bytes(r: &mut Reader) -> Result<Vec<u8>, CodecError> {
    let n = count(r, 1)?;
    r.bytes(n).map(<[u8]>::to_vec)
}

// All signatures have one length. One of another length verifies nowhere,
// and neither do the zeros that stand for it here.
fn put_sig(sig: &[u8], out: &mut Vec<u8>) {
    match <&[u8; SIG_LEN]>::try_from(sig) {
        Ok(s) => out.extend(s),
        Err(_) => out.resize(out.len() + SIG_LEN, 0),
    }
}

impl Wire for Extension {
    const LEAST: usize = 1 + 4;
    fn put(&self, out: &mut Vec<u8>) {
        self.root.put(out);
        put_bytes(&self.data, out);
    }
    fn take(r: &mut Reader) -> Result<Self, CodecError> {
        Ok(Self {
            root: Wire::take(r)?,
            data: take_bytes(r)?,
        })
    }
}

impl Wire for Vote {
    const LEAST: usize = 1 + 32 + 8 + 8 + 4 + 1 + 4 + Extension::LEAST + SIG_LEN;
    fn put(&self, out: &mut Vec<u8>) {
        self.kind.put(out);
        self.instance.put(out);
        self.epoch.put(out);
        self.height.put(out);
        self.round.put(out);
        self.value.put(out);
        self.seat.put(out);
        self.ext.put(out);
        put_sig(&self.sig, out);
    }
    fn take(r: &mut Reader) -> Result<Self, CodecError> {
        Ok(Self {
            kind: Wire::take(r)?,
            instance: Wire::take(r)?,
            epoch: Wire::take(r)?,
            height: Wire::take(r)?,
            round: Wire::take(r)?,
            value: Wire::take(r)?,
            seat: Wire::take(r)?,
            ext: Wire::take(r)?,
            sig: r.bytes(SIG_LEN)?.into(),
        })
    }
}

impl Wire for Ratify {
    const LEAST: usize = 32 + 8 + 8 + 32 + 32 + 4 + Extension::LEAST + SIG_LEN;
    fn put(&self, out: &mut Vec<u8>) {
        self.instance.put(out);
        self.epoch.put(out);
        self.height.put(out);
        self.closing.put(out);
        self.digest.put(out);
        self.seat.put(out);
        self.ext.put(out);
        put_sig(&self.sig, out);
    }
    fn take(r: &mut Reader) -> Result<Self, CodecError> {
        Ok(Self {
            instance: Wire::take(r)?,
            epoch: Wire::take(r)?,
            height: Wire::take(r)?,
            closing: Wire::take(r)?,
            digest: Wire::take(r)?,
            seat: Wire::take(r)?,
            ext: Wire::take(r)?,
            sig: r.bytes(SIG_LEN)?.into(),
        })
    }
}

fields!(Handoff {
    epoch: u64,
    roster: Hash
});
fields!(Record { votes: Vec<Vote>, ratifies: Vec<Ratify> });
fields!(Header {
    instance: Hash,
    epoch: u64,
    height: u64,
    parent: Hash,
    maker: u32,
    round: u32
});
fields!(Commit { round: u32, votes: Vec<Vote> });
fields!(Decided { block: Arc<Block>, commit: Commit });
fields!(Control {
    started: bool,
    round: u32,
    step: Step,
    locked: Option<(u32, Hash)>,
    valid: Option<(u32, Hash)>,
    timers: BTreeSet<(Timer, u32)>,
    once: BTreeSet<(Once, u32)>,
    decision: Option<(u32, Hash)>
});

/// The hashes are not sent: the receiver computes them.
impl Wire for Block {
    const LEAST: usize = Header::LEAST + 4 + Record::LEAST + 1;
    fn put(&self, out: &mut Vec<u8>) {
        self.header().put(out);
        put_count(self.items().len(), out);
        self.items().iter().for_each(|i| put_bytes(i, out));
        self.record().put(out);
        self.handoff().cloned().put(out);
    }
    fn take(r: &mut Reader) -> Result<Self, CodecError> {
        let header = Wire::take(r)?;
        let n = count(r, 4)?;
        let items = (0..n).map(|_| take_bytes(r)).collect::<Result<_, _>>()?;
        let (record, handoff) = (Wire::take(r)?, Wire::take(r)?);
        Self::new(header, items, record, handoff).ok_or(CodecError::Tag)
    }
}

impl Wire for Proposal {
    const LEAST: usize = 4 + Block::LEAST + 1 + 4 + 4 + SIG_LEN;
    fn put(&self, out: &mut Vec<u8>) {
        self.round.put(out);
        self.block.put(out);
        self.valid_round.put(out);
        self.seat.put(out);
        self.polka.put(out);
        put_sig(&self.sig, out);
    }
    fn take(r: &mut Reader) -> Result<Self, CodecError> {
        Ok(Self {
            round: Wire::take(r)?,
            block: Wire::take(r)?,
            valid_round: Wire::take(r)?,
            seat: Wire::take(r)?,
            polka: Wire::take(r)?,
            sig: r.bytes(SIG_LEN)?.to_vec(),
        })
    }
}

impl Wire for Msg {
    const LEAST: usize = 1 + 4 + 4;
    fn put(&self, out: &mut Vec<u8>) {
        match self {
            Self::Proposal(p) => {
                out.push(0);
                p.put(out);
            }
            Self::Vote(v) => {
                out.push(1);
                v.put(out);
            }
            Self::Ratify(r) => {
                out.push(2);
                r.put(out);
            }
            Self::Commit { block, commit } => {
                out.push(3);
                block.put(out);
                commit.put(out);
            }
            Self::App { from, bytes } => {
                out.push(4);
                from.put(out);
                put_bytes(bytes, out);
            }
        }
    }
    fn take(r: &mut Reader) -> Result<Self, CodecError> {
        Ok(match r.array::<1>()?[0] {
            0 => Self::Proposal(Wire::take(r)?),
            1 => Self::Vote(Wire::take(r)?),
            2 => Self::Ratify(Wire::take(r)?),
            3 => Self::Commit {
                block: Wire::take(r)?,
                commit: Wire::take(r)?,
            },
            4 => Self::App {
                from: Wire::take(r)?,
                bytes: take_bytes(r)?,
            },
            _ => return Err(CodecError::Tag),
        })
    }
}
