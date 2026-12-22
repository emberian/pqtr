//! Byte encodings of every protocol message and of the records a validator keeps on stable
//! storage ([`crate::store`]).
//!
//! The encoding is the one a node puts on the wire and on disk. It is strict: every length is
//! checked against the bytes that remain before anything is allocated, every field element must
//! be below `q`, packed values must have zero padding, tags must be known, and [`decode`]
//! refuses trailing bytes. A decoded message is then judged by the protocol as any other: the
//! codec checks the shape, never a signature or a share.
//!
//! What both ends already know is not sent. Ring elements are `d` coefficients packed at
//! `ceil(log2 q)` bits with no length; the consensus domain of a vote or proposal comes from
//! [`Ctx::domain`] (the signature covers it, so a message of another chain does not verify);
//! the height of a proposed block is the proposal's.

use crate::chain::{Genesis, Pool, Tx};
use crate::consensus::{
    Block, ConsensusRecord, DecisionCert, Proposal, Vote, VoteKind, consensus_domain,
};
use crate::dealing::{Answer, Complaint, ComplaintKind, DealHeader, DealingEvidence, Envelope};
use crate::ibe::MasterPubKey;
use crate::msg::{Roster, Signed};
use crate::pack::{pack_bits, unpack_bits};
use crate::params::Setup;
use crate::release::{
    EchoMsg, OffPolynomial, PoolRecord, PoolShare, PoolState, PostedKey, PreMsg, RelMsg, VkMsg,
    WCert,
};
use crate::ring::Poly;
use crate::v3s::{BlockProof, SessionId, SessionKind, V3sProof};
use crate::validator::{
    DealtCopy, Evidence, Extension, KeyRecord, NetMsg, PartialRecord, SyncReply, VoteMsg,
};
use pqtr_core::merkle::Path as MerklePath;
use pqtr_core::{Hash, sig};
use std::collections::BTreeMap;
use std::sync::Arc;

/// What a reader needs besides the bytes: the setup (ring degree, modulus, `n`) and the
/// consensus domain.
#[derive(Clone, Copy, Debug)]
pub struct Ctx {
    pub setup: Setup,
    pub domain: Hash,
}

impl Ctx {
    pub fn new(setup: &Setup, roster: &Roster) -> Self {
        Self {
            setup: *setup,
            domain: consensus_domain(setup, roster),
        }
    }

    fn q(&self) -> u64 {
        self.setup.params.q
    }

    fn q_bits(&self) -> u32 {
        self.setup.params.q_bits
    }

    fn d(&self) -> usize {
        self.setup.params.d
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The bytes end inside a value.
    Truncated,
    /// Bytes are left after the value.
    Trailing,
    /// A field element at or above `q`, padding bits that are not zero, an index at or above
    /// `n`, or a value outside its type.
    Range,
    /// An unknown tag.
    Tag,
}

pub struct Writer<'a> {
    pub buf: Vec<u8>,
    ctx: &'a Ctx,
}

impl Writer<'_> {
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn hash(&mut self, h: &Hash) {
        self.buf.extend_from_slice(h);
    }

    /// A validator index.
    pub fn index(&mut self, i: usize) {
        self.u32(i as u32);
    }

    /// Bytes with a 32-bit length.
    pub fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.buf.extend_from_slice(b);
    }

    /// An identity: at most 65,535 bytes, with a 16-bit length.
    pub fn id(&mut self, id: &[u8]) {
        assert!(id.len() <= u16::MAX as usize, "identity too long");
        self.u16(id.len() as u16);
        self.buf.extend_from_slice(id);
    }

    /// Field elements with a 32-bit count, packed at `ceil(log2 q)` bits.
    pub fn elems(&mut self, v: &[u64]) {
        self.u32(v.len() as u32);
        pack_bits(v, self.ctx.q_bits(), &mut self.buf);
    }

    /// A ring element: exactly `d` field elements, packed, no count.
    pub fn poly(&mut self, p: &Poly) {
        assert_eq!(p.0.len(), self.ctx.d(), "a ring element has d coefficients");
        pack_bits(&p.0, self.ctx.q_bits(), &mut self.buf);
    }

    pub fn put<T: Wire>(&mut self, v: &T) {
        v.put(self);
    }

    /// A sequence with a 32-bit count.
    pub fn seq<T: Wire>(&mut self, v: &[T]) {
        self.u32(v.len() as u32);
        for x in v {
            x.put(self);
        }
    }

    pub fn indices(&mut self, v: &[usize]) {
        self.u32(v.len() as u32);
        for &i in v {
            self.index(i);
        }
    }
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    pub ctx: &'a Ctx,
}

impl<'a> Reader<'a> {
    pub fn new(ctx: &'a Ctx, buf: &'a [u8]) -> Self {
        Self { buf, pos: 0, ctx }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn take(&mut self, k: usize) -> Result<&'a [u8], DecodeError> {
        if self.remaining() < k {
            return Err(DecodeError::Truncated);
        }
        let s = &self.buf[self.pos..self.pos + k];
        self.pos += k;
        Ok(s)
    }

    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub fn hash(&mut self) -> Result<Hash, DecodeError> {
        Ok(self.take(32)?.try_into().unwrap())
    }

    pub fn bool(&mut self) -> Result<bool, DecodeError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DecodeError::Range),
        }
    }

    /// A validator index, below `n`.
    pub fn index(&mut self) -> Result<usize, DecodeError> {
        let i = self.u32()? as usize;
        if i >= self.ctx.setup.n {
            return Err(DecodeError::Range);
        }
        Ok(i)
    }

    pub fn bytes(&mut self) -> Result<Vec<u8>, DecodeError> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    pub fn id(&mut self) -> Result<Vec<u8>, DecodeError> {
        let len = self.u16()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn packed(&mut self, count: usize) -> Result<Vec<u64>, DecodeError> {
        let bits = self.ctx.q_bits();
        let len = count
            .checked_mul(bits as usize)
            .ok_or(DecodeError::Range)?
            .div_ceil(8);
        let bytes = self.take(len)?;
        unpack_bits(bytes, count, bits, self.ctx.q()).ok_or(DecodeError::Range)
    }

    pub fn elems(&mut self) -> Result<Vec<u64>, DecodeError> {
        let count = self.u32()? as usize;
        self.packed(count)
    }

    pub fn poly(&mut self) -> Result<Poly, DecodeError> {
        Ok(Poly(self.packed(self.ctx.d())?))
    }

    pub fn get<T: Wire>(&mut self) -> Result<T, DecodeError> {
        T::get(self)
    }

    /// A count of elements that take at least one byte each: never more than the bytes left,
    /// so a forged count cannot make the reader allocate.
    fn count(&mut self) -> Result<usize, DecodeError> {
        let c = self.u32()? as usize;
        if c > self.remaining() {
            return Err(DecodeError::Truncated);
        }
        Ok(c)
    }

    pub fn seq<T: Wire>(&mut self) -> Result<Vec<T>, DecodeError> {
        let c = self.count()?;
        (0..c).map(|_| T::get(self)).collect()
    }

    pub fn indices(&mut self) -> Result<Vec<usize>, DecodeError> {
        let c = self.count()?;
        (0..c).map(|_| self.index()).collect()
    }
}

/// A value with a byte encoding.
pub trait Wire: Sized {
    fn put(&self, w: &mut Writer);
    fn get(r: &mut Reader) -> Result<Self, DecodeError>;
}

pub fn encode<T: Wire>(ctx: &Ctx, v: &T) -> Vec<u8> {
    let mut w = Writer {
        buf: Vec::new(),
        ctx,
    };
    v.put(&mut w);
    w.buf
}

/// Decode one value that takes up all of `bytes`.
pub fn decode<T: Wire>(ctx: &Ctx, bytes: &[u8]) -> Result<T, DecodeError> {
    let mut r = Reader::new(ctx, bytes);
    let v = T::get(&mut r)?;
    if r.remaining() != 0 {
        return Err(DecodeError::Trailing);
    }
    Ok(v)
}

impl<T: Wire> Wire for Arc<T> {
    fn put(&self, w: &mut Writer) {
        (**self).put(w);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Arc::new(T::get(r)?))
    }
}

impl<T: Wire> Wire for Option<T> {
    fn put(&self, w: &mut Writer) {
        match self {
            None => w.u8(0),
            Some(v) => {
                w.u8(1);
                v.put(w);
            }
        }
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(if r.bool()? { Some(T::get(r)?) } else { None })
    }
}

/// A signed message: the body, the signer and the ML-DSA-65 signature (no length: it has
/// [`sig::SIG_LEN`] bytes).
impl<T: Wire> Wire for Signed<T> {
    fn put(&self, w: &mut Writer) {
        self.body.put(w);
        w.index(self.signer);
        assert_eq!(self.sig.len(), sig::SIG_LEN, "an ML-DSA-65 signature");
        w.buf.extend_from_slice(&self.sig);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        let body = T::get(r)?;
        let signer = r.index()?;
        let sig = r.take(sig::SIG_LEN)?.to_vec();
        Ok(Signed::from_parts(body, signer, sig))
    }
}

impl Wire for SessionId {
    fn put(&self, w: &mut Writer) {
        w.u8(match self.kind {
            SessionKind::Dkg => 0,
            SessionKind::Prep => 1,
        });
        w.u64(self.chain);
        w.u64(self.epoch);
        w.u64(self.pool);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        let kind = match r.u8()? {
            0 => SessionKind::Dkg,
            1 => SessionKind::Prep,
            _ => return Err(DecodeError::Tag),
        };
        Ok(Self {
            kind,
            chain: r.u64()?,
            epoch: r.u64()?,
            pool: r.u64()?,
        })
    }
}

impl Wire for MerklePath {
    fn put(&self, w: &mut Writer) {
        w.u32(self.index);
        assert!(self.siblings.len() <= u8::MAX as usize);
        w.u8(self.siblings.len() as u8);
        for s in &self.siblings {
            w.hash(s);
        }
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        let index = r.u32()?;
        let k = r.u8()? as usize;
        let siblings = (0..k).map(|_| r.hash()).collect::<Result<_, _>>()?;
        Ok(Self { index, siblings })
    }
}

impl Wire for BlockProof {
    fn put(&self, w: &mut Writer) {
        w.elems(&self.v0);
        w.elems(&self.u);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            v0: r.elems()?,
            u: r.elems()?,
        })
    }
}

impl Wire for V3sProof {
    fn put(&self, w: &mut Writer) {
        w.hash(&self.root);
        w.elems(&self.g);
        w.seq(&self.blocks);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            root: r.hash()?,
            g: r.elems()?,
            blocks: r.seq()?,
        })
    }
}

impl Wire for DealHeader {
    fn put(&self, w: &mut Writer) {
        self.session.put(w);
        w.index(self.dealer);
        self.proof.put(w);
        w.hash(&self.env_root);
        w.seq(&self.key_commits);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            session: r.get()?,
            dealer: r.index()?,
            proof: r.get()?,
            env_root: r.hash()?,
            key_commits: r.seq()?,
        })
    }
}

impl Wire for Envelope {
    fn put(&self, w: &mut Writer) {
        self.session.put(w);
        w.index(self.dealer);
        w.index(self.recipient);
        w.bytes(&self.ct);
        self.env_path.put(w);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            session: r.get()?,
            dealer: r.index()?,
            recipient: r.index()?,
            ct: Arc::new(r.bytes()?),
            env_path: r.get()?,
        })
    }
}

impl Wire for Complaint {
    fn put(&self, w: &mut Writer) {
        self.session.put(w);
        w.index(self.complainer);
        w.index(self.dealer);
        match &self.kind {
            ComplaintKind::Missing => w.u8(0),
            ComplaintKind::Open { ct, env_path, key } => {
                w.u8(1);
                w.bytes(ct);
                env_path.put(w);
                w.hash(key);
            }
            ComplaintKind::KeyMismatch => w.u8(2),
        }
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        let session = r.get()?;
        let complainer = r.index()?;
        let dealer = r.index()?;
        let kind = match r.u8()? {
            0 => ComplaintKind::Missing,
            1 => ComplaintKind::Open {
                ct: Arc::new(r.bytes()?),
                env_path: r.get()?,
                key: r.hash()?,
            },
            2 => ComplaintKind::KeyMismatch,
            _ => return Err(DecodeError::Tag),
        };
        Ok(Self {
            session,
            complainer,
            dealer,
            kind,
        })
    }
}

impl Wire for Answer {
    fn put(&self, w: &mut Writer) {
        self.envelope.put(w);
        self.key.put(w);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            envelope: r.get()?,
            key: r.get()?,
        })
    }
}

impl Wire for PostedKey {
    fn put(&self, w: &mut Writer) {
        w.u64(self.height);
        w.id(&self.id);
        w.bytes(&self.bytes);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            height: r.u64()?,
            id: r.id()?,
            bytes: r.bytes()?,
        })
    }
}

impl Wire for Tx {
    fn put(&self, w: &mut Writer) {
        match self {
            Tx::Header(m) => {
                w.u8(0);
                m.put(w);
            }
            Tx::Complaint(m) => {
                w.u8(1);
                m.put(w);
            }
            Tx::Answer(m) => {
                w.u8(2);
                m.put(w);
            }
            Tx::Done(k) => {
                w.u8(3);
                k.put(w);
            }
        }
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(match r.u8()? {
            0 => Tx::Header(r.get()?),
            1 => Tx::Complaint(r.get()?),
            2 => Tx::Answer(r.get()?),
            3 => Tx::Done(r.get()?),
            _ => return Err(DecodeError::Tag),
        })
    }
}

/// A block without its height, which the enclosing message gives.
fn put_block_body(w: &mut Writer, b: &Block) {
    w.bytes(&b.payload);
    w.seq(&b.txs);
}

fn get_block_body(r: &mut Reader, height: u64) -> Result<Block, DecodeError> {
    let payload = r.bytes()?;
    let txs = r.seq()?;
    Ok(Block::with_txs(height, payload, txs))
}

impl Wire for Block {
    fn put(&self, w: &mut Writer) {
        w.u64(self.height);
        put_block_body(w, self);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        let height = r.u64()?;
        get_block_body(r, height)
    }
}

impl Wire for Vote {
    fn put(&self, w: &mut Writer) {
        w.u8(match self.kind {
            VoteKind::Prevote => 0,
            VoteKind::Precommit => 1,
        });
        w.u64(self.height);
        w.u32(self.round);
        match &self.block_id {
            None => w.u8(0),
            Some(id) => {
                w.u8(1);
                w.hash(id);
            }
        }
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        let kind = match r.u8()? {
            0 => VoteKind::Prevote,
            1 => VoteKind::Precommit,
            _ => return Err(DecodeError::Tag),
        };
        let height = r.u64()?;
        let round = r.u32()?;
        let block_id = if r.bool()? { Some(r.hash()?) } else { None };
        Ok(Self {
            domain: r.ctx.domain,
            kind,
            height,
            round,
            block_id,
        })
    }
}

impl Wire for Proposal {
    fn put(&self, w: &mut Writer) {
        w.u64(self.height);
        w.u32(self.round);
        w.u32(self.valid_round as u32);
        // A proposal whose block names another height is not representable; the receiver
        // rejects such a proposal anyway.
        put_block_body(w, &self.block);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        let height = r.u64()?;
        let round = r.u32()?;
        let valid_round = r.u32()? as i32;
        let block = Arc::new(get_block_body(r, height)?);
        Ok(Self {
            domain: r.ctx.domain,
            height,
            round,
            block,
            valid_round,
        })
    }
}

impl Wire for DecisionCert {
    fn put(&self, w: &mut Writer) {
        w.u64(self.height);
        w.u32(self.round);
        put_block_body(w, &self.block);
        w.seq(&self.precommits);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        let height = r.u64()?;
        let round = r.u32()?;
        let block = Arc::new(get_block_body(r, height)?);
        Ok(Self {
            height,
            round,
            block,
            precommits: r.seq()?,
        })
    }
}

impl Wire for PreMsg {
    fn put(&self, w: &mut Writer) {
        w.u64(self.height);
        w.u64(self.pool);
        w.id(&self.id);
        w.hash(&self.dc_digest);
        w.hash(&self.pool_rec);
        w.poly(&self.omega);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            height: r.u64()?,
            pool: r.u64()?,
            id: r.id()?,
            dc_digest: r.hash()?,
            pool_rec: r.hash()?,
            omega: r.poly()?,
        })
    }
}

impl Wire for EchoMsg {
    fn put(&self, w: &mut Writer) {
        w.u64(self.height);
        w.u64(self.pool);
        w.id(&self.id);
        w.hash(&self.w_digest);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            height: r.u64()?,
            pool: r.u64()?,
            id: r.id()?,
            w_digest: r.hash()?,
        })
    }
}

impl Wire for RelMsg {
    fn put(&self, w: &mut Writer) {
        w.u64(self.height);
        w.u64(self.pool);
        w.id(&self.id);
        w.hash(&self.dc_digest);
        w.hash(&self.wc_digest);
        w.poly(&self.z1);
        w.poly(&self.z3);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            height: r.u64()?,
            pool: r.u64()?,
            id: r.id()?,
            dc_digest: r.hash()?,
            wc_digest: r.hash()?,
            z1: r.poly()?,
            z3: r.poly()?,
        })
    }
}

impl Wire for VkMsg {
    fn put(&self, w: &mut Writer) {
        w.u64(self.chain);
        w.u64(self.epoch);
        w.hash(&self.rho);
        w.poly(&self.vk);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            chain: r.u64()?,
            epoch: r.u64()?,
            rho: r.hash()?,
            vk: r.poly()?,
        })
    }
}

impl Wire for WCert {
    fn put(&self, w: &mut Writer) {
        w.u64(self.height);
        w.id(&self.id);
        w.seq(&self.pres);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            height: r.u64()?,
            id: r.id()?,
            pres: r.seq()?,
        })
    }
}

impl Wire for Extension {
    fn put(&self, w: &mut Writer) {
        match self {
            Extension::Pre(m) => {
                w.u8(0);
                m.put(w);
            }
            Extension::Rel(m) => {
                w.u8(1);
                m.put(w);
            }
            Extension::Echo(m) => {
                w.u8(2);
                m.put(w);
            }
            Extension::Opaque(b) => {
                w.u8(3);
                w.bytes(b);
            }
        }
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(match r.u8()? {
            0 => Extension::Pre(r.get()?),
            1 => Extension::Rel(r.get()?),
            2 => Extension::Echo(r.get()?),
            // An extension that is not a message is carried as it came: the vote counts
            // whatever its extension holds.
            3 => Extension::Opaque(r.bytes()?),
            _ => return Err(DecodeError::Tag),
        })
    }
}

impl Wire for VoteMsg {
    fn put(&self, w: &mut Writer) {
        self.vote.put(w);
        self.ext.put(w);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            vote: r.get()?,
            ext: r.get()?,
        })
    }
}

impl Wire for NetMsg {
    fn put(&self, w: &mut Writer) {
        match self {
            NetMsg::Proposal(p) => {
                w.u8(0);
                p.put(w);
            }
            NetMsg::Vote(v) => {
                w.u8(1);
                v.put(w);
            }
            NetMsg::Decision(dc) => {
                w.u8(2);
                dc.put(w);
            }
            NetMsg::Pre(m) => {
                w.u8(3);
                m.put(w);
            }
            NetMsg::WCert(wc) => {
                w.u8(4);
                wc.put(w);
            }
            NetMsg::Echo(m) => {
                w.u8(5);
                m.put(w);
            }
            NetMsg::Rel(m) => {
                w.u8(6);
                m.put(w);
            }
            NetMsg::Key(k) => {
                w.u8(7);
                k.put(w);
            }
            NetMsg::Tx(tx) => {
                w.u8(8);
                tx.put(w);
            }
            NetMsg::Envelope(e) => {
                w.u8(9);
                e.put(w);
            }
            NetMsg::Resend { pool } => {
                w.u8(10);
                w.u64(*pool);
            }
            NetMsg::Sync { height } => {
                w.u8(11);
                w.u64(*height);
            }
            NetMsg::SyncReply(reply) => {
                w.u8(12);
                reply.put(w);
            }
        }
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(match r.u8()? {
            0 => NetMsg::Proposal(r.get()?),
            1 => NetMsg::Vote(r.get()?),
            2 => NetMsg::Decision(r.get()?),
            3 => NetMsg::Pre(r.get()?),
            4 => NetMsg::WCert(r.get()?),
            5 => NetMsg::Echo(r.get()?),
            6 => NetMsg::Rel(r.get()?),
            7 => NetMsg::Key(r.get()?),
            8 => NetMsg::Tx(r.get()?),
            9 => NetMsg::Envelope(r.get()?),
            10 => NetMsg::Resend { pool: r.u64()? },
            11 => NetMsg::Sync { height: r.u64()? },
            12 => NetMsg::SyncReply(r.get()?),
            _ => return Err(DecodeError::Tag),
        })
    }
}

// ------------------------------------------------------------------ records on stable storage

impl Wire for PoolRecord {
    fn put(&self, w: &mut Writer) {
        w.u64(self.pool);
        w.indices(&self.qualified);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            pool: r.u64()?,
            qualified: r.indices()?,
        })
    }
}

impl Wire for Pool {
    fn put(&self, w: &mut Writer) {
        self.record.put(w);
        w.u32(self.headers.len() as u32);
        for (&j, h) in &self.headers {
            w.index(j);
            h.put(w);
        }
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        let record = r.get()?;
        let c = r.count()?;
        let mut headers = BTreeMap::new();
        for _ in 0..c {
            let j = r.index()?;
            headers.insert(j, r.get()?);
        }
        Ok(Self { record, headers })
    }
}

impl Wire for Genesis {
    fn put(&self, w: &mut Writer) {
        w.u64(self.base);
        w.u64(self.first_session);
        w.seq(&self.stock);
        w.u8(self.slot_identities as u8);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            base: r.u64()?,
            first_session: r.u64()?,
            stock: r.seq()?,
            slot_identities: r.bool()?,
        })
    }
}

impl Wire for PoolShare {
    fn put(&self, w: &mut Writer) {
        w.poly(&self.p0);
        w.poly(&self.p1);
        w.poly(&self.p3);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            p0: r.poly()?,
            p1: r.poly()?,
            p3: r.poly()?,
        })
    }
}

impl Wire for PoolState {
    fn put(&self, w: &mut Writer) {
        match self {
            PoolState::Unused(share) => {
                w.u8(0);
                share.put(w);
            }
            PoolState::Locked { id, share } => {
                w.u8(1);
                w.id(id);
                share.put(w);
            }
            PoolState::Consumed { id } => {
                w.u8(2);
                w.id(id);
            }
        }
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(match r.u8()? {
            0 => PoolState::Unused(r.get()?),
            1 => PoolState::Locked {
                id: r.id()?,
                share: r.get()?,
            },
            2 => PoolState::Consumed { id: r.id()? },
            _ => return Err(DecodeError::Tag),
        })
    }
}

impl Wire for MasterPubKey {
    fn put(&self, w: &mut Writer) {
        w.hash(&self.rho_a);
        w.hash(&self.rho_t);
        w.poly(&self.b);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            rho_a: r.hash()?,
            rho_t: r.hash()?,
            b: r.poly()?,
        })
    }
}

impl<T: Wire> Wire for OffPolynomial<T> {
    fn put(&self, w: &mut Writer) {
        w.seq(&self.certificate);
        self.bad.put(w);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            certificate: r.seq()?,
            bad: r.get()?,
        })
    }
}

impl Wire for Evidence {
    fn put(&self, w: &mut Writer) {
        match self {
            // The spec is a function of the session and the setup; only the session is kept.
            Evidence::Dealing(spec, e) => {
                w.u8(0);
                spec.session.put(w);
                let (tag, header, complaint) = match e {
                    DealingEvidence::BadDealing { header, complaint } => (0, header, complaint),
                    DealingEvidence::FalseComplaint { header, complaint } => (1, header, complaint),
                };
                w.u8(tag);
                header.put(w);
                complaint.put(w);
            }
            Evidence::Vk(e) => {
                w.u8(1);
                e.put(w);
            }
            Evidence::Omega(e) => {
                w.u8(2);
                e.put(w);
            }
            Evidence::Zeta(e) => {
                w.u8(3);
                e.put(w);
            }
            Evidence::Echo(a, b) => {
                w.u8(4);
                a.put(w);
                b.put(w);
            }
            Evidence::Headers(a, b) => {
                w.u8(5);
                a.put(w);
                b.put(w);
            }
        }
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(match r.u8()? {
            0 => {
                let session: SessionId = r.get()?;
                let setup = r.ctx.setup;
                let spec = match session.kind {
                    SessionKind::Dkg => crate::dealing::DealingSpec::dkg(&setup),
                    SessionKind::Prep => crate::dealing::DealingSpec::prep(&setup, session.pool),
                };
                let tag = r.u8()?;
                let header = r.get()?;
                let complaint = r.get()?;
                let e = match tag {
                    0 => DealingEvidence::BadDealing { header, complaint },
                    1 => DealingEvidence::FalseComplaint { header, complaint },
                    _ => return Err(DecodeError::Tag),
                };
                Evidence::Dealing(spec, e)
            }
            1 => Evidence::Vk(r.get()?),
            2 => Evidence::Omega(r.get()?),
            3 => Evidence::Zeta(r.get()?),
            4 => Evidence::Echo(r.get()?, r.get()?),
            5 => Evidence::Headers(r.get()?, r.get()?),
            _ => return Err(DecodeError::Tag),
        })
    }
}

impl Wire for u64 {
    fn put(&self, w: &mut Writer) {
        w.u64(*self);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        r.u64()
    }
}

impl Wire for Hash {
    fn put(&self, w: &mut Writer) {
        w.hash(self);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        r.hash()
    }
}

fn put_value(w: &mut Writer, v: &Option<(Arc<Block>, u32)>) {
    match v {
        None => w.u8(0),
        Some((b, r)) => {
            w.u8(1);
            b.put(w);
            w.u32(*r);
        }
    }
}

fn get_value(r: &mut Reader) -> Result<Option<(Arc<Block>, u32)>, DecodeError> {
    Ok(if r.bool()? {
        Some((r.get()?, r.u32()?))
    } else {
        None
    })
}

impl Wire for ConsensusRecord {
    fn put(&self, w: &mut Writer) {
        w.u64(self.height);
        w.u32(self.round);
        w.seq(&self.votes);
        self.proposal.put(w);
        put_value(w, &self.locked);
        put_value(w, &self.valid);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            height: r.u64()?,
            round: r.u32()?,
            votes: r.seq()?,
            proposal: r.get()?,
            locked: get_value(r)?,
            valid: get_value(r)?,
        })
    }
}

impl Wire for SyncReply {
    fn put(&self, w: &mut Writer) {
        w.seq(&self.decisions);
        w.seq(&self.proposals);
        w.seq(&self.votes);
        w.seq(&self.echoes);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            decisions: r.seq()?,
            proposals: r.seq()?,
            votes: r.seq()?,
            echoes: r.seq()?,
        })
    }
}

impl Wire for KeyRecord {
    fn put(&self, w: &mut Writer) {
        w.poly(&self.s_prime);
        w.poly(&self.s);
        self.mpk.put(w);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            s_prime: r.poly()?,
            s: r.poly()?,
            mpk: r.get()?,
        })
    }
}

impl Wire for PartialRecord {
    fn put(&self, w: &mut Writer) {
        w.u32(self.agg.len() as u32);
        for b in &self.agg {
            w.elems(b);
        }
        w.indices(&self.missing);
        w.indices(&self.bad);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        let c = r.count()?;
        let agg = (0..c).map(|_| r.elems()).collect::<Result<_, _>>()?;
        Ok(Self {
            agg,
            missing: r.indices()?,
            bad: r.indices()?,
        })
    }
}

impl Wire for DealtCopy {
    fn put(&self, w: &mut Writer) {
        self.header.put(w);
        w.seq(&self.envelopes);
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self {
            header: r.get()?,
            envelopes: r.seq()?,
        })
    }
}
