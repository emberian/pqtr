//! What a validator keeps on disk: an append-only file of records.
//!
//! A record is `u32 length | 8 bytes of keccak(payload) | payload`. Each
//! [Store::store] appends what is new since the last one (decided blocks,
//! blocks the lock names, own proposals) and the node's variables, and
//! returns after the file is synced. Opening the file replays it and cuts
//! it off after the last whole record: a write that was interrupted never
//! returned, so nothing that depends on it has left the validator.
use pqtr_bft::chain::{Chain, Config, Decided};
use pqtr_bft::codec::{CodecError, Reader, Wire, decode, encode};
use pqtr_bft::machine::{Control, Value};
use pqtr_bft::msg::{Block, Proposal, Ratify, Vote};
use pqtr_bft::node::Durable;
use pqtr_core::{Hash, keccak};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

const DECIDED: u8 = 0;
const BLOCK: u8 = 1;
const PROPOSAL: u8 = 2;
const STATE: u8 = 3;

/// The variables, with blocks by their identifiers.
struct State {
    height: u64,
    control: Control,
    named: Vec<(u32, (Hash, Option<u32>))>,
    votes: Vec<Vote>,
    ratified: Option<Ratify>,
}

impl Wire for State {
    const LEAST: usize = 8 + Control::LEAST + 4 + 4 + 1;
    fn put(&self, out: &mut Vec<u8>) {
        self.height.put(out);
        self.control.put(out);
        self.named.put(out);
        self.votes.put(out);
        self.ratified.put(out);
    }
    fn take(r: &mut Reader) -> Result<Self, CodecError> {
        Ok(Self {
            height: Wire::take(r)?,
            control: Wire::take(r)?,
            named: Wire::take(r)?,
            votes: Wire::take(r)?,
            ratified: Wire::take(r)?,
        })
    }
}

pub struct Store {
    file: File,
    height: u64,
    /// Blocks of the open height that are in the file.
    blocks: Vec<Hash>,
    proposals: usize,
    /// Bytes appended and calls to [Store::store].
    pub written: u64,
    pub syncs: u64,
}

fn frame(payload: &[u8], out: &mut Vec<u8>) {
    out.extend((payload.len() as u32).to_le_bytes());
    out.extend(&keccak(&[payload])[..8]);
    out.extend(payload);
}

fn record<T: Wire>(tag: u8, value: &T, out: &mut Vec<u8>) {
    let mut payload = vec![tag];
    value.put(&mut payload);
    frame(&payload, out);
}

/// The payload of the first record and its length in the file.
fn next(bytes: &[u8]) -> Option<(&[u8], usize)> {
    let (len, rest) = bytes.split_first_chunk::<4>()?;
    let (sum, rest) = rest.split_first_chunk::<8>()?;
    let payload = rest.get(..u32::from_le_bytes(*len) as usize)?;
    (keccak(&[payload])[..8] == *sum).then_some((payload, 12 + payload.len()))
}

fn corrupt(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

impl Store {
    /// Open or create, and read back what was stored last.
    pub fn open(path: &Path, cfg: &Arc<Config>) -> io::Result<(Self, Option<Durable>)> {
        let mut options = OpenOptions::new();
        let mut file = options
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let mut bytes = vec![];
        file.read_to_end(&mut bytes)?;
        let mut chain = Chain::new(cfg.clone());
        let mut blocks: BTreeMap<Hash, Arc<Block>> = BTreeMap::new();
        let mut proposals: Vec<Proposal> = vec![];
        let mut state: Option<State> = None;
        let mut at = 0;
        let bad = |_| corrupt("a whole record that does not decode");
        while let Some((payload, len)) = next(&bytes[at..]) {
            let (tag, body) = payload.split_first().ok_or_else(|| corrupt("no tag"))?;
            match *tag {
                DECIDED => {
                    let d: Decided = decode(body).map_err(bad)?;
                    chain
                        .check(&d.block)
                        .map_err(|_| corrupt("a block off the chain"))?;
                    chain.push(d);
                    blocks.clear();
                    proposals.clear();
                }
                BLOCK => {
                    let b: Arc<Block> = decode(body).map_err(bad)?;
                    blocks.insert(b.id(), b);
                }
                PROPOSAL => proposals.push(decode(body).map_err(bad)?),
                STATE => state = Some(decode(body).map_err(bad)?),
                _ => return Err(corrupt("an unknown record")),
            }
            at += len;
        }
        // Decided blocks without the state that follows them belong to a
        // store that did not finish: what was before it stands.
        let Some(s) = state else {
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            return Ok((Self::at(file), None));
        };
        let mut store = Self::at(file);
        if s.height != chain.height() {
            let mut whole = Chain::new(cfg.clone());
            for h in 1..=s.height {
                let d = chain.at(h).ok_or_else(|| corrupt("a missing block"))?;
                whole.push(d.clone());
            }
            chain = whole;
        }
        let named = |(round, (id, vr)): &(u32, (Hash, Option<u32>))| {
            let b = blocks
                .get(id)
                .ok_or_else(|| corrupt("a missing locked block"))?;
            Ok((*round, b.clone(), *vr))
        };
        let durable = Durable {
            blocks: s.named.iter().map(named).collect::<io::Result<_>>()?,
            control: s.control,
            votes: s.votes,
            ratified: s.ratified,
            chain,
            proposals,
        };
        // Start a new file from this state, so an interrupted tail is gone.
        store.rewrite(path, &durable)?;
        Ok((store, Some(durable)))
    }

    fn at(file: File) -> Self {
        Self {
            file,
            height: 0,
            blocks: vec![],
            proposals: 0,
            written: 0,
            syncs: 0,
        }
    }

    fn rewrite(&mut self, path: &Path, d: &Durable) -> io::Result<()> {
        let other = path.with_extension("new");
        let mut options = OpenOptions::new();
        self.file = options
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&other)?;
        (self.height, self.proposals) = (0, 0);
        self.blocks.clear();
        self.store(d)?;
        std::fs::rename(&other, path)?;
        if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            File::open(dir)?.sync_all()?;
        }
        Ok(())
    }

    /// Returns when `d` can be read back.
    pub fn store(&mut self, d: &Durable) -> io::Result<()> {
        let mut out = vec![];
        for h in self.height + 1..=d.chain.height() {
            let decided = d.chain.at(h).ok_or_else(|| corrupt("a chain with a gap"))?;
            record(DECIDED, decided, &mut out);
            self.blocks.clear();
            self.proposals = 0;
        }
        self.height = d.chain.height();
        for (_, b, _) in &d.blocks {
            if !self.blocks.contains(&b.id()) {
                record(BLOCK, b, &mut out);
                self.blocks.push(b.id());
            }
        }
        for p in d.proposals.iter().skip(self.proposals) {
            record(PROPOSAL, p, &mut out);
        }
        self.proposals = d.proposals.len();
        let state = State {
            height: self.height,
            control: d.control.clone(),
            named: d
                .blocks
                .iter()
                .map(|(r, b, vr)| (*r, (b.id(), *vr)))
                .collect(),
            votes: d.votes.clone(),
            ratified: d.ratified.clone(),
        };
        let mut payload = vec![STATE];
        payload.extend(encode(&state));
        frame(&payload, &mut out);
        self.file.write_all(&out)?;
        self.file.sync_data()?;
        self.written += out.len() as u64;
        self.syncs += 1;
        Ok(())
    }
}
