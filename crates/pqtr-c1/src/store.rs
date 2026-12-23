//! Stable storage for one validator: the records it must not lose across a restart.
//!
//! A deployment implements [`Store`]. Two implementations are here: [`MemStore`], kept in memory
//! (the simulator, and tests that kill a validator and build it again from the same records),
//! and [`FileStore`], one file per record in a directory, each written to a temporary file,
//! synced, renamed over the old one (kept under a second name until then), and the directory
//! synced; the old one is scrubbed only after the rename.
//!
//! The validator writes every record synchronously, inside the call that makes the message the
//! record protects, and returns the message only after `put` has returned. So when a driver
//! sends a message, every record it depends on is on stable storage. A `put` that fails stops
//! the validator for good: it sends nothing more ([`crate::validator::Halt::Storage`]).
//!
//! What is kept, and why (`Validator::recover` reads it back):
//!
//! | Record | Written | Protects |
//! |---|---|---|
//! | [`Key::KeyShare`] | end of the DKG, before `vk` is signed; again with the master key | the long-term share and the master key |
//! | [`Key::Genesis`] | when the chain state is created | the start of the chain state |
//! | [`Key::Block`]`(h)` | when `h` is decided, before the block is applied | the chain state, a function of the blocks |
//! | [`Key::Consensus`] | before any vote or proposal leaves | the lock and the last round signed in: no second vote in a round |
//! | [`Key::Pool`]`(p)` | when a pool is installed, bound to an identity (before ω), consumed (before ζ, which erases the share) | one identity per pool, erasure |
//! | [`Key::Partial`]`(p)` | when a pool closes without every share, and as late envelopes complete it | the shares held so far |
//! | [`Key::Echo`]`(p)` | before the echo leaves | one echo per pool, ever |
//! | [`Key::Pre`]`(h, p)`, [`Key::Rel`]`(h, p)` | before ω or ζ leaves | the message, sent again after a restart (Rule 8) |
//! | [`Key::Evidence`]`(k)` | when evidence is found | fault records |
//! | [`Key::Dealt`]`(p)` | in round 1 of Prep session `p`, before the header is returned; removed when the pool is consumed here | the dealing's header and committed envelopes, which answer complaints and requests again (`usable.md` E1: the dealing cannot be made again) |
//!
//! Erasure. Replacing a pool record by its consumed form removes the share from the record. A
//! file system may keep the old blocks: [`FileStore`] overwrites a record's file with zeros and
//! syncs it before it is replaced or deleted, which reaches the medium on a file system that
//! writes in place; on a copy-on-write file system (APFS, ZFS, btrfs) or behind a flash
//! translation layer the old blocks stay until they are reused. The scrub comes after the new
//! record has replaced the old one (an earlier version scrubbed first, and a process killed
//! between the two steps lost the record: found by the node's restart run). A deployment that needs the
//! share gone from the medium (adaptive security) keeps these records on storage that erases,
//! or encrypts them under a key it destroys.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The name of one record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    KeyShare,
    Genesis,
    /// The decision certificate of a height.
    Block(u64),
    Consensus,
    Pool(u64),
    Partial(u64),
    Echo(u64),
    /// This validator's ω for `(height, pool)`.
    Pre(u64, u64),
    /// This validator's ζ for `(height, pool)`.
    Rel(u64, u64),
    Evidence(u64),
    /// This validator's dealing in Prep session `p`: header and committed envelopes.
    Dealt(u64),
}

impl Key {
    /// The file name of the record.
    pub fn name(&self) -> String {
        match self {
            Key::KeyShare => "key-share".into(),
            Key::Genesis => "genesis".into(),
            Key::Block(h) => format!("block-{h:020}"),
            Key::Consensus => "consensus".into(),
            Key::Pool(p) => format!("pool-{p:020}"),
            Key::Partial(p) => format!("partial-{p:020}"),
            Key::Echo(p) => format!("echo-{p:020}"),
            Key::Pre(h, p) => format!("pre-{h:020}-{p:020}"),
            Key::Rel(h, p) => format!("rel-{h:020}-{p:020}"),
            Key::Evidence(k) => format!("evidence-{k:020}"),
            Key::Dealt(p) => format!("dealt-{p:020}"),
        }
    }

    /// The key a file name stands for. Names of other files are `None`.
    pub fn parse(name: &str) -> Option<Self> {
        let num = |s: &str| -> Option<u64> {
            (s.len() == 20 && s.bytes().all(|b| b.is_ascii_digit()))
                .then(|| s.parse().ok())
                .flatten()
        };
        let two = |s: &str| -> Option<(u64, u64)> {
            let (a, b) = s.split_once('-')?;
            Some((num(a)?, num(b)?))
        };
        Some(match name {
            "key-share" => Key::KeyShare,
            "genesis" => Key::Genesis,
            "consensus" => Key::Consensus,
            _ => {
                let (kind, rest) = name.split_once('-')?;
                match kind {
                    "block" => Key::Block(num(rest)?),
                    "pool" => Key::Pool(num(rest)?),
                    "partial" => Key::Partial(num(rest)?),
                    "echo" => Key::Echo(num(rest)?),
                    "pre" => {
                        let (h, p) = two(rest)?;
                        Key::Pre(h, p)
                    }
                    "rel" => {
                        let (h, p) = two(rest)?;
                        Key::Rel(h, p)
                    }
                    "evidence" => Key::Evidence(num(rest)?),
                    "dealt" => Key::Dealt(num(rest)?),
                    _ => return None,
                }
            }
        })
    }
}

/// Stable storage. `put` and `delete` return only once the change is durable: a record that
/// `put` reported written survives a crash of the process and of the machine.
pub trait Store: Send {
    fn put(&mut self, key: Key, value: &[u8]) -> io::Result<()>;
    fn delete(&mut self, key: Key) -> io::Result<()>;
    fn get(&self, key: Key) -> io::Result<Option<Vec<u8>>>;
    /// Every key with a record, in order.
    fn keys(&self) -> io::Result<Vec<Key>>;
}

#[derive(Default)]
struct MemInner {
    records: BTreeMap<Key, Vec<u8>>,
    /// The process "dies" right after the first `put` of a key that satisfies this: the put
    /// takes effect and [`MemStore::crashed`] becomes true, so that a test can drop the
    /// messages the validator was about to return.
    #[allow(clippy::type_complexity)]
    crash_after: Option<Box<dyn Fn(Key) -> bool + Send>>,
    crashed: bool,
    /// Every `put` and `delete` fails once this is set.
    fail: bool,
    puts: u64,
}

/// A store in memory. Clones share the records, so a test keeps one handle, kills the
/// validator, and builds a new one from the same records.
#[derive(Clone, Default)]
pub struct MemStore(Arc<Mutex<MemInner>>);

impl MemStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, MemInner> {
        self.0.lock().expect("no panic while the store is held")
    }

    /// An independent copy of the records as they are now: a backup.
    pub fn snapshot(&self) -> Self {
        let inner = MemInner {
            records: self.inner().records.clone(),
            ..Default::default()
        };
        Self(Arc::new(Mutex::new(inner)))
    }

    /// Simulate a crash right after the next `put` of a key that satisfies `pred`.
    pub fn crash_after(&self, pred: impl Fn(Key) -> bool + Send + 'static) {
        let mut inner = self.inner();
        inner.crash_after = Some(Box::new(pred));
        inner.crashed = false;
    }

    pub fn crashed(&self) -> bool {
        self.inner().crashed
    }

    /// A new process on the same records: writes are accepted again.
    pub fn revive(&self) {
        self.inner().crashed = false;
    }

    /// Make every later write fail.
    pub fn fail_writes(&self) {
        self.inner().fail = true;
    }

    /// Writes so far.
    pub fn puts(&self) -> u64 {
        self.inner().puts
    }

    /// Remove a record behind the validator's back (a lost file).
    pub fn remove(&self, key: Key) {
        self.inner().records.remove(&key);
    }
}

impl Store for MemStore {
    fn put(&mut self, key: Key, value: &[u8]) -> io::Result<()> {
        let mut inner = self.inner();
        // After the simulated crash nothing more reaches the store: the process is gone.
        if inner.fail || inner.crashed {
            return Err(io::Error::other("writes fail"));
        }
        inner.records.insert(key, value.to_vec());
        inner.puts += 1;
        if inner.crash_after.as_ref().is_some_and(|p| p(key)) {
            inner.crash_after = None;
            inner.crashed = true;
        }
        Ok(())
    }

    fn delete(&mut self, key: Key) -> io::Result<()> {
        let mut inner = self.inner();
        if inner.fail || inner.crashed {
            return Err(io::Error::other("writes fail"));
        }
        inner.records.remove(&key);
        Ok(())
    }

    fn get(&self, key: Key) -> io::Result<Option<Vec<u8>>> {
        Ok(self.inner().records.get(&key).cloned())
    }

    fn keys(&self) -> io::Result<Vec<Key>> {
        Ok(self.inner().records.keys().copied().collect())
    }
}

/// The frame of a record file: a magic number, the key's name (so that a file renamed by hand
/// is not read as another record), the value, and a digest of all of it. A file that does not
/// check is an error, never a missing record.
const MAGIC: &[u8; 8] = b"c1rec\x00\x00\x01";

fn frame(key: Key, value: &[u8]) -> Vec<u8> {
    let name = key.name();
    let mut out = Vec::with_capacity(8 + 2 + name.len() + 8 + value.len() + 32);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&(value.len() as u64).to_le_bytes());
    out.extend_from_slice(value);
    let digest = pqtr_core::keccak(&[b"c1v2/store-record", &out]);
    out.extend_from_slice(&digest);
    out
}

fn unframe(key: Key, bytes: &[u8]) -> io::Result<Vec<u8>> {
    let bad =
        |why: &str| io::Error::new(io::ErrorKind::InvalidData, format!("{}: {why}", key.name()));
    if bytes.len() < 8 + 2 + 8 + 32 || &bytes[..8] != MAGIC {
        return Err(bad("not a record"));
    }
    let (body, digest) = bytes.split_at(bytes.len() - 32);
    if pqtr_core::keccak(&[b"c1v2/store-record", body]) != digest {
        return Err(bad(
            "digest does not match: the file is damaged or was cut short",
        ));
    }
    let name_len = u16::from_le_bytes([body[8], body[9]]) as usize;
    let name_end = 10 + name_len;
    if body.len() < name_end + 8 || &body[10..name_end] != key.name().as_bytes() {
        return Err(bad("the record names another key"));
    }
    let len = u64::from_le_bytes(body[name_end..name_end + 8].try_into().unwrap()) as usize;
    let value = &body[name_end + 8..];
    if value.len() != len {
        return Err(bad("length does not match"));
    }
    Ok(value.to_vec())
}

/// One file per record in a directory of its own.
pub struct FileStore {
    dir: PathBuf,
}

impl FileStore {
    /// Open (and create) the directory. What a crash left behind is cleared: a temporary file
    /// is removed (a record is the renamed file or nothing), and an `.old` link to a replaced
    /// record is scrubbed and removed, unless it is still the record itself (a crash between
    /// the link and the rename), in which case only the link goes.
    pub fn open(dir: &Path) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        fs::create_dir_all(dir)?;
        let store = Self {
            dir: dir.to_path_buf(),
        };
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".tmp") {
                fs::remove_file(entry.path())?;
            } else if let Some(live) = name.strip_suffix(".old") {
                let old = fs::metadata(entry.path())?;
                let same = fs::metadata(dir.join(live)).is_ok_and(|m| m.ino() == old.ino());
                if !same {
                    store.scrub(&entry.path())?;
                }
                fs::remove_file(entry.path())?;
            }
        }
        sync_dir(dir)?;
        Ok(store)
    }

    fn path(&self, key: Key) -> PathBuf {
        self.dir.join(key.name())
    }

    /// Overwrite an existing record file with zeros and sync it (best effort at erasure; see
    /// the module documentation for what this does not reach).
    fn scrub(&self, path: &Path) -> io::Result<()> {
        let len = match fs::metadata(path) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let mut f = OpenOptions::new().write(true).open(path)?;
        let zeros = vec![0u8; 64 << 10];
        let mut left = len;
        while left > 0 {
            let k = left.min(zeros.len() as u64) as usize;
            f.write_all(&zeros[..k])?;
            left -= k as u64;
        }
        f.sync_all()
    }
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

impl Store for FileStore {
    fn put(&mut self, key: Key, value: &[u8]) -> io::Result<()> {
        let path = self.path(key);
        let tmp = self.dir.join(format!("{}.tmp", key.name()));
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?;
            f.write_all(&frame(key, value))?;
            f.sync_all()?;
        }
        // The old record stays whole until the new one has replaced it: it is kept under a
        // second name, the new file is renamed over the record, and only then is the old one
        // scrubbed and removed. A crash at any point leaves the old record or the new one.
        let old = self.dir.join(format!("{}.old", key.name()));
        let had_old = match fs::hard_link(&path, &old) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        fs::rename(&tmp, &path)?;
        sync_dir(&self.dir)?;
        if had_old {
            self.scrub(&old)?;
            fs::remove_file(&old)?;
            sync_dir(&self.dir)?;
        }
        Ok(())
    }

    fn delete(&mut self, key: Key) -> io::Result<()> {
        let path = self.path(key);
        let old = self.dir.join(format!("{}.old", key.name()));
        match fs::rename(&path, &old) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
        sync_dir(&self.dir)?;
        self.scrub(&old)?;
        fs::remove_file(&old)?;
        sync_dir(&self.dir)
    }

    fn get(&self, key: Key) -> io::Result<Option<Vec<u8>>> {
        let mut bytes = Vec::new();
        match File::open(self.path(key)) {
            Ok(mut f) => f.read_to_end(&mut bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        unframe(key, &bytes).map(Some)
    }

    fn keys(&self) -> io::Result<Vec<Key>> {
        let mut keys = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            if let Some(k) = Key::parse(&name.to_string_lossy()) {
                keys.push(k);
            }
        }
        keys.sort();
        Ok(keys)
    }
}
