//! Records that are on stable storage before the message that depends on them leaves.
//!
//! A key that exists at one position and is destroyed when it is used (a slot's node of a seed
//! tree, a one-time vote key, a ratchet state) is only destroyed if the destruction survives a
//! crash. The rule every user of this module keeps: the record of the erasure (the state with
//! the position gone) is written here, and [`Store::put`] has returned, before the message that
//! used the position is given to anyone. A process killed at any point then restarts from a
//! state that no longer holds a position it has used, so it never uses one twice; at worst it
//! loses a message it had not sent, which it could not have sent without the record.
//!
//! [`Store`] holds named records. [`FileStore`] keeps one file per record in a directory: each
//! write goes to a temporary file, is synced, and is renamed over the record while the old one is
//! kept under a second name; the directory is synced, and only then is the old copy overwritten
//! with zeros, synced and removed. A crash at any step leaves the old record or the new one,
//! whole ([`Step`] names the steps; [`FileStore::open`] clears what a crash left). [`MemStore`]
//! keeps records in memory and can die right after its k-th write ([`MemStore::crash_after_writes`]),
//! so that a test can kill a process at every point between an erasure and a send
//! ([`every_crash_point`]) and start it again from what was written.
//!
//! [`Durable`] is the narrow form for a user whose secret state is one value: it persists the
//! whole state each time ([`Record`] is one named record of a store).
//!
//! What erasure reaches. Replacing a record removes the old value from the record. [`FileStore`]
//! overwrites the old file with zeros and syncs it after the new one has replaced it, which
//! reaches the medium on a file system that writes in place; on a copy-on-write file system
//! (APFS, ZFS, btrfs) or behind a flash translation layer the old blocks stay until they are
//! reused. A deployment that needs a value gone from the medium keeps these records on storage
//! that erases, or encrypts them under a key it destroys.
use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs::{self, File, OpenOptions};
use std::io;
#[cfg(unix)]
use std::io::{Read, Write};
use std::marker::PhantomData;
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

/// The name of one record: a file name and back.
pub trait Name: Copy + Ord + Send + 'static {
    fn name(&self) -> String;
    /// The name a file name stands for; other files are `None`.
    fn parse(name: &str) -> Option<Self>;
}

/// Stable storage. `put` and `delete` return only once the change is durable: a record that
/// `put` reported written survives a crash of the process and of the machine, and a replaced
/// or deleted value is not kept.
pub trait Store<K: Name>: Send {
    fn put(&mut self, key: K, value: &[u8]) -> io::Result<()>;
    fn delete(&mut self, key: K) -> io::Result<()>;
    fn get(&self, key: K) -> io::Result<Option<Vec<u8>>>;
    /// Every key with a record, in order.
    fn keys(&self) -> io::Result<Vec<K>>;
}

impl<K: Name, S: Store<K> + ?Sized> Store<K> for Box<S> {
    fn put(&mut self, key: K, value: &[u8]) -> io::Result<()> {
        (**self).put(key, value)
    }
    fn delete(&mut self, key: K) -> io::Result<()> {
        (**self).delete(key)
    }
    fn get(&self, key: K) -> io::Result<Option<Vec<u8>>> {
        (**self).get(key)
    }
    fn keys(&self) -> io::Result<Vec<K>> {
        (**self).keys()
    }
}

/// A secret state kept whole: every change persists all of it, and nothing is given out from
/// a change before `persist` has returned `Ok`.
pub trait Durable {
    fn persist(&mut self, state: &[u8]) -> io::Result<()>;
}

/// One named record of a store, as a [`Durable`].
pub struct Record<'a, K: Name, S: Store<K> + ?Sized> {
    pub store: &'a mut S,
    pub key: K,
    _k: PhantomData<K>,
}

impl<'a, K: Name, S: Store<K> + ?Sized> Record<'a, K, S> {
    pub fn new(store: &'a mut S, key: K) -> Self {
        Self {
            store,
            key,
            _k: PhantomData,
        }
    }
}

impl<K: Name, S: Store<K> + ?Sized> Durable for Record<'_, K, S> {
    fn persist(&mut self, state: &[u8]) -> io::Result<()> {
        self.store.put(self.key, state)
    }
}

/// Every point at which a process can die between its writes: with no write made, and right
/// after each of the writes a whole run makes. `run(None)` runs the scenario with nothing
/// killed and returns how many writes it made; `run(Some(k))` runs it on a store armed with
/// [`MemStore::crash_after_writes`]`(k)`, starts the process again from the records when it
/// dies, finishes, and checks what must hold (no position used twice). Returns the number of
/// points tried.
pub fn every_crash_point(mut run: impl FnMut(Option<u64>) -> u64) -> u64 {
    let writes = run(None);
    for k in 0..=writes {
        run(Some(k));
    }
    writes + 1
}

struct MemInner<K> {
    records: BTreeMap<K, Vec<u8>>,
    /// The process dies right after the first `put` of a key this accepts.
    #[allow(clippy::type_complexity)]
    crash_after: Option<Box<dyn Fn(K) -> bool + Send>>,
    /// The process dies after this many more writes (0: before the next one).
    crash_writes: Option<u64>,
    crashed: bool,
    /// Every write fails once this is set.
    fail: bool,
    puts: u64,
}

impl<K> Default for MemInner<K> {
    fn default() -> Self {
        Self {
            records: BTreeMap::new(),
            crash_after: None,
            crash_writes: None,
            crashed: false,
            fail: false,
            puts: 0,
        }
    }
}

/// A store in memory. Clones share the records, so a test keeps one handle, kills the process
/// that writes through another, and starts it again from the same records. Once it has died,
/// every write fails until [`MemStore::revive`]: the process is gone.
pub struct MemStore<K>(Arc<Mutex<MemInner<K>>>);

impl<K> Clone for MemStore<K> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<K: Name> Default for MemStore<K> {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(MemInner::default())))
    }
}

impl<K: Name> MemStore<K> {
    pub fn new() -> Self {
        Self::default()
    }

    fn inner(&self) -> MutexGuard<'_, MemInner<K>> {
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

    /// Die right after the next `put` of a key that `pred` accepts.
    pub fn crash_after(&self, pred: impl Fn(K) -> bool + Send + 'static) {
        let mut inner = self.inner();
        inner.crash_after = Some(Box::new(pred));
        inner.crashed = false;
    }

    /// Die after `writes` more writes, `put` or `delete`; with 0, before the next one.
    pub fn crash_after_writes(&self, writes: u64) {
        let mut inner = self.inner();
        inner.crashed = writes == 0;
        inner.crash_writes = (writes > 0).then_some(writes);
    }

    pub fn crashed(&self) -> bool {
        self.inner().crashed
    }

    /// A new process on the same records: writes are taken again.
    pub fn revive(&self) {
        let mut inner = self.inner();
        inner.crashed = false;
        inner.crash_after = None;
        inner.crash_writes = None;
    }

    /// Make every later write fail.
    pub fn fail_writes(&self) {
        self.inner().fail = true;
    }

    /// Writes so far.
    pub fn puts(&self) -> u64 {
        self.inner().puts
    }

    /// Remove a record behind the writer's back (a lost file).
    pub fn remove(&self, key: K) {
        self.inner().records.remove(&key);
    }

    fn write(&self, key: K, change: impl FnOnce(&mut BTreeMap<K, Vec<u8>>)) -> io::Result<()> {
        let mut inner = self.inner();
        if inner.fail || inner.crashed {
            return Err(io::Error::other("the store takes no writes"));
        }
        change(&mut inner.records);
        inner.puts += 1;
        let by_key = inner.crash_after.as_ref().is_some_and(|p| p(key));
        let by_count = inner.crash_writes.map(|n| n - 1);
        inner.crash_writes = by_count.filter(|n| *n > 0);
        if by_key || by_count == Some(0) {
            inner.crash_after = None;
            inner.crash_writes = None;
            inner.crashed = true;
        }
        Ok(())
    }
}

impl<K: Name> Store<K> for MemStore<K> {
    fn put(&mut self, key: K, value: &[u8]) -> io::Result<()> {
        self.write(key, |r| {
            r.insert(key, value.to_vec());
        })
    }

    fn delete(&mut self, key: K) -> io::Result<()> {
        self.write(key, |r| {
            r.remove(&key);
        })
    }

    fn get(&self, key: K) -> io::Result<Option<Vec<u8>>> {
        Ok(self.inner().records.get(&key).cloned())
    }

    fn keys(&self) -> io::Result<Vec<K>> {
        Ok(self.inner().records.keys().copied().collect())
    }
}

/// The frame of a record file: a magic number, the record's name (so that a file renamed by
/// hand is not read as another record), the value, and a digest of all of it. A file that does
/// not check is an error, never a missing record.
#[cfg(unix)]
const MAGIC: &[u8; 8] = b"pqtrrec1";
#[cfg(unix)]
const DIGEST: &[u8] = b"pqtr/durable/v1/record";

#[cfg(unix)]
fn frame(name: &str, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 2 + name.len() + 8 + value.len() + 32);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&(value.len() as u64).to_le_bytes());
    out.extend_from_slice(value);
    let digest = crate::keccak(&[DIGEST, &out]);
    out.extend_from_slice(&digest);
    out
}

#[cfg(unix)]
fn unframe(name: &str, bytes: &[u8]) -> io::Result<Vec<u8>> {
    let bad = |why: &str| io::Error::new(io::ErrorKind::InvalidData, format!("{name}: {why}"));
    if bytes.len() < 8 + 2 + 8 + 32 || &bytes[..8] != MAGIC {
        return Err(bad("not a record"));
    }
    let (body, digest) = bytes.split_at(bytes.len() - 32);
    if crate::keccak(&[DIGEST, body]) != digest {
        return Err(bad(
            "digest does not match: the file is damaged or was cut short",
        ));
    }
    let name_len = u16::from_le_bytes([body[8], body[9]]) as usize;
    let name_end = 10 + name_len;
    if body.len() < name_end + 8 || &body[10..name_end] != name.as_bytes() {
        return Err(bad("the record names another key"));
    }
    let len = u64::from_le_bytes(body[name_end..name_end + 8].try_into().unwrap()) as usize;
    let value = &body[name_end + 8..];
    if value.len() != len {
        return Err(bad("length does not match"));
    }
    Ok(value.to_vec())
}

/// The steps of a [`FileStore`] write, in order: a process can die after any of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    /// The new value is in the temporary file and synced.
    Written,
    /// The old record has its second name.
    Linked,
    /// The temporary file is the record.
    Renamed,
    /// The directory is synced: the new record is durable.
    DirSynced,
    /// The old copy is overwritten with zeros and synced.
    Scrubbed,
    /// The old copy's name is gone.
    Removed,
}

#[cfg(unix)]
/// One file per record in a directory of its own.
pub struct FileStore<K> {
    dir: PathBuf,
    /// For tests: the next write stops after this step, as a killed process would, and fails.
    stop: Option<Step>,
    _k: PhantomData<K>,
}

#[cfg(unix)]
impl<K: Name> FileStore<K> {
    /// Open (and create) the directory. What a crash left behind is cleared: a temporary file
    /// is removed (a record is the renamed file or nothing), and an `.old` name of a replaced
    /// record is scrubbed and removed, unless it is still the record itself (a crash between
    /// the link and the rename), in which case only the name goes.
    pub fn open(dir: &Path) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        fs::create_dir_all(dir)?;
        let store = Self {
            dir: dir.to_path_buf(),
            stop: None,
            _k: PhantomData,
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
                    scrub(&entry.path())?;
                }
                fs::remove_file(entry.path())?;
            }
        }
        sync_dir(dir)?;
        Ok(store)
    }

    /// The next write stops after `step` and fails, leaving the files as a process killed
    /// there would. For the tests of what [`FileStore::open`] recovers.
    #[doc(hidden)]
    pub fn stop_after(&mut self, step: Step) {
        self.stop = Some(step);
    }

    fn path(&self, key: K) -> PathBuf {
        self.dir.join(key.name())
    }
}

#[cfg(unix)]
fn at(stop: &mut Option<Step>, step: Step) -> io::Result<()> {
    match *stop {
        Some(s) if s == step => {
            *stop = None;
            Err(io::Error::other(format!("stopped after {step:?}")))
        }
        _ => Ok(()),
    }
}

/// Replace file `name` of `dir` by `bytes`, as [`FileStore`] replaces a record: a crash at
/// any step leaves the old file or the new one, whole, once the directory is next opened by
/// [`FileStore::open`] or the next replacement of the same file ends; the old file's blocks are
/// overwritten with zeros after the new one is in place. New files are readable by their owner
/// only.
#[cfg(unix)]
fn replace(dir: &Path, name: &str, bytes: &[u8], stop: &mut Option<Step>) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = dir.join(name);
    let tmp = dir.join(format!("{name}.tmp"));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    at(stop, Step::Written)?;
    // The old file stays whole until the new one has replaced it.
    let old = dir.join(format!("{name}.old"));
    let had_old = match fs::hard_link(&path, &old) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    at(stop, Step::Linked)?;
    fs::rename(&tmp, &path)?;
    at(stop, Step::Renamed)?;
    sync_dir(dir)?;
    at(stop, Step::DirSynced)?;
    if had_old {
        scrub(&old)?;
        at(stop, Step::Scrubbed)?;
        fs::remove_file(&old)?;
        at(stop, Step::Removed)?;
        sync_dir(dir)?;
    }
    Ok(())
}

/// Replace one file outside a store (a key file whose secrets have moved into a store) the
/// way a store replaces a record, the old contents scrubbed. A temporary or old copy that a
/// crash leaves beside it (`<name>.tmp`, `<name>.old`) is cleared by the next call.
#[cfg(unix)]
pub fn replace_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("not a file name"))?
        .to_string_lossy()
        .into_owned();
    let old = dir.join(format!("{name}.old"));
    if old.exists() {
        use std::os::unix::fs::MetadataExt;
        let same =
            fs::metadata(&path).is_ok_and(|m| fs::metadata(&old).is_ok_and(|o| o.ino() == m.ino()));
        if !same {
            scrub(&old)?;
        }
        fs::remove_file(&old)?;
    }
    replace(dir, &name, bytes, &mut None)
}

/// Overwrite an existing file with zeros and sync it (as far as erasure goes: see the module
/// documentation).
#[cfg(unix)]
fn scrub(path: &Path) -> io::Result<()> {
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

#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(unix)]
impl<K: Name> Store<K> for FileStore<K> {
    fn put(&mut self, key: K, value: &[u8]) -> io::Result<()> {
        let mut stop = self.stop.take();
        let done = replace(
            &self.dir,
            &key.name(),
            &frame(&key.name(), value),
            &mut stop,
        );
        self.stop = stop;
        done
    }

    fn delete(&mut self, key: K) -> io::Result<()> {
        let path = self.path(key);
        let old = self.dir.join(format!("{}.old", key.name()));
        match fs::rename(&path, &old) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
        sync_dir(&self.dir)?;
        scrub(&old)?;
        fs::remove_file(&old)?;
        sync_dir(&self.dir)
    }

    fn get(&self, key: K) -> io::Result<Option<Vec<u8>>> {
        let mut bytes = Vec::new();
        match File::open(self.path(key)) {
            Ok(mut f) => f.read_to_end(&mut bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        unframe(&key.name(), &bytes).map(Some)
    }

    fn keys(&self) -> io::Result<Vec<K>> {
        let mut keys = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            if let Some(k) = K::parse(&name.to_string_lossy()) {
                keys.push(k);
            }
        }
        keys.sort();
        Ok(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum K {
        A,
        N(u64),
    }

    impl Name for K {
        fn name(&self) -> String {
            match self {
                K::A => "a".into(),
                K::N(n) => format!("n-{n:020}"),
            }
        }
        fn parse(name: &str) -> Option<Self> {
            match name {
                "a" => Some(K::A),
                _ => {
                    let n = name.strip_prefix("n-")?;
                    (n.len() == 20 && n.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| n.parse().ok().map(K::N))
                        .flatten()
                }
            }
        }
    }

    #[cfg(unix)]
    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pqtr-durable-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[cfg(unix)]
    #[test]
    fn durable_file_store_keeps_records_and_refuses_damaged_ones() {
        let d = dir("keep");
        let mut s = FileStore::<K>::open(&d).unwrap();
        s.put(K::N(7), b"seven").unwrap();
        s.put(K::A, b"share").unwrap();
        s.put(K::A, b"consumed").unwrap();
        fs::write(d.join("n-00000000000000000009.tmp"), b"half a record").unwrap();
        fs::write(d.join("someone-else"), b"not ours").unwrap();
        let s = FileStore::<K>::open(&d).unwrap();
        assert!(!d.join("n-00000000000000000009.tmp").exists());
        assert_eq!(s.keys().unwrap(), vec![K::A, K::N(7)]);
        assert_eq!(s.get(K::A).unwrap().unwrap(), b"consumed");
        assert_eq!(s.get(K::N(8)).unwrap(), None);
        // Shortened by a crash of the file system, or flipped by the medium.
        let path = d.join(K::N(7).name());
        let full = fs::read(&path).unwrap();
        fs::write(&path, &full[..full.len() - 1]).unwrap();
        assert!(s.get(K::N(7)).is_err());
        let mut flipped = full.clone();
        flipped[full.len() - 33] ^= 1;
        fs::write(&path, &flipped).unwrap();
        assert!(s.get(K::N(7)).is_err());
        // A record copied over another's name.
        fs::copy(d.join(K::A.name()), &path).unwrap();
        assert!(s.get(K::N(7)).is_err());
        let mut s = s;
        s.delete(K::N(7)).unwrap();
        assert_eq!(s.get(K::N(7)).unwrap(), None);
        assert_eq!(K::parse("n-12"), None);
        fs::remove_dir_all(&d).unwrap();
    }

    /// A process killed after each step of a write, of a first record and of a replacement:
    /// the directory, opened again, holds the old record or the new one, whole, and nothing
    /// else of ours. Once the write has got past the rename and the store has been opened
    /// again, the old value is in no file, and the old file's own blocks hold zeros (a second
    /// hard link, `spy`, reads them: what a file system that writes in place still holds).
    #[cfg(unix)]
    #[test]
    fn durable_file_store_survives_a_kill_at_every_step() {
        let steps = [
            Step::Written,
            Step::Linked,
            Step::Renamed,
            Step::DirSynced,
            Step::Scrubbed,
            Step::Removed,
        ];
        for first in [true, false] {
            for step in steps {
                let d = dir(&format!("kill-{first}-{step:?}"));
                let mut s = FileStore::<K>::open(&d).unwrap();
                let old = b"old secret value";
                let spy = d.join("spy");
                if !first {
                    s.put(K::A, old).unwrap();
                    fs::hard_link(d.join(K::A.name()), &spy).unwrap();
                }
                s.stop_after(step);
                let stopped = s.put(K::A, b"new value").is_err();
                // A first record has no old copy: the write ends at the directory sync.
                assert_eq!(
                    stopped,
                    !first || step <= Step::DirSynced,
                    "{first} {step:?}"
                );
                drop(s);
                let s = FileStore::<K>::open(&d).unwrap();
                let got = s.get(K::A).unwrap();
                let renamed = step >= Step::Renamed;
                let want: Option<&[u8]> = match (first, renamed) {
                    (_, true) => Some(b"new value"),
                    (true, false) => None,
                    (false, false) => Some(old),
                };
                assert_eq!(got.as_deref(), want, "{first} {step:?}");
                let names: Vec<String> = fs::read_dir(&d)
                    .unwrap()
                    .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect();
                let ours: Vec<&String> = names.iter().filter(|n| *n != "spy").collect();
                assert!(ours.iter().all(|n| K::parse(n).is_some()), "{names:?}");
                if renamed {
                    for n in ours {
                        let bytes = fs::read(d.join(n)).unwrap();
                        assert!(!bytes.windows(old.len()).any(|w| w == old), "{step:?}");
                    }
                    if !first {
                        let blocks = fs::read(&spy).unwrap();
                        assert!(blocks.iter().all(|&b| b == 0), "{step:?}: the old blocks");
                    }
                }
                fs::remove_dir_all(&d).unwrap();
            }
        }
    }

    /// A file outside a store replaced as a record is: the new contents, readable by the owner
    /// only, the old blocks zeros, and an old copy a crash left behind scrubbed by the next call.
    #[cfg(unix)]
    #[test]
    fn durable_replace_file_scrubs_the_old_contents() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("replace");
        fs::create_dir_all(&d).unwrap();
        let key = d.join("seat.key");
        fs::write(&key, b"roots: secret").unwrap();
        let spy = d.join("spy");
        fs::hard_link(&key, &spy).unwrap();
        replace_file(&key, b"roots: none").unwrap();
        assert_eq!(fs::read(&key).unwrap(), b"roots: none");
        assert!(fs::read(&spy).unwrap().iter().all(|&b| b == 0));
        assert_eq!(
            fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // A crash after the rename, before the scrub: the old copy is still there.
        let stale = d.join("seat.key.old");
        fs::write(&stale, b"roots: secret").unwrap();
        fs::remove_file(&spy).unwrap();
        fs::hard_link(&stale, &spy).unwrap();
        replace_file(&key, b"roots: none, again").unwrap();
        assert!(!stale.exists());
        assert!(fs::read(&spy).unwrap().iter().all(|&b| b == 0));
        fs::remove_dir_all(&d).unwrap();
    }

    /// The memory store dies after the k-th write, refuses writes until revived, and a
    /// backup is independent of it.
    #[test]
    fn durable_mem_store_dies_where_it_is_told() {
        let s = MemStore::<K>::new();
        let mut w = s.clone();
        s.crash_after_writes(2);
        w.put(K::A, b"1").unwrap();
        assert!(!s.crashed());
        w.put(K::N(1), b"2").unwrap();
        assert!(s.crashed());
        assert!(w.put(K::N(2), b"3").is_err());
        assert_eq!(s.keys().unwrap(), vec![K::A, K::N(1)]);
        let backup = s.snapshot();
        s.revive();
        w.delete(K::A).unwrap();
        assert_eq!(backup.keys().unwrap(), vec![K::A, K::N(1)]);
        s.crash_after_writes(0);
        assert!(s.crashed() && w.put(K::A, b"x").is_err());
        s.revive();
        s.crash_after(|k| k == K::N(5));
        w.put(K::N(4), b"").unwrap();
        w.put(K::N(5), b"").unwrap();
        assert!(s.crashed());
        s.revive();
        s.fail_writes();
        assert!(w.put(K::A, b"").is_err());
        assert_eq!(s.puts(), 5);
        let mut rec = Record::new(&mut w, K::A);
        assert!(rec.persist(b"state").is_err());
    }

    /// The harness tries the run with no crash and a crash at each write point, and a scenario
    /// that writes the state of a counter before it gives each number out never gives out one
    /// number twice across a restart.
    #[test]
    fn durable_every_crash_point_finds_a_reuse() {
        // `careful`: the counter is persisted before the number leaves; otherwise after.
        let scenario = |careful: bool, crash: Option<u64>| -> (u64, bool) {
            let s = MemStore::<K>::new();
            if let Some(k) = crash {
                s.crash_after_writes(k);
            }
            let mut given = vec![];
            let mut next = 0u64;
            let mut w = s.clone();
            let mut restarted = false;
            while given.len() < 4 {
                let n = next;
                let ok = if careful {
                    let ok = w.put(K::A, &(n + 1).to_le_bytes()).is_ok();
                    if ok {
                        given.push(n);
                    }
                    ok
                } else {
                    given.push(n);
                    w.put(K::A, &(n + 1).to_le_bytes()).is_ok()
                };
                next += 1;
                if !ok || s.crashed() {
                    // The process dies; a new one reads the counter.
                    assert!(!restarted);
                    restarted = true;
                    s.revive();
                    next = s
                        .get(K::A)
                        .unwrap()
                        .map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()));
                }
            }
            let mut sorted = given.clone();
            sorted.sort();
            sorted.dedup();
            (s.puts(), sorted.len() == given.len())
        };
        let mut reused = false;
        let tried = every_crash_point(|crash| {
            let (writes, unique) = scenario(true, crash);
            assert!(unique, "careful: {crash:?}");
            reused |= !scenario(false, crash).1;
            writes
        });
        assert!(tried >= 5);
        assert!(reused, "the careless order reuses a number at some point");
    }
}
