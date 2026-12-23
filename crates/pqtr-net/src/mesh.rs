//! Authenticated links between the validators of a committee, over TCP.
//!
//! One thread per process owns every socket ([Mesh::start]). Of each pair
//! the higher seat dials, and dials again with growing pauses for as long
//! as the mesh lives. The caller sees bounded queues:
//!
//! - [Mesh::send] queues a frame for one peer, or says at once that the peer
//!   is down or its queue full. It never waits, so a slow peer costs the
//!   others nothing. [Event::Room] follows when a full queue has drained to
//!   half.
//! - What peers send waits in a queue per peer, served in turn. When a
//!   peer's queue is full its socket is not read, and TCP stops the peer.
//!
//! A frame accepted by `send` is delivered in order or its connection
//! ends; frames under way when a connection ends are lost. Whoever needs
//! them delivered offers them again after [Event::Up]: `host` does.
use crate::frame::{self, Opener, Sealer};
use crate::handshake::{self, ACCEPT_LEN, Accepting, CONFIRM_LEN, Dialing, HELLO_LEN, Me};
use crate::shape::Shape;
use pqtr_core::{
    Hash,
    sig::{SigningKey, VerifyKey},
};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Frame categories below this are the caller's.
pub const CATEGORIES: usize = 16;
const HEARTBEAT: u8 = 255;

/// Sealed bytes waiting for a socket, beyond which no more are sealed.
const SEALED: usize = 256 << 10;
const READ: usize = 256 << 10;

#[derive(Clone)]
pub struct Limits {
    /// The longest body of a frame.
    pub body: usize,
    /// Bytes queued to one peer. A single frame may exceed it.
    pub outgoing: usize,
    /// Bytes from one peer that the caller has not taken.
    pub incoming: usize,
    pub heartbeat: Duration,
    /// A connection on which nothing arrives for this long is dead.
    pub silence: Duration,
    pub handshake: Duration,
    /// Connections that have not said who they are: the newest pushes out
    /// the oldest.
    pub strangers: usize,
    /// Connections that have named a seat that may dial this one and been
    /// answered, per seat named, until they prove it. A Hello is not
    /// authenticated, so these are not strangers either way: they are kept
    /// apart, and a flood of connections that say nothing does not reach
    /// them. The newest for a seat pushes out the oldest for that seat.
    pub accepting: usize,
    /// The first and the longest pause before dialing again.
    pub redial: (Duration, Duration),
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            body: 64 << 20,
            outgoing: 64 << 20,
            incoming: 32 << 20,
            heartbeat: Duration::from_secs(1),
            silence: Duration::from_secs(5),
            handshake: Duration::from_secs(5),
            strangers: 256,
            accepting: 4,
            redial: (Duration::from_millis(50), Duration::from_secs(1)),
        }
    }
}

pub struct Config {
    /// Names the committee; validators of another network are refused.
    pub network: Hash,
    pub seat: u32,
    pub key: Arc<SigningKey>,
    pub keys: Vec<VerifyKey>,
    pub listen: SocketAddr,
    /// Where to dial each seat. Only lower seats are dialed; None is not.
    pub peers: Vec<Option<SocketAddr>>,
    pub limits: Limits,
    pub shape: Shape,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A new authenticated connection. Nothing sent before it is on its way.
    Up(u32),
    Down(u32),
    Frame {
        from: u32,
        category: u8,
        body: Vec<u8>,
    },
    /// The queue to this peer was full and has room again.
    Room(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// No such peer, or this validator itself.
    Peer,
    Down,
    Full,
    /// Longer than [Limits::body], or a category that is not the caller's.
    Frame,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flow {
    pub frames: u64,
    /// Bodies, without what framing adds.
    pub bytes: u64,
}

impl Flow {
    fn add(&mut self, bytes: usize) {
        self.frames += 1;
        self.bytes += bytes as u64;
    }

    pub fn plus(self, o: Self) -> Self {
        Self {
            frames: self.frames + o.frames,
            bytes: self.bytes + o.bytes,
        }
    }
}

/// What passed between this validator and one peer. The wire counts are
/// bytes handed to and taken from the sockets, handshakes and heartbeats
/// included, TCP and IP headers not.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    pub sent: [Flow; CATEGORIES],
    pub received: [Flow; CATEGORIES],
    pub wire_sent: u64,
    pub wire_received: u64,
    pub heartbeats: u64,
    /// Connections established.
    pub connections: u64,
    /// Frames accepted by `send` and never written to a socket.
    pub lost: u64,
    /// How often a full queue refused a frame.
    pub full: u64,
    /// Connections ended because of what the peer sent.
    pub violations: u64,
}

struct Queued {
    release: Instant,
    category: u8,
    body: Arc<[u8]>,
}

struct Slot {
    up: bool,
    out: VecDeque<Queued>,
    out_bytes: usize,
    was_full: bool,
    last_release: Instant,
    inbox: VecDeque<(u8, Vec<u8>)>,
    in_bytes: usize,
    counters: Counters,
}

struct State {
    slots: Vec<Slot>,
    events: VecDeque<Event>,
    turn: usize,
    uplink_free: Instant,
    strangers_refused: u64,
    random: u64,
    stop: Option<Instant>,
}

struct Shared {
    state: Mutex<State>,
    arrived: Condvar,
    /// The reactor has been told to look again.
    woken: AtomicBool,
    wake: UnixStream,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("the other thread did not panic")
    }

    fn wake(&self) {
        if !self.woken.swap(true, Ordering::AcqRel) {
            let _ = (&self.wake).write(&[1]);
        }
    }
}

pub struct Mesh {
    shared: Arc<Shared>,
    seat: u32,
    n: usize,
    body: usize,
    outgoing: usize,
    incoming: usize,
    shape: Arc<Shape>,
    address: SocketAddr,
    reactor: Option<JoinHandle<()>>,
}

/// Loopback, or an address that is not routed on the public internet.
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_loopback() || a.is_private(),
        IpAddr::V6(a) => a.is_loopback() || a.is_unique_local(),
    }
}

pub fn unix_ms() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| d.as_millis() as u64)
}

impl Mesh {
    /// Bind the listener and start dialing. Refuses to listen on an address
    /// of the public internet, or on all addresses.
    pub fn start(cfg: Config) -> io::Result<Self> {
        let n = cfg.keys.len();
        if !is_private(cfg.listen.ip()) {
            let why = "the listener's address is not a private one";
            return Err(io::Error::new(ErrorKind::InvalidInput, why));
        }
        if cfg.seat as usize >= n || cfg.peers.len() != n {
            let why = "the seat or the peers do not fit the keys";
            return Err(io::Error::new(ErrorKind::InvalidInput, why));
        }
        let listener = TcpListener::bind(cfg.listen)?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let (wake, woken) = UnixStream::pair()?;
        wake.set_nonblocking(true)?;
        woken.set_nonblocking(true)?;
        let now = Instant::now();
        let slot = |_| Slot {
            up: false,
            out: VecDeque::new(),
            out_bytes: 0,
            was_full: false,
            last_release: now,
            inbox: VecDeque::new(),
            in_bytes: 0,
            counters: Counters::default(),
        };
        let mut seed = [0; 8];
        getrandom::fill(&mut seed).map_err(|_| io::Error::other("no randomness"))?;
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                slots: (0..n).map(slot).collect(),
                events: VecDeque::new(),
                turn: 0,
                uplink_free: now,
                strangers_refused: 0,
                random: u64::from_le_bytes(seed),
                stop: None,
            }),
            arrived: Condvar::new(),
            woken: AtomicBool::new(false),
            wake,
        });
        let shape = Arc::new(cfg.shape.clone());
        let mut mesh = Self {
            shared: shared.clone(),
            seat: cfg.seat,
            n,
            body: cfg.limits.body,
            outgoing: cfg.limits.outgoing,
            incoming: cfg.limits.incoming,
            shape: shape.clone(),
            address,
            reactor: None,
        };
        let reactor = Reactor {
            links: (0..n)
                .map(|_| Dial::new(now, cfg.limits.redial.0))
                .collect(),
            open: (0..n).map(|_| None).collect(),
            half: vec![],
            scratch: vec![0; READ],
            cfg,
            shape,
            shared,
            listener,
            woken,
        };
        let thread = std::thread::Builder::new().name("mesh".into());
        mesh.reactor = Some(thread.spawn(move || reactor.run())?);
        Ok(mesh)
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn seat(&self) -> u32 {
        self.seat
    }

    pub fn n(&self) -> usize {
        self.n
    }

    /// Queue a frame for one peer. Does not wait.
    pub fn send(&self, to: u32, category: u8, body: Arc<[u8]>) -> Result<(), SendError> {
        if body.len() > self.body || category as usize >= CATEGORIES {
            return Err(SendError::Frame);
        }
        if to == self.seat || to as usize >= self.n {
            return Err(SendError::Peer);
        }
        let now = Instant::now();
        let mut state = self.shared.state();
        let State {
            slots,
            uplink_free,
            random,
            ..
        } = &mut *state;
        let slot = &mut slots[to as usize];
        if !slot.up {
            return Err(SendError::Down);
        }
        let len = body.len() + frame::OVERHEAD;
        if slot.out_bytes > 0 && slot.out_bytes + len > self.outgoing {
            slot.was_full = true;
            slot.counters.full += 1;
            return Err(SendError::Full);
        }
        let mut draw = || {
            *random = random.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = *random;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)) as f64 / 2f64.powi(64)
        };
        *uplink_free = (*uplink_free).max(now) + self.shape.sending(len);
        let arrives = *uplink_free + self.shape.travel(to, len, &mut draw);
        slot.last_release = slot.last_release.max(arrives);
        slot.out.push_back(Queued {
            release: slot.last_release,
            category,
            body,
        });
        slot.out_bytes += len;
        drop(state);
        self.shared.wake();
        Ok(())
    }

    /// Send to everybody else, one link at a time. Returns the peers that
    /// did not take it.
    pub fn broadcast(&self, category: u8, body: &Arc<[u8]>) -> Vec<(u32, SendError)> {
        let others = (0..self.n as u32).filter(|s| *s != self.seat);
        others
            .filter_map(|s| Some((s, self.send(s, category, body.clone()).err()?)))
            .collect()
    }

    /// The next event, waiting until the deadline at most.
    pub fn receive(&self, until: Instant) -> Option<Event> {
        let mut state = self.shared.state();
        loop {
            if let Some(e) = state.events.pop_front() {
                return Some(e);
            }
            for k in 0..self.n {
                let from = (state.turn + k) % self.n;
                let Some((category, body)) = state.slots[from].inbox.pop_front() else {
                    continue;
                };
                state.turn = from + 1;
                let slot = &mut state.slots[from];
                let was = slot.in_bytes;
                slot.in_bytes -= body.len() + frame::OVERHEAD;
                let reopened = was >= self.incoming && slot.in_bytes < self.incoming;
                drop(state);
                if reopened {
                    self.shared.wake();
                }
                let from = from as u32;
                return Some(Event::Frame {
                    from,
                    category,
                    body,
                });
            }
            let left = until.checked_duration_since(Instant::now())?;
            if left.is_zero() {
                return None;
            }
            let woken = self.shared.arrived.wait_timeout(state, left);
            state = woken.expect("the other thread did not panic").0;
        }
    }

    pub fn is_up(&self, peer: u32) -> bool {
        let state = self.shared.state();
        state.slots.get(peer as usize).is_some_and(|s| s.up)
    }

    /// Per seat; this validator's own entry stays empty.
    pub fn counters(&self) -> Vec<Counters> {
        let state = self.shared.state();
        state.slots.iter().map(|s| s.counters.clone()).collect()
    }

    /// Connections that ended before they said who they were.
    pub fn strangers_refused(&self) -> u64 {
        self.shared.state().strangers_refused
    }

    /// Write what is queued, for at most this long, and close every socket.
    /// The counters stay readable.
    pub fn linger(&mut self, flush: Duration) {
        self.shared.state().stop = Some(Instant::now() + flush);
        self.shared.wake();
        if let Some(t) = self.reactor.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Mesh {
    fn drop(&mut self) {
        if self.reactor.is_some() {
            self.linger(Duration::ZERO);
        }
    }
}

/// When to dial a peer.
struct Dial {
    next: Instant,
    pause: Duration,
    /// A connection attempt is under way.
    busy: bool,
}

impl Dial {
    fn new(now: Instant, pause: Duration) -> Self {
        Self {
            next: now,
            pause,
            busy: false,
        }
    }

    fn failed(&mut self, longest: Duration) {
        self.busy = false;
        self.next = Instant::now() + self.pause;
        self.pause = (self.pause * 2).min(longest);
    }
}

/// A socket with what has been read and not used, and what is to be written.
struct Pipe {
    stream: TcpStream,
    read: Vec<u8>,
    write: Vec<u8>,
    written: usize,
    /// Bytes through the socket not yet in a peer's counters.
    count: (u64, u64),
}

impl Pipe {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            read: vec![],
            write: vec![],
            written: 0,
            count: (0, 0),
        }
    }

    fn unwritten(&self) -> usize {
        self.write.len() - self.written
    }

    fn flush(&mut self) -> io::Result<()> {
        while self.unwritten() > 0 {
            match self.stream.write(&self.write[self.written..]) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(k) => {
                    self.written += k;
                    self.count.0 += k as u64;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        if self.unwritten() == 0 {
            self.write.clear();
            self.written = 0;
        }
        Ok(())
    }

    /// Read once. Ok(false) if there was nothing.
    fn fill(&mut self, scratch: &mut [u8]) -> io::Result<bool> {
        match self.stream.read(scratch) {
            Ok(0) => Err(ErrorKind::UnexpectedEof.into()),
            Ok(k) => {
                self.read.extend_from_slice(&scratch[..k]);
                self.count.1 += k as u64;
                Ok(true)
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    /// Take the first `N` bytes read, if they are there.
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let out = self.read.first_chunk::<N>().copied()?;
        self.read.drain(..N);
        Some(out)
    }
}

enum Stage {
    /// Dialed; the socket is not connected yet.
    Connecting,
    Dialed(Box<Dialing>),
    /// Accepted; no Hello yet.
    Stranger,
    Accepted(Accepting),
}

/// A connection before both ends have proved who they are.
struct Half {
    pipe: Pipe,
    stage: Stage,
    /// The peer, if this end dialed.
    dialed: Option<u32>,
    deadline: Instant,
}

struct Open {
    pipe: Pipe,
    seal: Sealer,
    unseal: Opener,
    heard: Instant,
    spoke: Instant,
    /// Whether its socket was read when last polled.
    reading: bool,
}

/// Why a connection ended.
enum End {
    /// The socket, or silence.
    Lost,
    /// Bytes that no honest peer sends.
    Violation,
}

impl From<io::Error> for End {
    fn from(_: io::Error) -> Self {
        End::Lost
    }
}

struct Reactor {
    cfg: Config,
    shape: Arc<Shape>,
    shared: Arc<Shared>,
    listener: TcpListener,
    woken: UnixStream,
    links: Vec<Dial>,
    open: Vec<Option<Open>>,
    half: Vec<Half>,
    scratch: Vec<u8>,
}

/// A connect that does not block. Its outcome shows when the socket is
/// writable.
fn connect(to: SocketAddr) -> io::Result<TcpStream> {
    use rustix::net::{AddressFamily, SocketType, connect, socket};
    let family = match to {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let fd = socket(family, SocketType::STREAM, None)?;
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
    let stream = TcpStream::from(fd);
    stream.set_nonblocking(true)?;
    match connect(&stream, &to) {
        Ok(()) | Err(rustix::io::Errno::INPROGRESS) => Ok(stream),
        Err(e) => Err(e.into()),
    }
}

impl Reactor {
    fn me(cfg: &Config) -> Me<'_> {
        Me {
            network: &cfg.network,
            seat: cfg.seat,
            key: &cfg.key,
        }
    }

    fn cut(&self, peer: usize) -> bool {
        !self.shape.cuts.is_empty() && self.shape.cut(self.cfg.seat, peer as u32, unix_ms())
    }

    fn run(mut self) {
        loop {
            let now = Instant::now();
            let stop = self.shared.state().stop;
            if let Some(until) = stop {
                let idle = {
                    let state = self.shared.state();
                    state.slots.iter().all(|s| s.out.is_empty())
                };
                let written = self.open.iter().flatten().all(|o| o.pipe.unwritten() == 0);
                if now >= until || (idle && written) {
                    self.part();
                    return;
                }
            }
            self.dial(now);
            let next = self.write(now);
            self.wait(next.min(stop.unwrap_or(next)));
        }
    }

    /// End every connection so that what was written arrives: a socket
    /// that closes with unread input resets the connection, and the peer
    /// may lose what it had not read yet.
    fn part(&mut self) {
        let end = Instant::now() + Duration::from_millis(500);
        let mut open: Vec<Pipe> = self
            .open
            .iter_mut()
            .filter_map(|o| Some(o.take()?.pipe))
            .collect();
        for p in &open {
            let _ = p.stream.shutdown(std::net::Shutdown::Write);
        }
        while !open.is_empty() && Instant::now() < end {
            open.retain_mut(|p| {
                p.read.clear();
                p.fill(&mut self.scratch).is_ok()
            });
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Start the connections that are due.
    fn dial(&mut self, now: Instant) {
        for peer in 0..self.cfg.seat as usize {
            let Some(to) = self.cfg.peers[peer] else {
                continue;
            };
            let due = !self.links[peer].busy && self.links[peer].next <= now;
            if self.open[peer].is_some() || !due || self.cut(peer) {
                continue;
            }
            match connect(to) {
                Ok(stream) => {
                    self.links[peer].busy = true;
                    self.half.push(Half {
                        pipe: Pipe::new(stream),
                        stage: Stage::Connecting,
                        dialed: Some(peer as u32),
                        deadline: now + self.cfg.limits.handshake,
                    });
                }
                Err(_) => self.links[peer].failed(self.cfg.limits.redial.1),
            }
        }
    }

    /// Seal and write what is due. Returns when to look again.
    fn write(&mut self, now: Instant) -> Instant {
        let mut next = now + Duration::from_millis(100);
        for peer in 0..self.open.len() {
            let cut = self.cut(peer);
            let Some(open) = &mut self.open[peer] else {
                continue;
            };
            if cut {
                continue;
            }
            let result = loop {
                let mut due = vec![];
                let mut room = false;
                let waiting = open.pipe.unwritten();
                let mut bytes = waiting;
                {
                    let mut state = self.shared.state();
                    let slot = &mut state.slots[peer];
                    while bytes < SEALED {
                        match slot.out.front() {
                            Some(q) if q.release <= now => {}
                            Some(q) => {
                                next = next.min(q.release);
                                break;
                            }
                            None => break,
                        }
                        let Some(q) = slot.out.pop_front() else {
                            break;
                        };
                        let len = q.body.len() + frame::OVERHEAD;
                        slot.out_bytes -= len;
                        slot.counters.sent[q.category as usize].add(q.body.len());
                        bytes += len;
                        due.push(q);
                    }
                    if slot.was_full && slot.out_bytes <= self.cfg.limits.outgoing / 2 {
                        slot.was_full = false;
                        room = true;
                        state.events.push_back(Event::Room(peer as u32));
                    }
                }
                if room {
                    self.shared.arrived.notify_all();
                }
                if due.is_empty()
                    && open.pipe.unwritten() == 0
                    && now.duration_since(open.spoke) >= self.cfg.limits.heartbeat
                {
                    open.seal.seal(HEARTBEAT, &[], &mut open.pipe.write);
                    self.shared.state().slots[peer].counters.heartbeats += 1;
                    open.spoke = now;
                }
                // With the buffer full from last time nothing was taken, but
                // there may be more once it has gone out.
                let more = !due.is_empty() || waiting >= SEALED;
                for q in due {
                    open.seal.seal(q.category, &q.body, &mut open.pipe.write);
                    open.spoke = now;
                }
                let result = open.pipe.flush();
                if result.is_err() || !more || open.pipe.unwritten() > 0 {
                    break result;
                }
            };
            if result.is_err() {
                self.end(peer, End::Lost);
            }
        }
        next
    }

    /// Wait for the sockets, and serve them.
    fn wait(&mut self, until: Instant) {
        let quiet: Vec<bool> = (0..self.open.len()).map(|p| self.cut(p)).collect();
        let full: Vec<bool> = {
            let state = self.shared.state();
            let full = |s: &Slot| s.in_bytes >= self.cfg.limits.incoming;
            state.slots.iter().map(full).collect()
        };
        let mut peers = vec![];
        for (p, open) in self.open.iter_mut().enumerate() {
            if let Some(o) = open {
                // Silence counts only while this end listens.
                let reading = !full[p];
                if reading && !o.reading {
                    o.heard = Instant::now();
                }
                o.reading = reading;
                peers.push(p);
            }
        }
        let mut fds = vec![
            PollFd::new(&self.woken, PollFlags::IN),
            PollFd::new(&self.listener, PollFlags::IN),
        ];
        for &p in &peers {
            let Some(o) = &self.open[p] else { continue };
            let mut f = PollFlags::empty();
            f.set(PollFlags::IN, o.reading && !quiet[p]);
            f.set(PollFlags::OUT, o.pipe.unwritten() > 0 && !quiet[p]);
            fds.push(PollFd::new(&o.pipe.stream, f));
        }
        for h in &self.half {
            let out = matches!(h.stage, Stage::Connecting) || h.pipe.unwritten() > 0;
            let f = if out {
                PollFlags::OUT
            } else {
                PollFlags::empty()
            };
            let f = f | PollFlags::IN;
            fds.push(PollFd::new(&h.pipe.stream, f));
        }
        let left = until.saturating_duration_since(Instant::now());
        let spec = Timespec {
            tv_sec: left.as_secs() as i64,
            tv_nsec: i64::from(left.subsec_nanos()) as _,
        };
        let _ = poll(&mut fds, Some(&spec));
        let ready: Vec<PollFlags> = fds.iter().map(PollFd::revents).collect();
        drop(fds);

        if !ready[0].is_empty() {
            let mut b = [0; 64];
            while matches!((&self.woken).read(&mut b), Ok(k) if k > 0) {}
            self.shared.woken.store(false, Ordering::Release);
        }
        let end = |f: PollFlags| f.intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL);
        let now = Instant::now();
        for (k, &p) in peers.iter().enumerate() {
            let f = ready[2 + k];
            let result = if quiet[p] {
                Ok(())
            } else if f.contains(PollFlags::IN) {
                self.read(p)
            } else if end(f) {
                Err(End::Lost)
            } else {
                Ok(())
            };
            let silent = |o: &Open| {
                let listening = o.reading || quiet[p];
                listening && now.saturating_duration_since(o.heard) > self.cfg.limits.silence
            };
            let silent = self.open[p].as_ref().is_some_and(silent);
            match result {
                Err(e) => self.end(p, e),
                Ok(()) if silent => self.end(p, End::Lost),
                Ok(()) => {}
            }
        }
        let halves = std::mem::take(&mut self.half);
        for (k, h) in halves.into_iter().enumerate() {
            let f = ready[2 + peers.len() + k];
            self.shake(h, !f.is_empty(), now);
        }
        self.trim_accepting();
        if !ready[1].is_empty() {
            self.accept(now);
        }
    }

    /// At most `accepting` answered connections per seat named, the newest.
    fn trim_accepting(&mut self) {
        let named = |h: &Half| match &h.stage {
            Stage::Accepted(state) => Some(state.peer),
            _ => None,
        };
        let mut seen: BTreeMap<u32, usize> = BTreeMap::new();
        let mut keep = vec![true; self.half.len()];
        // Newest first: the latest deadline.
        let mut order: Vec<usize> = (0..self.half.len()).collect();
        order.sort_by_key(|&k| std::cmp::Reverse(self.half[k].deadline));
        for k in order {
            if let Some(peer) = named(&self.half[k]) {
                let n = seen.entry(peer).or_default();
                *n += 1;
                keep[k] = *n <= self.cfg.limits.accepting;
            }
        }
        let mut k = 0;
        let before = self.half.len();
        self.half.retain(|_| {
            k += 1;
            keep[k - 1]
        });
        self.shared.state().strangers_refused += (before - self.half.len()) as u64;
    }

    fn accept(&mut self, now: Instant) {
        while let Ok((stream, _)) = self.listener.accept() {
            if stream.set_nonblocking(true).is_err() {
                continue;
            }
            // Room for the newest: the oldest that has not said who it is goes.
            let stranger = |h: &Half| matches!(h.stage, Stage::Stranger);
            if self.half.iter().filter(|h| stranger(h)).count() >= self.cfg.limits.strangers
                && let Some(oldest) = self.half.iter().position(stranger)
            {
                self.half.remove(oldest);
                self.shared.state().strangers_refused += 1;
            }
            self.half.push(Half {
                pipe: Pipe::new(stream),
                stage: Stage::Stranger,
                dialed: None,
                deadline: now + self.cfg.limits.handshake,
            });
        }
    }

    fn read(&mut self, peer: usize) -> Result<(), End> {
        let Some(open) = &mut self.open[peer] else {
            return Ok(());
        };
        if !open.pipe.fill(&mut self.scratch)? {
            return Ok(());
        }
        open.heard = Instant::now();
        self.unseal(peer)
    }

    fn unseal(&mut self, peer: usize) -> Result<(), End> {
        let Some(open) = &mut self.open[peer] else {
            return Ok(());
        };
        let (mut at, mut frames) = (0, vec![]);
        let result = loop {
            match open.unseal.open(&open.pipe.read[at..]) {
                Ok(Some((category, body, len))) => {
                    at += len;
                    if (category as usize) < CATEGORIES {
                        frames.push((category, body));
                    } else if category != HEARTBEAT || !body.is_empty() {
                        break Err(End::Violation);
                    }
                }
                Ok(None) => break Ok(()),
                Err(_) => break Err(End::Violation),
            }
        };
        open.pipe.read.drain(..at);
        let count = std::mem::take(&mut open.pipe.count);
        let mut state = self.shared.state();
        let slot = &mut state.slots[peer];
        slot.counters.wire_sent += count.0;
        slot.counters.wire_received += count.1;
        let arrived = !frames.is_empty();
        for (category, body) in frames {
            slot.counters.received[category as usize].add(body.len());
            slot.in_bytes += body.len() + frame::OVERHEAD;
            slot.inbox.push_back((category, body));
        }
        drop(state);
        if arrived {
            self.shared.arrived.notify_all();
        }
        result
    }

    fn end(&mut self, peer: usize, why: End) {
        let Some(open) = self.open[peer].take() else {
            return;
        };
        let mut state = self.shared.state();
        let slot = &mut state.slots[peer];
        slot.counters.wire_sent += open.pipe.count.0;
        slot.counters.wire_received += open.pipe.count.1;
        slot.counters.lost += slot.out.len() as u64;
        slot.counters.violations += u64::from(matches!(why, End::Violation));
        slot.out.clear();
        slot.out_bytes = 0;
        slot.was_full = false;
        slot.up = false;
        state.events.push_back(Event::Down(peer as u32));
        drop(state);
        self.shared.arrived.notify_all();
        self.links[peer].failed(self.cfg.limits.redial.1);
    }

    /// Take a connection one step through the handshake, and keep it unless
    /// it failed or is open now.
    fn shake(&mut self, mut h: Half, ready: bool, now: Instant) {
        let peer_cut = h.dialed.is_some_and(|p| self.cut(p as usize));
        let outcome = if now > h.deadline || peer_cut {
            Err(End::Lost)
        } else if ready {
            self.step(&mut h)
        } else {
            Ok(None)
        };
        match outcome {
            Ok(None) => self.half.push(h),
            Ok(Some((peer, keys))) => self.establish(peer as usize, h, &keys),
            Err(why) => match h.dialed {
                Some(p) => {
                    let mut state = self.shared.state();
                    let c = &mut state.slots[p as usize].counters;
                    c.violations += u64::from(matches!(why, End::Violation));
                    c.wire_sent += h.pipe.count.0;
                    c.wire_received += h.pipe.count.1;
                    drop(state);
                    self.links[p as usize].failed(self.cfg.limits.redial.1);
                }
                None => self.shared.state().strangers_refused += 1,
            },
        }
    }

    fn step(&mut self, h: &mut Half) -> Result<Option<(u32, handshake::Keys)>, End> {
        let me = Self::me(&self.cfg);
        if matches!(h.stage, Stage::Connecting) {
            if let Some(e) = h.pipe.stream.take_error()? {
                return Err(e.into());
            }
            if h.pipe.stream.peer_addr().is_err() {
                return Ok(None);
            }
            h.pipe.stream.set_nodelay(true)?;
            let to = h.dialed.ok_or(End::Lost)?;
            let (hello, state) = handshake::dial(me, to);
            h.pipe.write = hello;
            h.stage = Stage::Dialed(Box::new(state));
        }
        h.pipe.flush()?;
        while h.pipe.fill(&mut self.scratch)? {
            // An honest peer sends nothing beyond a handshake message and
            // the frames right after it.
            if h.pipe.read.len() > ACCEPT_LEN + READ {
                break;
            }
        }
        match std::mem::replace(&mut h.stage, Stage::Stranger) {
            Stage::Connecting => Ok(None),
            Stage::Dialed(state) => {
                let peer = h.dialed.ok_or(End::Lost)?;
                let Some(answer) = h.pipe.take::<ACCEPT_LEN>() else {
                    h.stage = Stage::Dialed(state);
                    return Ok(None);
                };
                let key = &self.cfg.keys[peer as usize];
                let (confirm, keys) = state
                    .accepted(me, key, &answer)
                    .map_err(|_| End::Violation)?;
                h.pipe.write.extend(confirm);
                h.pipe.flush()?;
                Ok(Some((peer, keys)))
            }
            Stage::Stranger => {
                if !handshake::plausible(&h.pipe.read) {
                    return Err(End::Violation);
                }
                let Some(hello) = h.pipe.take::<HELLO_LEN>() else {
                    return Ok(None);
                };
                let n = self.cfg.keys.len() as u32;
                let may_dial = |p: u32| p > self.cfg.seat && p < n;
                let (answer, state) =
                    handshake::accept(me, &hello, may_dial).map_err(|_| End::Violation)?;
                if self.cut(state.peer as usize) {
                    return Err(End::Lost);
                }
                h.pipe.write.extend(answer);
                h.pipe.flush()?;
                h.stage = Stage::Accepted(state);
                Ok(None)
            }
            Stage::Accepted(state) => {
                let Some(confirm) = h.pipe.take::<CONFIRM_LEN>() else {
                    h.stage = Stage::Accepted(state);
                    return Ok(None);
                };
                let peer = state.peer;
                let key = &self.cfg.keys[peer as usize];
                let keys = state.confirmed(key, &confirm).map_err(|_| End::Violation)?;
                h.pipe.stream.set_nodelay(true)?;
                Ok(Some((peer, keys)))
            }
        }
    }

    /// The peer is who it says. A new connection replaces the one before:
    /// its other end is gone, or the peer would not have dialed.
    fn establish(&mut self, peer: usize, h: Half, keys: &handshake::Keys) {
        self.end(peer, End::Lost);
        let now = Instant::now();
        self.links[peer] = Dial::new(now, self.cfg.limits.redial.0);
        self.open[peer] = Some(Open {
            pipe: h.pipe,
            seal: Sealer::new(&keys.send),
            unseal: Opener::new(&keys.receive, self.cfg.limits.body),
            heard: now,
            spoke: now,
            reading: true,
        });
        let mut state = self.shared.state();
        let slot = &mut state.slots[peer];
        slot.up = true;
        slot.last_release = now;
        slot.counters.connections += 1;
        state.events.push_back(Event::Up(peer as u32));
        drop(state);
        self.shared.arrived.notify_all();
        // Frames may have come with the last handshake message.
        if let Err(e) = self.unseal(peer) {
            self.end(peer, e);
        }
    }
}
