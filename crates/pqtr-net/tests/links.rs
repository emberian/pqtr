//! The links on loopback: delivery, a slow peer, a dropped connection,
//! peers that send garbage, impostors, emulated delay and a partition.
use pqtr_core::{keccak, sig};
use pqtr_net::handshake::{self, ACCEPT_LEN, HELLO_LEN, Me};
use pqtr_net::mesh::{Config, Counters, Event, Limits, Mesh, SendError, unix_ms};
use pqtr_net::shape::{Cut, Link, Shape};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MS: Duration = Duration::from_millis(1);
const NETWORK: [u8; 32] = [3; 32];

fn key(seat: u32) -> (sig::VerifyKey, sig::SigningKey) {
    sig::keygen(&keccak(&[b"link test", &seat.to_le_bytes()]))
}

fn limits() -> Limits {
    Limits {
        body: 1 << 20,
        outgoing: 4 << 20,
        incoming: 2 << 20,
        heartbeat: 100 * MS,
        silence: 2000 * MS,
        handshake: 2000 * MS,
        redial: (10 * MS, 100 * MS),
        ..Limits::default()
    }
}

fn start(
    seat: u32,
    n: u32,
    listen: SocketAddr,
    peers: Vec<Option<SocketAddr>>,
    shape: Shape,
    limits: Limits,
) -> Mesh {
    Mesh::start(Config {
        network: NETWORK,
        seat,
        key: Arc::new(key(seat).1),
        keys: (0..n).map(|s| key(s).0).collect(),
        listen,
        peers,
        limits,
        shape,
    })
    .unwrap()
}

const ANY: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);

/// Each dials the lower seats, whose addresses are known by then.
fn mesh(n: u32, shape: impl Fn(u32) -> Shape) -> Vec<Mesh> {
    mesh_with(n, shape, limits())
}

fn mesh_with(n: u32, shape: impl Fn(u32) -> Shape, limits: Limits) -> Vec<Mesh> {
    let mut all: Vec<Mesh> = vec![];
    for seat in 0..n {
        let mut peers: Vec<_> = all.iter().map(|m| Some(m.address())).collect();
        peers.resize(n as usize, None);
        all.push(start(seat, n, ANY, peers, shape(seat), limits.clone()));
    }
    all
}

/// Wait for the first event that `f` accepts; frames before it are lost.
fn until<T>(m: &Mesh, f: impl Fn(&Event) -> Option<T>) -> T {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let e = m.receive(end).expect("an event within 20 s");
        if let Some(x) = f(&e) {
            return x;
        }
    }
}

fn up(m: &Mesh, peer: u32) {
    until(m, |e| (*e == Event::Up(peer)).then_some(()));
}

fn frame(m: &Mesh) -> (u32, u8, Vec<u8>) {
    until(m, |e| match e {
        Event::Frame {
            from,
            category,
            body,
        } => Some((*from, *category, body.clone())),
        _ => None,
    })
}

fn eventually(what: &str, f: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !f() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(5 * MS);
    }
}

#[test]
fn a_broadcast_reaches_everybody_once_and_is_counted() {
    let all = mesh(5, |_| Shape::default());
    for m in &all {
        eventually("links", || (0..5).all(|p| p == m.seat() || m.is_up(p)));
    }
    let big: Arc<[u8]> = vec![7; 1 << 18].into();
    for m in &all {
        assert_eq!(m.broadcast(1, &vec![m.seat() as u8; 100].into()), []);
        assert_eq!(m.broadcast(2, &big), []);
    }
    for m in &all {
        let mut got: Vec<_> = (0..8)
            .map(|_| frame(m))
            .map(|(f, c, b)| (f, c, b.len(), b[0]))
            .collect();
        got.sort();
        let others = (0..5).filter(|s| *s != m.seat());
        let want: Vec<_> = others
            .flat_map(|s| [(s, 1, 100, s as u8), (s, 2, 1 << 18, 7)])
            .collect();
        assert_eq!(got, want);
        let c = m.counters();
        assert_eq!(c[m.seat() as usize], Counters::default());
        for (_, c) in c.iter().enumerate().filter(|(p, _)| *p as u32 != m.seat()) {
            assert_eq!((c.sent[1].frames, c.sent[1].bytes), (1, 100));
            assert_eq!((c.received[2].frames, c.received[2].bytes), (1, 1 << 18));
            assert_eq!((c.connections, c.lost, c.violations), (1, 0, 0));
        }
    }
    let m = &all[0];
    assert_eq!(m.send(0, 0, vec![].into()), Err(SendError::Peer));
    assert_eq!(m.send(5, 0, vec![].into()), Err(SendError::Peer));
    assert_eq!(m.send(1, 16, vec![].into()), Err(SendError::Frame));
    assert_eq!(
        m.send(1, 0, vec![0; (1 << 20) + 1].into()),
        Err(SendError::Frame)
    );
}

#[test]
fn a_slow_peer_is_stopped_and_costs_the_others_nothing() {
    // Small queues, so that an unoptimised build on a busy machine opens
    // what they hold within the silence limit.
    let small = Limits {
        outgoing: 256 << 10,
        incoming: 128 << 10,
        ..limits()
    };
    let all = mesh_with(3, |_| Shape::default(), small);
    let [a, slow, quick] = &all[..] else {
        unreachable!()
    };
    eventually("links", || a.is_up(1) && a.is_up(2));
    let body: Arc<[u8]> = vec![5; 1 << 14].into();
    // `slow` takes nothing. The queues between hold a bounded amount.
    let mut taken = 0u32;
    let end = Instant::now() + Duration::from_secs(20);
    let mut refused = 0;
    while refused < 20 {
        assert!(Instant::now() < end);
        match a.send(1, 0, body.clone()) {
            Ok(()) => taken += 1,
            Err(e) => {
                assert_eq!(e, SendError::Full);
                refused += 1;
                std::thread::sleep(20 * MS);
            }
        }
    }
    // Outgoing 256 KiB, incoming 128 KiB, and what the sockets hold.
    assert!((16..1000).contains(&taken), "{taken} frames taken");
    // Longer than the silence limit: a peer that is slow is not dead, and
    // the third validator is served meanwhile.
    for i in 0..25 {
        assert_eq!(a.send(2, 0, vec![i].into()), Ok(()));
        let (from, _, b) = frame(quick);
        assert_eq!((from, b), (0, vec![i]));
        std::thread::sleep(100 * MS);
    }
    assert!(a.is_up(1));
    // Once it reads, everything arrives, and `a` hears of the room. The
    // backlog goes as fast as the socket takes it, not one buffer per tick
    // of the reactor (100 ms).
    let begin = Instant::now();
    for _ in 0..taken {
        assert_eq!(frame(slow).2.len(), 1 << 14);
    }
    if !cfg!(debug_assertions) {
        assert!(
            begin.elapsed() < taken * 5 * MS + 100 * MS,
            "{:?}",
            begin.elapsed()
        );
    }
    until(a, |e| (*e == Event::Room(1)).then_some(()));
    let c = &a.counters()[1];
    assert_eq!((c.connections, c.lost), (1, 0));
    assert_eq!(c.full, 20);
}

#[test]
fn a_dropped_connection_and_a_restarted_peer_come_back() {
    // A relay between the two, so that the test can cut the wire.
    let relay = TcpListener::bind(ANY).unwrap();
    let door = relay.local_addr().unwrap();
    let a = start(0, 2, ANY, vec![None, None], Shape::default(), limits());
    let b = start(
        1,
        2,
        ANY,
        vec![Some(door), None],
        Shape::default(),
        limits(),
    );
    let pass = |from: &TcpStream, to: &TcpStream| {
        let (mut from, mut to) = (from.try_clone().unwrap(), to.try_clone().unwrap());
        std::thread::spawn(move || std::io::copy(&mut from, &mut to));
    };
    for round in 0..3u8 {
        let (near, _) = relay.accept().unwrap();
        let far = TcpStream::connect(a.address()).unwrap();
        pass(&near, &far);
        pass(&far, &near);
        up(&a, 1);
        up(&b, 0);
        a.send(1, 0, vec![round].into()).unwrap();
        b.send(0, 0, vec![round, round].into()).unwrap();
        assert_eq!(frame(&b), (0, 0, vec![round]));
        assert_eq!(frame(&a), (1, 0, vec![round, round]));
        near.shutdown(std::net::Shutdown::Both).unwrap();
        far.shutdown(std::net::Shutdown::Both).unwrap();
        until(&a, |e| (*e == Event::Down(1)).then_some(()));
        until(&b, |e| (*e == Event::Down(0)).then_some(()));
        assert_eq!(a.send(1, 0, vec![].into()), Err(SendError::Down));
    }
    assert_eq!(a.counters()[1].connections, 3);
    // The process of seat 1 ends and another takes its place.
    drop(b);
    let b = start(
        1,
        2,
        ANY,
        vec![Some(a.address()), None],
        Shape::default(),
        limits(),
    );
    up(&b, 0);
    up(&a, 1);
    b.send(0, 9, vec![1].into()).unwrap();
    assert_eq!(frame(&a), (1, 9, vec![1]));
}

/// Is the connection closed by the other end within its handshake limit?
fn closed(mut s: TcpStream) -> bool {
    s.set_read_timeout(Some(5 * 1000 * MS)).unwrap();
    let mut b = [0; 4096];
    loop {
        match s.read(&mut b) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(e) => return !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
        }
    }
}

/// The audit's finding on mesh.rs. Seat 1 is half way through its handshake
/// with seat 0 (Hello sent, Accept read) when connections that say nothing
/// pour in, far more than the strangers seat 0 keeps. They push out each
/// other, not seat 1, whose Confirm then opens the link. Connections that
/// name seat 1 and never prove it are kept to `accepting`, the newest.
#[test]
fn a_flood_of_silent_connections_does_not_push_out_a_handshake() {
    let limits = Limits {
        strangers: 4,
        accepting: 2,
        ..limits()
    };
    let a = start(0, 3, ANY, vec![None; 3], Shape::default(), limits);
    let dial = || TcpStream::connect(a.address()).unwrap();
    let (_, k1) = key(1);
    let (_, k2) = key(2);
    let me = Me {
        network: &NETWORK,
        seat: 1,
        key: &k1,
    };
    let mut s = dial();
    let (hello, state) = handshake::dial(me, 0);
    s.write_all(&hello).unwrap();
    let mut answer = [0; ACCEPT_LEN];
    s.read_exact(&mut answer).unwrap();
    let silent: Vec<TcpStream> = (0..40).map(|_| dial()).collect();
    eventually("the silent pushed out", || a.strangers_refused() >= 36);
    let (confirm, _) = state.accepted(me, &key(0).0, &answer).unwrap();
    s.write_all(&confirm).unwrap();
    eventually("seat 1 is up", || a.is_up(1));
    drop(silent);
    // Three that name seat 2 with seat 1's key, and never prove it: the oldest goes.
    let impostor = Me {
        network: &NETWORK,
        seat: 2,
        key: &k1,
    };
    let mut named = vec![];
    for _ in 0..3 {
        let mut t = dial();
        t.write_all(&handshake::dial(impostor, 0).0).unwrap();
        t.read_exact(&mut answer).unwrap();
        named.push(t);
    }
    let last = named.pop().unwrap();
    let middle = named.pop().unwrap();
    assert!(closed(named.pop().unwrap()));
    // The two newest are still waiting for their Confirm.
    for mut t in [middle, last] {
        t.set_read_timeout(Some(100 * MS)).unwrap();
        let mut b = [0; 1];
        let e = t.read(&mut b).unwrap_err();
        assert!(matches!(
            e.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut
        ));
    }
    let _ = k2;
}

#[test]
fn garbage_ends_a_connection_and_nothing_else() {
    let all = mesh(3, |_| Shape::default());
    let a = &all[0];
    eventually("links", || a.is_up(1) && a.is_up(2));
    let dial = || TcpStream::connect(a.address()).unwrap();
    let me = |seat, key| Me {
        network: &NETWORK,
        seat,
        key,
    };
    let (_, k1) = key(1);
    let (_, k2) = key(2);

    // Noise, silence, half a Hello, a Hello to somebody else.
    let mut noise = dial();
    let _ = noise.write_all(&[0xaa; 5000]);
    let silent = dial();
    let (hello, _) = handshake::dial(me(1, &k1), 0);
    let mut half = dial();
    half.write_all(&hello[..HELLO_LEN / 2]).unwrap();
    let mut other = dial();
    other.write_all(&handshake::dial(me(1, &k1), 2).0).unwrap();
    // Seat 1's name with seat 2's key: it gets as far as its signature.
    let mut impostor = dial();
    let m = me(1, &k2);
    let (hello, state) = handshake::dial(m, 0);
    impostor.write_all(&hello).unwrap();
    let mut answer = [0; ACCEPT_LEN];
    impostor.read_exact(&mut answer).unwrap();
    let (confirm, _) = state.accepted(m, &key(0).0, &answer).unwrap();
    impostor.write_all(&confirm).unwrap();
    for s in [noise, silent, half, other, impostor] {
        assert!(closed(s));
    }
    eventually("five refused", || a.strangers_refused() == 5);

    // The honest links have not moved.
    let c = a.counters();
    assert_eq!((c[1].connections, c[2].connections), (1, 1));
    a.send(1, 0, vec![1].into()).unwrap();
    assert_eq!(frame(&all[1]), (0, 0, vec![1]));

    // Seat 2 itself connects again and sends bytes that are no frame: a
    // short nonsense, and a length no frame has.
    for bad in [
        vec![40, 0, 0, 0].into_iter().chain([9; 40]).collect(),
        vec![0xff; 4],
    ] {
        let bad: Vec<u8> = bad;
        let before = a.counters()[2].violations;
        let mut s = dial();
        let m = me(2, &k2);
        let (hello, state) = handshake::dial(m, 0);
        s.write_all(&hello).unwrap();
        s.read_exact(&mut answer).unwrap();
        let (confirm, _) = state.accepted(m, &key(0).0, &answer).unwrap();
        s.write_all(&confirm).unwrap();
        s.write_all(&bad).unwrap();
        assert!(closed(s));
        eventually("counted", || a.counters()[2].violations > before);
        // The real process of seat 2 dials again.
        eventually("back", || a.is_up(2));
    }
    a.send(1, 0, vec![2].into()).unwrap();
    assert_eq!(frame(&all[1]), (0, 0, vec![2]));
    assert_eq!(a.counters()[1].connections, 1);
}

#[test]
fn no_listener_on_a_public_address() {
    for ip in ["0.0.0.0:0", "[::]:0", "8.8.8.8:0"] {
        let cfg = Config {
            network: NETWORK,
            seat: 0,
            key: Arc::new(key(0).1),
            keys: vec![key(0).0],
            listen: ip.parse().unwrap(),
            peers: vec![None],
            limits: limits(),
            shape: Shape::default(),
        };
        let e = Mesh::start(cfg).err().unwrap();
        assert_eq!(e.kind(), ErrorKind::InvalidInput);
    }
}

#[test]
fn delay_uplink_and_partition() {
    let begin = unix_ms();
    let shape = |_| Shape {
        links: vec![
            Link {
                delay_ms: 80.0,
                ..Link::default()
            };
            3
        ],
        uplink_mbit: Some(80.0),
        cuts: vec![Cut {
            from_ms: 6000,
            until_ms: 11000,
            groups: vec![0, 0, 1],
        }],
        start_ms: begin,
    };
    let all = mesh(3, shape);
    let [a, b, c] = &all[..] else { unreachable!() };
    eventually("links", || a.is_up(1) && a.is_up(2));
    // 1 MB takes 105 ms on the uplink of 80 Mbit/s, and the second copy
    // waits for the first; then 80 ms on the way.
    let start = Instant::now();
    a.broadcast(0, &vec![1; 1 << 20].into());
    frame(b);
    let first = start.elapsed();
    frame(c);
    let second = start.elapsed();
    assert!(first >= 184 * MS, "{first:?}");
    assert!(second >= 289 * MS && second < 5000 * MS, "{second:?}");
    // While it is cut the link dies of silence and is not dialed again.
    until(a, |e| (*e == Event::Down(2)).then_some(()));
    let at = unix_ms() - begin;
    assert!((6000..11000).contains(&at), "{at}");
    a.send(1, 0, vec![1].into()).unwrap();
    assert_eq!(frame(b).2, [1]);
    until(a, |e| (*e == Event::Up(2)).then_some(()));
    assert!(unix_ms() - begin >= 11000);
    a.send(2, 0, vec![2].into()).unwrap();
    assert_eq!(frame(c).2, [2]);
}
