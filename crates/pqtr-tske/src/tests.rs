use crate::field::*;
use crate::params::*;
use crate::ring::*;
use crate::shamir::*;

fn rng(tag: &str) -> Xof {
    Xof::new(&[b"test", tag.as_bytes()])
}

#[test]
fn field_and_roots() {
    assert_eq!((Q - 1) % (1 << 14), 0);
    assert!(
        Q < 1 << Q_BITS
            && (2..Q)
                .take_while(|d| d * d <= Q)
                .all(|d| !Q.is_multiple_of(d))
    );
    // Roots of unity have exactly their stated order: q - 1 = 2^14 * 3^2 * 5.
    assert_eq!(Q - 1, (1 << 14) * 9 * 5);
    for (order, primes) in [(Q as u64 - 1, &[2u64, 3, 5][..]), (1 << 14, &[2][..])] {
        let w = root_of_unity(order);
        assert_eq!(pow(w, order), 1);
        for p in primes {
            assert_ne!(pow(w, order / p), 1, "order {order}, prime {p}");
        }
    }
    let psi = root_of_unity(512);
    assert_eq!(pow(psi, 256), Q - 1);
    assert_eq!(mul(inv(12345), 12345), 1);
    assert_eq!(center(Q - 1), -1);
    assert_eq!(from_i64(-1), Q - 1);
}

#[test]
fn ntt_is_negacyclic_multiplication() {
    let mut x = rng("ntt");
    let a: Poly = std::array::from_fn(|_| x.fq());
    let b: Poly = std::array::from_fn(|_| x.fq());
    let mut want = [0u32; N];
    for i in 0..N {
        for j in 0..N {
            let p = mul(a[i], b[j]);
            if i + j < N {
                want[i + j] = add(want[i + j], p);
            } else {
                want[i + j - N] = sub(want[i + j - N], p);
            }
        }
    }
    let (mut ah, mut bh) = (a, b);
    ntt(&mut ah);
    ntt(&mut bh);
    let mut got = poly_mul_hat(&ah, &bh);
    intt(&mut got);
    assert_eq!(got, want);
    let mut back = ah;
    intt(&mut back);
    assert_eq!(back, a);
}

#[test]
fn ntt_transpose_is_the_adjoint() {
    let mut x = rng("adjoint");
    let u: Poly = std::array::from_fn(|_| x.fq());
    let v: Poly = std::array::from_fn(|_| x.fq());
    let mut vh = v;
    ntt(&mut vh);
    let mut ut = u;
    ntt_transpose(&mut ut);
    let dot = |a: &Poly, b: &Poly| (0..N).fold(0, |acc, i| add(acc, mul(a[i], b[i])));
    assert_eq!(dot(&u, &vh), dot(&ut, &v));
}

#[test]
fn domain_evaluation_and_interpolation() {
    let mut x = rng("domain");
    for n in [4usize, 7, 16, 100] {
        let dom = Domain::new(n);
        let d = 2 * ((n - 1) / 3);
        let coeffs = x.fq_vec(d + 1);
        let mut buf = vec![0; dom.size];
        dom.eval_all(&coeffs, &mut buf);
        for j in 0..n {
            assert_eq!(buf[j], poly_eval(&coeffs, dom.points[j]));
        }
        let seats: Vec<Seat> = (0..n as Seat).rev().take(d + 1).collect();
        let lam = dom.lagrange_at_zero(&seats);
        let at0 = seats
            .iter()
            .zip(&lam)
            .fold(0, |acc, (&s, &l)| add(acc, mul(l, buf[s as usize])));
        assert_eq!(at0, coeffs[0]);
        let fc: Vec<Fp> = (0..d + 1).map(|_| x.fp()).collect();
        let xs: Vec<u32> = seats.iter().map(|&s| dom.points[s as usize]).collect();
        let ys: Vec<Fp> = xs.iter().map(|&p| fp_poly_eval(&fc, p)).collect();
        assert_eq!(fp_interpolate(&xs, &ys), fc);
    }
}

#[test]
fn samplers_have_the_stated_widths() {
    let mut x = rng("widths");
    let m = 20_000;
    let var =
        |eta: Cbd, x: &mut Xof| (0..m).map(|_| (x.cbd(eta) as f64).powi(2)).sum::<f64>() / m as f64;
    let v2 = var(ETA, &mut x);
    assert!((v2 - 1.0).abs() < 0.05, "{v2}");
    let vy = var(ETA_Y, &mut x);
    assert!((vy / (ETA_Y.eta() as f64 / 2.0) - 1.0).abs() < 0.04, "{vy}");
    // The sampler reads whole bytes: it draws 2 and the multiples of 8, and
    // nothing else can be asked of it.
    for eta in 0..=64usize {
        assert_eq!(
            Cbd::new(eta).is_some(),
            eta == 2 || (eta > 0 && eta % 8 == 0)
        );
    }
    assert_eq!(Cbd::new(4418), None);
    // Exactly: every bit of a draw counts. All-ones input gives eta - eta.
    for eta in [8usize, 16, 4416] {
        let d = Cbd::new(eta).unwrap();
        let draws: Vec<i32> = (0..400).map(|_| x.cbd(d)).collect();
        assert!(draws.iter().all(|v| v.unsigned_abs() as usize <= eta));
        let var = draws.iter().map(|&v| (v as f64).powi(2)).sum::<f64>() / 400.0;
        assert!(
            (var / (eta as f64 / 2.0) - 1.0).abs() < 0.25,
            "eta {eta}: {var}"
        );
    }
    let mean = (0..m).map(|_| x.fq() as f64).sum::<f64>() / m as f64;
    assert!((mean / Q as f64 - 0.5).abs() < 0.01);
}

/// The constants of `params.rs` against the formulas of `research/params.py`
/// and `research/lemma.py`: the mean projection norm, the per-dealer bound,
/// the noise capacity of q, the acceptance bound of a sign candidate, and
/// the rosters q carries.
#[test]
fn parameter_constants_follow_from_each_other() {
    let dim = (2 * KN) as f64;
    assert_eq!((ETA_Y.eta(), EV2, BV2), (4416, 827_392, 2_068_480));
    assert_eq!(
        EV2,
        (ROWS as f64 * (dim / 2.0 + ETA_Y.eta() as f64 / 2.0)) as u64
    );
    assert_eq!(2 * BV2, 5 * EV2);
    // A projection entry fits the 12 bits it is packed at.
    assert!((BV2 as f64).sqrt() < 2048.0);
    // tau(2^-128): a union bound over the N coefficients of a sub-Gaussian.
    let tau = (2.0 * (2.0 * N as f64).ln() + 2.0 * 128.0 * 2f64.ln()).sqrt();
    let cap = (0.25 - 0.5f64.powi(DV as i32 + 1)) * Q as f64 / tau;
    assert!(NOISE_CAP <= cap && cap - NOISE_CAP < 1.0, "{cap}");
    // The lemma's constant is for 256 rows, a tail of 2^-136 (so that the
    // union over CANDIDATES leaves 2^-128 and a bit) and q >= 40 * NOISE_CAP.
    assert_eq!((ROWS, RHO), (256, 25.46));
    assert!(CANDIDATES <= 128 && Q as f64 >= 40.0 * NOISE_CAP);
    assert_eq!(AGG2, (RHO * NOISE_CAP * NOISE_CAP).floor() as u64);
    // The budget counts every corrupt dealer at the bound and the honest
    // ones a little over their mean.
    let budget = |n: usize| {
        let f = (n - 1) / 3;
        HONEST_SUM * ((n - f) as u64 * EV2) as f64 + (f as u64 * BV2) as f64
    };
    for n in [4, 100, 1000, 2000] {
        assert_eq!(projection_budget(n, (n - 1) / 3), budget(n));
    }
    assert_eq!(projection_budget(36, 66), (36 * BV2) as f64);
    // The capacity is proportional to q, the acceptance bound to its square.
    let carries =
        |q: u32, n: usize| ACCEPT_MARGIN * budget(n) <= AGG2 as f64 * (q as f64 / Q as f64).powi(2);
    // Every validator of 2016 may deal, and not of 2017.
    assert!((4..=2016).all(|n| carries(Q, n)));
    assert_eq!((4..).find(|&n| !carries(Q, n)), Some(2017));
    // q is the smallest prime of the form c * 2^14 + 1 that carries 2000.
    let prime = |q: u32| {
        (2..q)
            .take_while(|d| d * d <= q)
            .all(|d| !q.is_multiple_of(d))
    };
    let smallest = (1..)
        .map(|c| c * (1 << 14) + 1)
        .find(|&q| prime(q) && carries(q, 2000));
    assert_eq!(smallest, Some(Q));
}

// ---- protocol tests ----

use crate::dkg::*;
use crate::kem::*;
use crate::release::*;
use crate::sim::*;
use crate::validator::*;
use pqtr_core::{Hash, Slot, keccak};
use std::sync::Arc;

pub(crate) struct World {
    pub setup: Arc<Setup>,
    pub keys: Vec<Arc<pqtr_core::sig::SigningKey>>,
}

pub(crate) fn slots(rounds: std::ops::Range<u64>, outcomes: &[u32]) -> Vec<Slot> {
    rounds
        .flat_map(|round| {
            outcomes.iter().map(move |&outcome| Slot {
                chain_id: 9,
                epoch: 1,
                round,
                outcome,
            })
        })
        .collect()
}

impl World {
    /// Every seat deals, for the full collusion threshold of 2f. With a
    /// committee the pool asks for the lowest threshold the crate admits, f.
    pub fn new(tag: &str, n: usize, dealers: Option<Vec<Seat>>, slots: Vec<Slot>) -> Self {
        let (vks, keys) = roster(tag.as_bytes(), n);
        let setup = match dealers {
            None => Setup::new(9, 1, 0, vks, (0..n as Seat).collect(), slots),
            Some(committee) => Setup::with_privacy(9, 1, 0, vks, committee, slots, (n - 1) / 3),
        };
        Self {
            setup: Arc::new(setup.unwrap()),
            keys,
        }
    }

    pub fn validator(&self, tag: &str, seat: Seat) -> Validator {
        let seed = keccak(&[b"test-validator-seed", tag.as_bytes(), &seat.to_le_bytes()]);
        Validator::new(self.setup.clone(), seat, seed)
    }

    pub fn validators(&self, tag: &str, seats: impl IntoIterator<Item = Seat>) -> Vec<Validator> {
        seats.into_iter().map(|s| self.validator(tag, s)).collect()
    }

    pub fn honest_except(&self, tag: &str, corrupt: &[Seat]) -> Vec<Validator> {
        self.validators(
            tag,
            (0..self.setup.n as Seat).filter(|s| !corrupt.contains(s)),
        )
    }
}

/// Post on a board read without a chain: under a statement the seat signs
/// for the post alone.
pub(crate) fn post(board: &mut Board, world: &World, p: Post) -> bool {
    let key = world.keys[p.from as usize].clone();
    board.post_alone(&world.setup, p, &key)
}

pub(crate) fn beacons(tag: &str) -> (Hash, Hash, Hash) {
    (
        keccak(&[b"beacon1", tag.as_bytes()]),
        keccak(&[b"beacon-signs", tag.as_bytes()]),
        keccak(&[b"beacon2", tag.as_bytes()]),
    )
}

/// Every honest seat hands out its share of the slot, as its RATIFY would.
pub(crate) fn release_all(out: &mut Outcome, slot: usize) -> Vec<(Seat, VoteShare)> {
    out.books
        .iter_mut()
        .filter_map(|b| Some((b.seat, b.take(slot)?)))
        .collect()
}

pub(crate) fn verify(
    pool: &crate::pool::PoolPublic,
    r: &(Seat, VoteShare),
) -> Result<(), ReleaseError> {
    let (seat, s) = r;
    verify_share(pool, s.slot as usize, *seat, &s.share, &s.salt, &s.path)
}

#[test]
fn honest_generation_release_and_decryption() {
    let world = World::new("honest", 7, None, slots(1..3, &[0, 1]));
    let mut vals = world.honest_except("honest", &[]);
    // What each dealer contributes to each slot.
    let secrets: Vec<Vec<PolyVec>> = vals
        .iter_mut()
        .map(|v| {
            v.commit();
            let d = v.dealing.as_ref().unwrap();
            (0..4).map(|b| d.secret(&world.setup, b).0).collect()
        })
        .collect();
    let mut out = run_dkg(
        &world.setup,
        &world.keys,
        vals,
        &mut Silent,
        beacons("honest"),
    )
    .unwrap();
    assert!(out.faults.is_empty() && out.absent.is_empty() && out.rebuilt.is_empty());
    assert_eq!(out.pool.qualified, (0..7).collect::<Vec<Seat>>());
    // Every key is the sum of the seven contributions under the pool's
    // signs, and the signs are not all the same.
    let signs = out.pool.signs.clone();
    let negative = |b: usize, seat: Seat| signs[b].negative(seat);
    let mut minus = 0;
    for b in 0..4 {
        let mut s = zero_vec(K);
        for (seat, secret) in secrets.iter().enumerate() {
            let signed: PolyVec = match negative(b, seat as Seat) {
                true => secret[b].iter().map(|p| p.map(neg)).collect(),
                false => secret[b].clone(),
            };
            s = vec_add(&s, &signed);
            minus += negative(b, seat as Seat) as usize;
        }
        let releases = release_all(&mut out, b);
        assert_eq!(combine(&out.pool, b, &releases).unwrap(), s);
    }
    assert!((1..28).contains(&minus), "{minus} of 28 signs are minus");
    let mut out = run_dkg(
        &world.setup,
        &world.keys,
        world.honest_except("honest", &[]),
        &mut Silent,
        beacons("honest"),
    )
    .unwrap();
    let pk = out.pool.public_key(2);
    let ct = encrypt_with(
        &pk,
        b"sealed until round 2 decides outcome 0",
        b"sender",
        &[5; 32],
    );
    let releases = release_all(&mut out, 2);
    assert_eq!(releases.len(), 7);
    for r in &releases {
        assert_eq!(verify(&out.pool, r), Ok(()));
    }
    let need = world.setup.d + 1;
    assert_eq!(
        combine(&out.pool, 2, &releases[..need - 1]),
        Err(CombineError::TooFew {
            valid: need - 1,
            need
        })
    );
    let sk = combine(&out.pool, 2, &releases[..need]).unwrap();
    assert_eq!(combine(&out.pool, 2, &releases[2..]).unwrap(), sk);
    assert!(key_valid(&pk, &sk));
    assert_eq!(
        decrypt(&pk, &sk, &ct, b"sender").unwrap(),
        b"sealed until round 2 decides outcome 0"
    );
    assert_eq!(
        decrypt(&pk, &sk, &ct, b"other"),
        Err(DecError::Body(pqtr_core::body::Error::Authentication))
    );
    let mut bad = ct.clone();
    bad.u[0][0] = add(bad.u[0][0], 1);
    assert_eq!(
        decrypt(&pk, &sk, &bad, b"sender"),
        Err(DecError::Reencryption)
    );
    // The key of another slot does not open it.
    let rel3 = release_all(&mut out, 3);
    let other = combine(&out.pool, 3, &rel3).unwrap();
    assert!(decrypt(&pk, &other, &ct, b"sender").is_err());
    assert_ne!(beacon(&out.pool, 2, &sk), beacon(&out.pool, 3, &other));
    println!(
        "traffic {:?} ct {} B release {} B",
        out.traffic,
        ct.wire_len(),
        releases[0].1.wire_len()
    );
}

/// Corrupt seats as validator objects that follow the protocol unless a hook
/// changes what they do. `before` runs ahead of the honest computation of
/// the phase (it can replace a puppet's state); `after` may rewrite or drop
/// anything the puppets are about to send.
pub(crate) struct Puppets<'a> {
    pub vals: Vec<Validator>,
    /// The puppets destroy their dealing before their phase-6 post, as an
    /// honest dealer does. Off by default, so that a hook can still make
    /// another post from the dealing.
    pub erasing: bool,
    taken: usize,
    pub before: Box<dyn FnMut(Phase, &View, &mut Vec<Validator>) + 'a>,
    pub after: Box<dyn FnMut(Phase, &View, &mut Vec<Validator>, &mut Moves) + 'a>,
}

impl<'a> Puppets<'a> {
    pub fn new(world: &World, tag: &str, corrupt: &[Seat]) -> Self {
        Self {
            vals: world.validators(tag, corrupt.iter().copied()),
            erasing: false,
            taken: 0,
            before: Box::new(|_, _, _| {}),
            after: Box::new(|_, _, _, _| {}),
        }
    }
}

pub(crate) fn puppet(vals: &mut [Validator], seat: Seat) -> &mut Validator {
    vals.iter_mut().find(|v| v.seat == seat).unwrap()
}

/// Replace the post of `seat` in `moves` with another.
pub(crate) fn repost(moves: &mut Moves, vals: &[Validator], seat: Seat, body: Body) {
    moves.posts.retain(|p| p.from != seat);
    moves
        .posts
        .push(vals.iter().find(|v| v.seat == seat).unwrap().post(body));
}

/// What opens puppet `seat`'s phase-5 commitment if, for `pass`, it claims
/// `t` and `v` in place of its own t and projection (`t` is empty for a
/// later pass): every leaf, and the salt of the claim's.
pub(crate) fn claim_opening(
    vals: &[Validator],
    view: &View,
    seat: Seat,
    pass: usize,
    t: &[PolyVec],
    v: &[Vec<i32>],
) -> TieOpening {
    let d = vals
        .iter()
        .find(|x| x.seat == seat)
        .unwrap()
        .dealing
        .as_ref()
        .unwrap();
    let mut leaves = d.tie_leaves(view.setup, seat, &view.public.seed_signs);
    leaves[pass] = tie_leaf(view.setup, seat, pass, &d.tie_salts[pass], t, v);
    TieOpening {
        salt: d.tie_salts[pass],
        leaves,
    }
}

/// Phase 5: puppet `seat` commits to that claim.
pub(crate) fn commit_claim(
    moves: &mut Moves,
    vals: &[Validator],
    view: &View,
    seat: Seat,
    pass: usize,
    t: &[PolyVec],
    v: &[Vec<i32>],
) {
    let Some(Body::ShareCommit { root, .. }) = body_of(moves, seat) else {
        unreachable!()
    };
    let leaves = claim_opening(vals, view, seat, pass, t, v).leaves;
    let tie = Some(tie_commitment(view.setup, seat, &leaves));
    repost(moves, vals, seat, Body::ShareCommit { root, tie });
}

pub(crate) fn body_of(moves: &Moves, seat: Seat) -> Option<Body> {
    moves
        .posts
        .iter()
        .find(|p| p.from == seat)
        .map(|p| p.body.clone())
}

impl Adversary for Puppets<'_> {
    fn verdict(&mut self, public: &Public) {
        self.vals.iter_mut().for_each(|v| v.settle(public));
    }

    fn act(&mut self, phase: Phase, view: &View) -> Moves {
        for o in &view.inbox[self.taken..] {
            if let Some(v) = self.vals.iter_mut().find(|v| v.seat == o.to) {
                let _ = v.receive(o.dealer, o.clone());
            }
        }
        self.taken = view.inbox.len();
        (self.before)(phase, view, &mut self.vals);
        let mut moves = Moves::default();
        let vals = &mut self.vals;
        let posts: Vec<Option<Post>> = match phase {
            Phase::Commit => vals.iter_mut().map(|v| v.commit()).collect(),
            Phase::Deal => {
                let posts = vals.iter_mut().map(|v| v.deal(view.public)).collect();
                let own: Vec<Seat> = vals.iter().map(|v| v.seat).collect();
                for d in 0..vals.len() {
                    for to in 0..view.setup.n as Seat {
                        let Some(o) = vals[d].opening_for(to) else {
                            continue;
                        };
                        match own.iter().position(|&s| s == to) {
                            Some(r) => drop(vals[r].receive(own[d], o)),
                            None => moves.private.push(o),
                        }
                    }
                }
                posts
            }
            Phase::Complain => vals.iter_mut().map(|v| v.complain(view.public)).collect(),
            Phase::Answer => vals
                .iter_mut()
                .map(|v| v.answer(view.board, view.public))
                .collect(),
            Phase::ShareCommit => vals
                .iter_mut()
                .map(|v| v.share_commit(view.public))
                .collect(),
            Phase::Fingerprint => vals
                .iter_mut()
                .map(|v| match self.erasing {
                    true => v.fingerprint(view.public),
                    false => v.fingerprint_keeping(view.public),
                })
                .collect(),
            Phase::FpComplain => vals
                .iter_mut()
                .map(|v| v.fp_complain(view.public))
                .collect(),
            Phase::Reveal => vals.iter_mut().map(|v| v.reveal(view.public)).collect(),
            Phase::Hint1 | Phase::Hint2 => vals.iter_mut().map(|v| v.hint(view.public)).collect(),
            Phase::HintComplain1 | Phase::HintComplain2 => vals
                .iter_mut()
                .map(|v| v.hint_complain(view.public))
                .collect(),
            Phase::HintReveal1 | Phase::HintReveal2 => vals
                .iter_mut()
                .map(|v| v.hint_reveal(view.public))
                .collect(),
        };
        moves.posts = posts.into_iter().flatten().collect();
        (self.after)(phase, view, &mut self.vals, &mut moves);
        moves
    }
}

/// The checks every adversarial run must pass: nobody honest is blamed,
/// excluded or rebuilt, every honest release verifies, the honest releases
/// alone give a key within the noise capacity, and a ciphertext to each slot
/// decrypts.
pub(crate) fn assert_honest_outcome(world: &World, out: &mut Outcome, corrupt: &[Seat]) {
    let setup = &world.setup;
    // A pass after the first is there only because the one before it named
    // a dealer, and no honest dealer is named.
    assert!(out.passes <= 1 + out.pool.named.len());
    let named = out.pool.named.iter();
    for seat in out
        .faults
        .keys()
        .chain(&out.absent)
        .chain(&out.rebuilt)
        .chain(named)
    {
        assert!(
            corrupt.contains(seat),
            "honest seat {seat} blamed, excluded or rebuilt: {:?}",
            out.faults.get(seat)
        );
    }
    for d in &setup.dealers {
        assert!(
            corrupt.contains(d) || out.pool.qualified.contains(d),
            "honest dealer {d} not qualified"
        );
        assert!(!(out.pool.named.contains(d) && out.pool.qualified.contains(d)));
    }
    for slot in 0..setup.slots.len() {
        let pk = out.pool.public_key(slot);
        let ct = encrypt_with(&pk, b"payload", b"", &[slot as u8; 32]);
        let releases = release_all(out, slot);
        for r in &releases {
            assert_eq!(
                verify(&out.pool, r),
                Ok(()),
                "honest release of seat {} rejected",
                r.0
            );
        }
        let sk =
            combine(&out.pool, slot, &releases).expect("honest releases reconstruct a valid key");
        let norm = (key_norm2(&pk, &sk) as f64).sqrt();
        assert!(
            norm <= NOISE_CAP,
            "key norm {norm} over the noise capacity {NOISE_CAP}"
        );
        assert_eq!(decrypt(&pk, &sk, &ct, b"").unwrap(), b"payload");
    }
}
