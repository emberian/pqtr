//! The release of a key from votes: `Params::release_attributed` (unpacked) against
//! `release_unpacked` of Release_Decoder.thy, and the multiplicity rule of the list decoder
//! (`gs::gs_params`, `gs::smallest_agreement`) against the model's.
//!
//! The model's row decoder is a locale parameter; the runner instantiates it with a search
//! that the export theory proves to be in the locale. The model's `KeyValid` is a predicate
//! parameter: here it is "the decoded vector is the key that was generated". So what
//! `KeyValid` computes (`validate_short_s_and_e`) is not bound by this test; that the code
//! tests it where the model does, with the model's result on these keys, is.
use pqtr_conformance::{Reply, Req, Rng, Runner};
use pqtr_mpc::field::F;
use pqtr_mpc::gs::{gs_params, smallest_agreement};
use pqtr_mpc::release::{Z_ELEMS, z_from_shared};
use pqtr_mpc::{Honest, Params, ReleaseError, Share, ring};

#[derive(Debug, PartialEq)]
enum Out {
    Err(ReleaseError),
    /// The decoded vector (`ŝ`, then `r`), the validators named, the agreeing votes.
    Key(Vec<u16>, Vec<usize>, usize),
}

fn error(code: i128) -> ReleaseError {
    match code {
        1 => ReleaseError::Insufficient,
        2 => ReleaseError::InvalidShare,
        3 => ReleaseError::Duplicate,
        4 => ReleaseError::Uncorrectable,
        5 => ReleaseError::InvalidKey,
        c => panic!("error code {c}"),
    }
}

fn model(r: &mut Runner, located: &[usize], p: Params, key: &[u16], votes: &[Share]) -> Out {
    let key_tokens = format!("1 {}", Req::default().list(key).as_str().trim());
    let votes = votes.iter().map(|v| {
        format!(
            "{} {}",
            v.index(),
            Req::default()
                .list(v.fields().iter().map(|x| x.0))
                .as_str()
                .trim()
        )
    });
    let req = Req::new("release_unpacked")
        .list(located)
        .tok(p.n())
        .tok(p.f())
        .tok(key_tokens)
        .list(votes);
    let reply = r.call(req.as_str());
    let mut reply = Reply::new(&reply);
    let out = if reply.flag() {
        let v = reply.ints().into_iter().map(|x| x as u16).collect();
        let bad = reply.ints().into_iter().map(|x| x as usize).collect();
        Out::Key(v, bad, reply.int() as usize)
    } else {
        Out::Err(error(reply.int()))
    };
    reply.end();
    out
}

/// The code's result, with the decoded vector read back from the key it wrote: `ŝ` from the
/// key bytes. `z` is a function of `r` that loses it, so `r` is taken from `want` when the
/// model released, and the released `z` must be `z_from_shared` of it.
fn code(p: Params, ek: &[u8; 1184], votes: &[Share], want: &Out) -> Out {
    match p.release_attributed(ek, votes) {
        Err(e) => Out::Err(e),
        Ok(rep) => {
            let mut s_hat = vec![F(0); 768];
            assert!(ring::decode_canonical(&rep.dk[..1152], &mut s_hat));
            let mut v: Vec<u16> = s_hat.iter().map(|x| x.0).collect();
            if let Out::Key(w, _, _) = want {
                let r: Vec<F> = w[768..].iter().map(|&x| F(x)).collect();
                assert_eq!(
                    rep.dk[2368..],
                    z_from_shared(&r),
                    "z is that of the model's r"
                );
                v.extend(&w[768..]);
            }
            Out::Key(v, rep.bad_validators, rep.agreeing)
        }
    }
}

fn wrong(v: &Share, coords: &[usize]) -> Share {
    let mut data = v.fields().to_vec();
    for &c in coords {
        data[c] = data[c] + F(1);
    }
    Share::from_raw(v.index(), data)
}

struct Key {
    p: Params,
    ek: [u8; 1184],
    shares: Vec<Share>,
    /// The shared vector, decoded by the model from every share.
    vector: Vec<u16>,
}

fn key(r: &mut Runner, n: usize, seed: u8) -> Key {
    let p = Params::new(n).unwrap();
    let mut out = p.generate_keys(&[[seed; 32]], &mut Honest).unwrap();
    let k = out.keys.remove(0);
    assert_eq!(k.shares[0].fields().len(), 768 + Z_ELEMS);
    // The key as the code releases it from all votes; the model must then agree on it below.
    let rep = p.release_attributed(&k.ek, &k.shares).unwrap();
    let mut s_hat = vec![F(0); 768];
    assert!(ring::decode_canonical(&rep.dk[..1152], &mut s_hat));
    // r is not in the key bytes: ask the model, with no key predicate, and check z.
    let votes = k.shares.iter().map(|v| {
        format!(
            "{} {}",
            v.index(),
            Req::default()
                .list(v.fields().iter().map(|x| x.0))
                .as_str()
                .trim()
        )
    });
    let reply = r.call(
        Req::new("release_unpacked")
            .list([0u8; 0])
            .tok(n)
            .tok(p.f())
            .tok(0)
            .list(votes)
            .as_str(),
    );
    let mut reply = Reply::new(&reply);
    assert!(reply.flag(), "the model releases from all votes");
    let vector: Vec<u16> = reply.ints().into_iter().map(|x| x as u16).collect();
    assert_eq!(
        vector[..768],
        s_hat.iter().map(|x| x.0).collect::<Vec<_>>()[..]
    );
    let rr: Vec<F> = vector[768..].iter().map(|&x| F(x)).collect();
    assert_eq!(rep.dk[2368..], z_from_shared(&rr));
    Key {
        p,
        ek: k.ek,
        shares: k.shares,
        vector,
    }
}

fn check(r: &mut Runner, k: &Key, votes: &[Share], what: &str) -> Out {
    // the model with nothing located (its slow path) and with every wrong vote located
    let slow = model(r, &[], k.p, &k.vector, votes);
    let got = code(k.p, &k.ek, votes, &slow);
    assert_eq!(got, slow, "{what}");
    if let Out::Key(_, bad, _) = &slow {
        let located: Vec<usize> = (0..votes.len())
            .filter(|&i| bad.contains(&votes[i].index()))
            .collect();
        assert_eq!(
            model(r, &located, k.p, &k.vector, votes),
            slow,
            "{what}: the located set does not matter"
        );
    }
    slow
}

const NEEDS: &[&str] = &["release_unpacked", "gs_params", "smallest_agreement"];

#[test]
fn release_agrees_on_every_kind_of_board() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    for (n, seed) in [(4usize, 1u8), (7, 2)] {
        let k = key(&mut r, n, seed);
        let f = k.p.f();
        let s = &k.shares;
        let ok = |o: Out| matches!(o, Out::Key(..));
        // released: every vote; f wrong in ŝ, in r, in both; f missing
        assert!(ok(check(&mut r, &k, s, "all votes")));
        for coords in [&[3usize][..], &[768 + 5], &[0, 767, 768, 768 + Z_ELEMS - 1]] {
            let mut votes = s.clone();
            for v in votes.iter_mut().skip(1).take(f) {
                *v = wrong(v, coords);
            }
            let out = check(&mut r, &k, &votes, "f wrong votes");
            assert_eq!(out, Out::Key(k.vector.clone(), (1..=f).collect(), n - f));
        }
        assert!(ok(check(&mut r, &k, &s[f..], "f votes missing")));
        // votes in another order
        let mut votes = s.clone();
        votes.reverse();
        votes[1] = wrong(&votes[1], &[9]);
        assert!(ok(check(&mut r, &k, &votes, "reversed")));
        // Insufficient: fewer than 2f + 1 votes, though f + 1 right votes determine the vector
        assert_eq!(
            check(&mut r, &k, &s[..2 * f], "2f votes"),
            Out::Err(ReleaseError::Insufficient)
        );
        assert_eq!(
            check(&mut r, &k, &s[..f + 1], "f + 1 votes"),
            Out::Err(ReleaseError::Insufficient)
        );
        // InvalidShare: an index out of range (checked after the count, before duplicates)
        let mut votes = s.clone();
        votes[2] = Share::from_raw(n, votes[2].fields().to_vec());
        votes[3] = votes[0].clone();
        assert_eq!(
            check(&mut r, &k, &votes, "index n"),
            Out::Err(ReleaseError::InvalidShare)
        );
        // Duplicate, and a duplicate before an index out of range
        let mut votes = s.clone();
        votes[3] = votes[0].clone();
        assert_eq!(
            check(&mut r, &k, &votes, "duplicate"),
            Out::Err(ReleaseError::Duplicate)
        );
        let mut votes = s.clone();
        votes[1] = votes[0].clone();
        votes[3] = Share::from_raw(n + 5, votes[3].fields().to_vec());
        assert_eq!(
            check(&mut r, &k, &votes, "duplicate first"),
            Out::Err(ReleaseError::Duplicate)
        );
        // Uncorrectable: f + 1 wrong votes
        let mut votes = s.clone();
        for v in votes.iter_mut().take(f + 1) {
            *v = wrong(v, &[768 + 1]);
        }
        assert_eq!(
            check(&mut r, &k, &votes, "f + 1 wrong"),
            Out::Err(ReleaseError::Uncorrectable)
        );
        // InvalidKey: every vote moved to one other polynomial, so the votes agree on a
        // vector that is not the key
        let votes: Vec<Share> = s.iter().map(|v| wrong(v, &[0])).collect();
        assert_eq!(
            check(&mut r, &k, &votes, "another vector"),
            Out::Err(ReleaseError::InvalidKey)
        );
    }
}

/// Inside the unique radius of the votes present, on fewer than 2f + 1 agreeing votes:
/// the decoder has the vector and names the wrong vote, and neither side releases.
#[test]
fn a_decoding_on_2f_agreeing_votes_is_not_released() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let k = key(&mut r, 7, 4);
    let f = k.p.f();
    let mut votes = k.shares[..2 * f + 1].to_vec();
    votes[0] = wrong(&votes[0], &[768 + 7]);
    assert_eq!(
        check(&mut r, &k, &votes, "four right, one wrong"),
        Out::Err(ReleaseError::Uncorrectable)
    );
    votes.push(k.shares[2 * f + 1].clone());
    assert_eq!(
        check(&mut r, &k, &votes, "five right, one wrong"),
        Out::Key(k.vector.clone(), vec![0], 2 * f + 1)
    );
}

/// Negative control: the model is given one more wrong vote than the code, and the two
/// results must differ in the validators named.
#[test]
fn a_changed_vote_is_seen() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let k = key(&mut r, 7, 5);
    let mut votes = k.shares.clone();
    votes[4] = wrong(&votes[4], &[700]);
    let m = model(&mut r, &[], k.p, &k.vector, &votes);
    let c = code(k.p, &k.ek, &k.shares, &m);
    assert_eq!(m, Out::Key(k.vector.clone(), vec![4], 6));
    assert_eq!(c, Out::Key(k.vector.clone(), vec![], 7));
}

/// The multiplicity of the list decoder and the smallest agreement it reaches.
#[test]
fn list_decoding_parameters_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let opt = |r: &mut Runner, req: Req| {
        let reply = r.call(req.as_str());
        let mut reply = Reply::new(&reply);
        reply.opt(|x| x.int() as usize)
    };
    let mut rng = Rng::new(0x65_0001);
    let mut cases: Vec<(usize, usize, usize, usize)> = vec![];
    // the code's own uses: n votes, degree f + ell_s - 1, agreement n - f, cap 24
    for (n, ell_s) in [
        (10usize, 2usize),
        (13, 2),
        (100, 8),
        (100, 12),
        (400, 32),
        (2000, 128),
    ] {
        let f = (n - 1) / 3;
        cases.push((n, f + ell_s - 1, n - f, 24));
        cases.push((n - f, f + ell_s - 1, n - 2 * f, 24));
    }
    for _ in 0..400 {
        let m = rng.range(1, 60) as usize;
        let d = rng.below(m as u64) as usize;
        let a = rng.range(1, m as u64 + 1) as usize;
        cases.push((m, d, a, rng.range(1, 25) as usize));
    }
    let (mut some, mut none) = (0, 0);
    for (m, d, a, cap) in cases {
        let want = opt(&mut r, Req::new("gs_params").tok(m).tok(d).tok(a).tok(cap));
        let got = gs_params(m, d, a, cap);
        assert_eq!(got.map(|g| g.0), want, "gs_params {m} {d} {a} {cap}");
        if let Some((s, c_max, l_max)) = got {
            // the other two results are functions of the multiplicity
            assert_eq!((c_max, l_max), (a * s - 1, (a * s - 1) / d));
            some += 1;
        } else {
            none += 1;
        }
        // floors from 1 (the code's callers pass at least d + 1) to past m
        for fl in [1, d + 1, a, m, m + 1] {
            let want = opt(
                &mut r,
                Req::new("smallest_agreement")
                    .tok(m)
                    .tok(d)
                    .tok(fl)
                    .tok(cap),
            );
            assert_eq!(
                smallest_agreement(m, d, fl, cap),
                want,
                "smallest_agreement {m} {d} {fl} {cap}"
            );
        }
    }
    assert!(some > 100 && none > 50, "{some} {none}");
}
