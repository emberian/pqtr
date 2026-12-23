//! The key as a function of the bit candidates: one unpacked key-generation session, every
//! party run through `Party::step`, against `mpc_key` of MLKEM_Keygen.thy (through
//! `mpc_key_fn`, the function it is the distribution of) and `z_of` of Shared_Z.thy.
//!
//! The test delivers every message and puts every post on the chain; nobody is corrupt. It
//! reads each party's shares of the bit candidates before the party erases them, interpolates
//! the secrets x, and gives the model the x of the rows the session used. The model returns
//! the squares and the 1536 coefficients of s and e. The code's squares are on the chain. Its
//! coefficients are recovered from the shares the parties keep (ŝ) and post (t̂) by undoing
//! the rest of key generation, which the model leaves as a parameter (`mk`).
use pqtr_conformance::{Reply, Req, Runner};
use pqtr_mpc::Params;
use pqtr_mpc::conformance::{canonical_root_inv, keygen_plan};
use pqtr_mpc::field::{F, Q};
use pqtr_mpc::protocol::{
    BITS_PER_KEY, Chain, Kind, Party, Pid, Plan, Post, PostBody, Round, public_view,
};
use pqtr_mpc::release::{Z_ELEMS, z_from_shared};
use pqtr_mpc::ring::{self, Matrix};
use pqtr_mpc::sharing::{dot, interpolate};
use std::collections::BTreeMap;

const NEEDS: &[&str] = &["kb_mpc_key", "z_of"];

struct Session {
    rhos: Vec<[u8; 32]>,
    /// The secret of every bit-candidate row, then of every row of r.
    secrets: Vec<F>,
    main_rows: usize,
    /// The opened squares, from the chain.
    y: Vec<F>,
    /// Per key: ŝ, r, t̂, interpolated from what the parties keep and post.
    keys: Vec<(Vec<F>, Vec<F>, Vec<F>)>,
}

/// The value at 0 of the polynomial of degree at most `d` through `shares` (one per party, at
/// the parties' points), after checking that every party's share is on it.
fn secret_of(points: &[F], d: usize, shares: &[F]) -> F {
    let basis = &points[..d + 1];
    let mut targets = vec![F(0)];
    targets.extend_from_slice(&points[d + 1..]);
    let rows = interpolate(basis, &targets);
    let mut values = rows.chunks_exact(d + 1).map(|c| dot(c, &shares[..d + 1]));
    let at0 = values.next().unwrap();
    for (v, &share) in values.zip(&shares[d + 1..]) {
        assert_eq!(
            v, share,
            "the shares are not on one polynomial of degree {d}"
        );
    }
    at0
}

fn run(n: usize, session: [u8; 32], rhos: &[[u8; 32]]) -> Session {
    let params = Params::new(n).unwrap();
    let plan: Plan = keygen_plan(params, session, rhos, Default::default());
    let Kind::KeyGen { main_rows, .. } = plan.kind else {
        panic!("an unpacked key-generation plan")
    };
    let pids: Vec<Pid> = plan.participants();
    let points: Vec<F> = pids.iter().map(|p| plan.points[p]).collect();
    let d = params.f();
    let mut parties: Vec<Party<'_>> = pids
        .iter()
        .map(|&p| Party::new(&plan, p, [0x40 + p as u8; 32]))
        .collect();
    let mut chain = Chain::default();
    // What each party received in each point-to-point round, by sender.
    let mut delivered: BTreeMap<(Round, Pid), BTreeMap<Pid, Vec<F>>> = BTreeMap::new();
    let mut x_shares: Vec<Vec<F>> = Vec::new();
    let mut opened: Vec<Vec<F>> = Vec::new();
    let mut rounds = plan.schedule();
    rounds.extend([Round::Erase, Round::Open]);
    for round in rounds {
        if round == Round::Erase {
            // Before anything is erased: every party's shares of the rows of type 0.
            x_shares = parties.iter().map(|p| p.payload_rows(0).to_vec()).collect();
        }
        let mut posts = Vec::new();
        let mut sent = Vec::new();
        for party in parties.iter_mut() {
            let me = party.me;
            let inbox = |r: Round| delivered.get(&(r, me)).cloned().unwrap_or_default();
            let out = party.step(round, &inbox, &chain);
            assert!(!party.complaint(), "party {me} complains in {round:?}");
            sent.extend(out.p2p.into_iter().map(|(to, body)| (me, to, body)));
            posts.extend(out.post.map(|body| Post {
                round,
                from: me,
                body,
            }));
        }
        for (from, to, body) in sent {
            delivered.entry((round, to)).or_default().insert(from, body);
        }
        for post in posts {
            if round == Round::Open {
                let PostBody::Fields(t) = &post.body else {
                    panic!("the opening is field elements")
                };
                opened.push(t.clone());
            }
            chain.push(post);
        }
        // The round is over. A party acts only on a chain in which the earlier rounds are
        // final; in an honest session nobody complains, so the complaint and answer rounds of
        // a point-to-point round close empty.
        chain.finalize(round);
        if let Some((complain, answer)) = plan.complaint_rounds(round) {
            chain.finalize(complain);
            chain.finalize(answer);
        }
    }
    let view = public_view(&plan, &chain).expect("the coin opens");
    assert!(!view.missing_y);
    assert_eq!(opened.len(), n, "every party posts its shares of t̂");
    let rows = main_rows + rhos.len() * Z_ELEMS;
    let secrets: Vec<F> = (0..rows)
        .map(|m| {
            secret_of(
                &points,
                d,
                &x_shares.iter().map(|s| s[m]).collect::<Vec<_>>(),
            )
        })
        .collect();
    let kept: Vec<&Vec<F>> = parties
        .iter()
        .map(|p| p.kept_shares().expect("kept shares"))
        .collect();
    let at0 = |shares: &[&Vec<F>], i: usize| {
        secret_of(&points, d, &shares.iter().map(|s| s[i]).collect::<Vec<_>>())
    };
    let opened: Vec<&Vec<F>> = opened.iter().collect();
    let per_key = 768 + Z_ELEMS;
    let keys = (0..rhos.len())
        .map(|k| {
            let s_hat = (0..768).map(|i| at0(&kept, k * per_key + i)).collect();
            let r = (768..per_key)
                .map(|i| at0(&kept, k * per_key + i))
                .collect();
            let t_hat = (0..768).map(|i| at0(&opened, k * 768 + i)).collect();
            (s_hat, r, t_hat)
        })
        .collect();
    Session {
        rhos: rhos.to_vec(),
        secrets,
        main_rows,
        y: view.y,
        keys,
    }
}

/// Undo `Matrix::expand(rho).apply`: the coefficients of s and e from ŝ and t̂. The result is
/// checked by applying the map again.
fn coefficients(rho: [u8; 32], s_hat: &[F], t_hat: &[F]) -> Vec<F> {
    let matrix = Matrix::expand(rho);
    let mut product = vec![F(0); 768];
    matrix.add_product(s_hat, &mut product);
    let mut se: Vec<F> = s_hat.to_vec();
    se.extend(t_hat.iter().zip(&product).map(|(&t, &p)| t - p));
    ring::inverse(&mut se);
    let mut again = se.clone();
    matrix.apply(&mut again);
    assert_eq!(&again[..768], s_hat);
    assert_eq!(&again[768..], t_hat);
    se
}

fn model_key(r: &mut Runner, xs: &[F]) -> (Vec<F>, Vec<i128>) {
    let reply = r.call(Req::new("kb_mpc_key").list(xs.iter().map(|x| x.0)).as_str());
    let mut reply = Reply::new(&reply);
    let squares = reply.ints().into_iter().map(|v| F(v as u16)).collect();
    let se = reply.ints();
    reply.end();
    (squares, se)
}

fn centred(c: i128) -> F {
    assert!((-2..=2).contains(&c), "a CBD_2 coefficient");
    F(c.rem_euclid(Q as i128) as u16)
}

/// The rows the session turns into bits: the first `keys * BITS_PER_KEY` whose opened square
/// is not zero. The model has no definition of this choice (its inputs are nonzero by
/// assumption); this is the reading under which the comparison below holds.
fn used_rows(s: &Session) -> Vec<usize> {
    let rows: Vec<usize> = (0..s.main_rows)
        .filter(|&m| s.y[m] != F(0))
        .take(s.rhos.len() * BITS_PER_KEY)
        .collect();
    assert_eq!(
        rows.len(),
        s.rhos.len() * BITS_PER_KEY,
        "enough nonzero rows"
    );
    rows
}

fn check(r: &mut Runner, s: &Session) {
    let rows = used_rows(s);
    // Every opened square is the square of its row's secret.
    for m in 0..s.main_rows {
        assert_eq!(s.y[m], s.secrets[m] * s.secrets[m], "row {m}");
    }
    for (k, (s_hat, shared_r, t_hat)) in s.keys.iter().enumerate() {
        let rows = &rows[k * BITS_PER_KEY..(k + 1) * BITS_PER_KEY];
        let xs: Vec<F> = rows.iter().map(|&m| s.secrets[m]).collect();
        let (squares, se) = model_key(r, &xs);
        let opened: Vec<F> = rows.iter().map(|&m| s.y[m]).collect();
        assert_eq!(squares, opened, "key {k}: the opened squares");
        let se: Vec<F> = se.into_iter().map(centred).collect();
        assert_eq!(
            se,
            coefficients(s.rhos[k], s_hat, t_hat),
            "key {k}: the coefficients of s and e"
        );
        // The rows of r are the secrets after the bit candidates, and z is their integer.
        let at = s.main_rows + k * Z_ELEMS;
        assert_eq!(shared_r, &s.secrets[at..at + Z_ELEMS], "key {k}: r");
        let z = r.call(Req::new("z_of").list(shared_r.iter().map(|x| x.0)).as_str());
        let code = z_from_shared(shared_r);
        let code = code
            .iter()
            .rev()
            .fold(String::new(), |acc, b| acc + &format!("{b:02x}"));
        assert_eq!(format!("{:0>64}", to_hex(&z)), code, "key {k}: z");
    }
}

/// A decimal string as hexadecimal digits.
fn to_hex(decimal: &str) -> String {
    let mut limbs = [0u8; 32];
    for d in decimal.trim().bytes() {
        let mut carry = (d - b'0') as u32;
        for b in limbs.iter_mut() {
            let v = *b as u32 * 10 + carry;
            *b = v as u8;
            carry = v >> 8;
        }
    }
    limbs.iter().rev().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn one_key_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let s = run(4, [7; 32], &[[1; 32]]);
    check(&mut r, &s);
}

/// Two keys in one session (the second key's bits and its rows of r start where the first
/// key's end), seven parties, degree 2.
#[test]
fn two_keys_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let s = run(7, [8; 32], &[[2; 32], [3; 32]]);
    check(&mut r, &s);
    // The bits cover both values and the roots a good part of the field.
    let rows = used_rows(&s);
    let ones = rows
        .iter()
        .filter(|&&m| canonical_root_inv(s.y[m]).unwrap() * s.secrets[m] == F(1))
        .count();
    assert!(ones > rows.len() / 3 && ones < 2 * rows.len() / 3);
}

/// Controls. Negating one used secret leaves its square and flips its bit, so the model's
/// coefficients move and no longer match the code's; replacing it by another element moves
/// the square.
#[test]
fn control_a_changed_secret_disagrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let s = run(4, [9; 32], &[[4; 32]]);
    let rows = used_rows(&s);
    let (s_hat, _, t_hat) = &s.keys[0];
    let code = coefficients(s.rhos[0], s_hat, t_hat);
    let opened: Vec<F> = rows.iter().map(|&m| s.y[m]).collect();
    for at in [0, 1, 2, 3, 4 * 767 + 2, BITS_PER_KEY - 1] {
        let mut xs: Vec<F> = rows.iter().map(|&m| s.secrets[m]).collect();
        xs[at] = F(0) - xs[at];
        let (squares, se) = model_key(&mut r, &xs);
        assert_eq!(squares, opened);
        let se: Vec<F> = se.into_iter().map(centred).collect();
        let differing: Vec<usize> = (0..1536).filter(|&c| se[c] != code[c]).collect();
        assert_eq!(
            differing,
            vec![at / 4],
            "bit {at} belongs to coefficient {}",
            at / 4
        );
        xs[at] = xs[at] + F(1);
        let (squares, _) = model_key(&mut r, &xs);
        assert_ne!(squares, opened);
    }
}
