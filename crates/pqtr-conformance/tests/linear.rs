//! Route M of pqtr-sched (src/linear.rs) against Linear_Release.thy at the code's field
//! (export `linear`, driver `runner/linear.sml`).
//!
//! Part 1: the field p = 2^32 - 5; member j's share of a mask (`share`, at the point j + 1),
//! the masked vector (`mask`) and a member's sum over orders (`accumulate`), against `share`,
//! `masked` and `msum` of locale `linear_release`.
//!
//! Part 2: the batch rule and a member's sum over a batch (`LinearPolicy::digests`,
//! `member_sum`) against `accepts` and `member_sum` of locale `linear_batch`, on batches of
//! sealed orders and orders changed by a builder: a repeated order, a ciphertext copied from
//! another order, a changed padded share, a changed masked vector. The model's digest, pad and
//! decapsulation are parameters; the test gives them as tables of the code's values (the
//! code's digest of every order, the secret each member decapsulates, the pad under it). What
//! is compared is how the code puts them together.
use pqtr_conformance::{Req, Rng, Runner};
use pqtr_core::Slot;
use pqtr_sched::conformance::linear as lin;
use pqtr_sched::{Epoch, Kind, LinearPolicy, Master, Member, Tag};

const NEEDS: &[&str] = &[
    "lin_field",
    "lin_share",
    "lin_masked",
    "lin_msum",
    "lin_accepts",
    "lin_member_sum",
];

fn field_elements(rng: &mut Rng, k: usize) -> Vec<u64> {
    (0..k)
        .map(|_| match rng.below(8) {
            0 => 0,
            1 => 1,
            2 => lin::P - 1,
            _ => rng.below(lin::P),
        })
        .collect()
}

#[test]
fn field_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(32);
    let edges = [
        0,
        1,
        2,
        5,
        0xffff_ffff - 5,
        lin::P - 2,
        lin::P - 1,
        1 << 31,
        (1 << 32) - 6,
    ];
    let mut pairs: Vec<(u64, u64)> = edges
        .iter()
        .flat_map(|&a| edges.iter().map(move |&b| (a, b)))
        .collect();
    pairs.extend((0..3000).map(|_| (rng.below(lin::P), rng.below(lin::P))));
    for (a, b) in pairs {
        for (op, code) in [
            ("add", lin::add(a, b)),
            ("sub", lin::sub(a, b)),
            ("mul", lin::mul(a, b)),
        ] {
            let model = r.ints(&format!("lin_field {op} {a} {b}"))[0];
            assert_eq!(i128::from(code), model, "{op} {a} {b}");
        }
    }
    for a in edges
        .iter()
        .copied()
        .chain((0..500).map(|_| rng.range(1, lin::P)))
    {
        if a == 0 {
            continue;
        }
        let model = r.ints(&format!("lin_field inv {a}"))[0];
        assert_eq!(i128::from(lin::inv(a)), model, "inv {a}");
        assert_eq!(lin::mul(a, lin::inv(a)), 1);
    }
}

#[test]
fn shares_masks_and_sums_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(33);
    for case in 0..200 {
        let n = rng.range(1, 12) as usize;
        let t = rng.range(1, n as u64 + 1) as usize;
        let w = rng.range(1, 9) as usize;
        let orders: Vec<(Vec<u64>, Vec<Vec<u64>>)> = (0..rng.range(1, 5))
            .map(|_| {
                (
                    field_elements(&mut rng, w),
                    (0..t - 1).map(|_| field_elements(&mut rng, w)).collect(),
                )
            })
            .collect();
        let shares: Vec<Vec<Vec<u64>>> =
            orders.iter().map(|(m, cs)| lin::share(m, cs, n)).collect();
        for (o, (m, cs)) in orders.iter().enumerate() {
            for j in 0..n {
                let model = r.ints(Req::new("lin_share").list(m).lists(cs).tok(j).as_str());
                let code: Vec<i128> = shares[o][j].iter().map(|&v| i128::from(v)).collect();
                assert_eq!(code, model, "case {case}, order {o}, member {j}");
            }
            let x = field_elements(&mut rng, w);
            let model = r.ints(Req::new("lin_masked").list(&x).list(m).as_str());
            let code: Vec<i128> = lin::mask(&x, m).iter().map(|&v| i128::from(v)).collect();
            assert_eq!(code, model, "case {case}: masked");
        }
        for j in 0..n {
            let mut acc = vec![0u64; w];
            for s in &shares {
                lin::accumulate(&mut acc, &s[j]);
            }
            let mut req = Req::new("lin_msum").tok(w).tok(orders.len());
            for (m, cs) in &orders {
                req = req.list(m).lists(cs);
            }
            let model = r.ints(req.tok(j).as_str());
            let code: Vec<i128> = acc.iter().map(|&v| i128::from(v)).collect();
            assert_eq!(code, model, "case {case}: member {j}'s sum");
        }
    }
}

struct Fixture {
    masters: Vec<Master>,
    epochs: Vec<Epoch>,
    policy: LinearPolicy,
    n: usize,
    ticks: usize,
}

fn fixture(n: usize, t: usize, ticks: usize) -> Fixture {
    let tag = Tag::new(
        Kind::Aggregate,
        Slot {
            chain_id: 9,
            epoch: 1,
            round: 1,
            outcome: 0,
        },
    );
    let masters: Vec<Master> = (0..n).map(|_| Master::generate().unwrap()).collect();
    let epochs: Vec<Epoch> = masters
        .iter()
        .enumerate()
        .map(|(i, m)| m.commit(i as Member, &[tag]).unwrap())
        .collect();
    let members: Vec<_> = epochs
        .iter()
        .map(|e| (e.commitment(), e.publish(tag).unwrap()))
        .collect();
    let policy = LinearPolicy::new(tag, t, ticks, &members).unwrap();
    Fixture {
        masters,
        epochs,
        policy,
        n,
        ticks,
    }
}

/// Distinct values by distinct numbers.
struct Numbers<T>(Vec<T>);

impl<T: PartialEq + Clone> Numbers<T> {
    fn of(&mut self, x: &T) -> usize {
        self.0.iter().position(|y| y == x).unwrap_or_else(|| {
            self.0.push(x.clone());
            self.0.len() - 1
        })
    }
}

/// The batch rule and every member's sum, on both sides. Returns whether the batch was taken.
fn batch_agrees(r: &mut Runner, f: &Fixture, orders: &[Vec<u8>], name: &str) -> bool {
    let refs: Vec<&[u8]> = orders.iter().map(|o| o.as_slice()).collect();
    let code = lin::digests(&f.policy, b"", &refs);
    let mut heads = Numbers(vec![]);
    let mut cts = Numbers(vec![]);
    let parts: Vec<_> = orders
        .iter()
        .map(|o| lin::parts(&f.policy, o, f.n))
        .collect();
    let mut batch = Req::new("").tok(orders.len());
    let mut shape = vec![];
    for (head, wraps) in &parts {
        let h = heads.of(head);
        let c: Vec<usize> = wraps.iter().map(|w| cts.of(&w.0)).collect();
        batch = batch
            .tok(h)
            .list(&c)
            .lists(wraps.iter().map(|w| w.1.clone()));
        shape.push((h, c));
    }
    let batch = batch.as_str().trim().to_string();
    let accepts = r.call(&format!("lin_accepts {} {batch}", f.n)) == "1";
    assert_eq!(code.is_ok(), accepts, "{name}: the code says {code:?}");
    let Ok((_, keyed)) = code else { return false };
    let mut digests = Numbers(vec![]);
    let dg: Vec<String> = shape
        .iter()
        .zip(&keyed)
        .map(|((h, c), d)| {
            let d = digests.of(d);
            let c: Vec<String> = c.iter().map(|x| x.to_string()).collect();
            format!("{h} {} {} {d}", c.len(), c.join(" "))
        })
        .collect();
    for j in 0..f.n {
        let (secrets, pads, sum) =
            lin::member(&f.policy, &f.masters[j], &f.epochs[j], j, &refs, &keyed).unwrap();
        let mut ss = Numbers(vec![]);
        let mut pv = vec![];
        let mut dc = vec![];
        for (o, (secret, pad)) in secrets.iter().zip(&pads).enumerate() {
            let k = ss.of(secret);
            let d = digests.of(&keyed[o]);
            pv.push(
                Req::new("")
                    .tok(k)
                    .tok(d)
                    .tok(j)
                    .list(pad)
                    .as_str()
                    .trim()
                    .to_string(),
            );
            dc.push(format!("{} {k}", shape[o].1[j]));
        }
        let req = format!(
            "lin_member_sum {} {} {} {} {} {} {} {} {batch}",
            dg.len(),
            dg.join(" "),
            pv.len(),
            pv.join(" "),
            dc.len(),
            dc.join(" "),
            f.ticks,
            j
        );
        let model = r.ints(&req);
        let code: Vec<i128> = sum.iter().map(|&v| i128::from(v)).collect();
        assert_eq!(code, model, "{name}: member {j}'s sum");
    }
    true
}

#[test]
fn batches_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(34);
    for (n, t, ticks) in [(4, 3, 8), (5, 2, 3)] {
        let f = fixture(n, t, ticks);
        let vec32 =
            |rng: &mut Rng| -> Vec<u32> { (0..ticks).map(|_| rng.below(lin::P) as u32).collect() };
        let sealed: Vec<Vec<u8>> = (0..4)
            .map(|_| f.policy.seal(b"", &vec32(&mut rng)).unwrap())
            .collect();
        let ct_at = |o: &[u8], j: usize| {
            let (head, _) = lin::parts(&f.policy, o, n);
            head.len() + j * (1088 + 4 * ticks)
        };
        let mut cases: Vec<(String, Vec<Vec<u8>>, bool)> = vec![
            ("one order".into(), sealed[..1].to_vec(), true),
            ("four orders".into(), sealed.clone(), true),
            (
                "a repeated order".into(),
                vec![sealed[0].clone(), sealed[1].clone(), sealed[0].clone()],
                false,
            ),
        ];
        // another order's ciphertext for member 1, at member 1
        let mut copied = sealed[1].clone();
        let at = ct_at(&copied, 1);
        copied[at..at + 1088].copy_from_slice(&sealed[0][at..at + 1088]);
        cases.push((
            "a ciphertext copied to the same member".into(),
            vec![sealed[0].clone(), copied],
            false,
        ));
        // another order's ciphertext for member 1, at member 2
        let mut moved = sealed[1].clone();
        let (from, to) = (ct_at(&moved, 1), ct_at(&moved, 2));
        moved[to..to + 1088].copy_from_slice(&sealed[0][from..from + 1088]);
        cases.push((
            "a ciphertext copied to another member".into(),
            vec![sealed[0].clone(), moved],
            true,
        ));
        // member 0's padded share moved by one in its first tick (kept below p)
        let mut padded = sealed[2].clone();
        let at = ct_at(&padded, 0) + 1088;
        let v = u32::from_le_bytes(padded[at..at + 4].try_into().unwrap());
        padded[at..at + 4].copy_from_slice(&(if v == 0 { 1 } else { v - 1 }).to_le_bytes());
        cases.push((
            "a changed padded share".into(),
            vec![sealed[0].clone(), padded],
            true,
        ));
        // the masked vector's first tick changed (kept below p)
        let mut y = sealed[3].clone();
        let at = ct_at(&y, 0) - 4 * ticks;
        let v = u32::from_le_bytes(y[at..at + 4].try_into().unwrap());
        y[at..at + 4].copy_from_slice(&(if v == 0 { 1 } else { v - 1 }).to_le_bytes());
        cases.push((
            "a changed masked vector".into(),
            vec![y, sealed[1].clone()],
            true,
        ));
        for (name, orders, taken) in &cases {
            let got = batch_agrees(&mut r, &f, orders, name);
            assert_eq!(got, *taken, "{name}: the case is what it is named");
        }
    }
}

/// A control: a pad table that leaves out one member's pad for one order makes the model's sum
/// differ from the code's, so the comparison reads the pads.
#[test]
fn a_missing_pad_is_noticed() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let f = fixture(4, 3, 4);
    let order = f.policy.seal(b"", &[1, 2, 3, 4]).unwrap();
    let refs = [order.as_slice()];
    let (_, keyed) = lin::digests(&f.policy, b"", &refs).unwrap();
    let (_, wraps) = lin::parts(&f.policy, &order, 4);
    let (_, _, sum) =
        lin::member(&f.policy, &f.masters[0], &f.epochs[0], 0, &refs, &keyed).unwrap();
    let batch = Req::new("")
        .tok(1)
        .tok(0)
        .list(0..4)
        .lists(wraps.iter().map(|w| w.1.clone()));
    let req = format!(
        "lin_member_sum 1 0 4 0 1 2 3 0 0 0 0 4 0 {}",
        batch.as_str().trim()
    );
    let model = r.ints(&req);
    let code: Vec<i128> = sum.iter().map(|&v| i128::from(v)).collect();
    assert_ne!(code, model);
}
