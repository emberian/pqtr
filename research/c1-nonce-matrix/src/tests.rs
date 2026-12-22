//! Toy-size checks (degree 256, n = 7, f = 2; the widths are those of the real profile).

use super::*;
use pqtr_c1::msg::trusted_setup;

struct World {
    ctx: Ctx,
    mk: MasterKey,
    shares: Vec<PoolShare>,
    w: Vec<Poly>,
    pool: u64,
}

fn world(nm: NmParams, seed: &[u8]) -> World {
    let ctx = Ctx::new(C1Params::TOY_D256, 7, 2, nm);
    let mut rng = ShakeRng::from_parts(&[b"c1nm/test", seed]);
    let (roster, keys) = trusted_setup(ctx.setup.n, &[7u8; 32]);
    let mk = trusted_master_key(&ctx, &mut rng);
    let pool = 5;
    let (shares, stats) = run_prep(&ctx, &roster, &keys, pool, 2, &mut rng);
    assert_eq!(stats.dealers, ctx.setup.committee(pool).len());
    let parties: Vec<usize> = (0..ctx.setup.n).collect();
    let w_shares: Vec<Vec<Poly>> = shares.iter().map(|s| w_share(&ctx, &mk.mpk, s)).collect();
    let (w, off) = certify_w(&ctx, &parties, &w_shares).expect("W certifies");
    assert!(off.is_empty());
    World {
        ctx,
        mk,
        shares,
        w,
        pool,
    }
}

fn release(wd: &World, id: &[u8]) -> (ReleaseCtx, Vec<Poly>) {
    let rc = release_ctx(&wd.ctx, &wd.mk.mpk, wd.pool, &wd.w, id);
    let z1 = (0..wd.ctx.setup.n)
        .map(|i| release_share(&wd.ctx, &rc, &wd.shares[i], &wd.mk.s_shares[i]))
        .collect();
    (rc, z1)
}

#[test]
fn c1nm_one_message_release_decrypts_despite_f_wrong_shares() {
    let wd = world(NmParams::G5, b"e2e");
    let ctx = &wd.ctx;
    let id = b"height 9, block 0xabc".to_vec();
    // The sender needs only mpk and the identity; the ciphertext is v2's.
    let ct = ibe::encrypt_with_seed(
        &ctx.ring,
        &wd.mk.mpk,
        &id,
        b"sealed until decided",
        b"",
        [3u8; 32],
    );
    let (rc, mut z1) = release(&wd, &id);
    // f validators send values off the polynomial.
    let mut rng = ShakeRng::from_parts(&[b"c1nm/garbage"]);
    for bad in [1usize, 4] {
        z1[bad] = Poly(
            (0..ctx.d())
                .map(|_| rng.next_mod_q(ctx.ring.m.q, 61))
                .collect(),
        );
    }
    let parties: Vec<usize> = (0..ctx.setup.n).collect();
    let (key, off) = combine(ctx, &wd.mk.mpk, &rc, &parties, &z1).expect("combines");
    assert_eq!(off, vec![1, 4]);
    let pt = ibe::decrypt(
        &ctx.ring,
        &wd.mk.mpk,
        &ctx.key_bounds(),
        &id,
        &key,
        &ct,
        b"",
    )
    .expect("decrypts");
    assert_eq!(pt, b"sealed until decided");
    // The key is bound to its identity.
    let other = b"height 9, block 0xdef".to_vec();
    assert!(ibe::key_valid(&ctx.ring, &wd.mk.mpk, &ctx.key_bounds(), &other, &key).is_err());
    // Three wrong shares exceed the radius: no key.
    z1[6] = z1[1].clone();
    assert!(combine(ctx, &wd.mk.mpk, &rc, &parties, &z1).is_none());
}

/// A share with a coefficient outside `Z_q`, or of another length, counts as a wrong share of
/// its sender and never reaches the decoder's arithmetic. A share equal to the right one modulo
/// `q` but not reduced is refused too: it would be a second encoding.
#[test]
fn c1nm_malformed_shares_are_their_senders_fault() {
    let wd = world(NmParams::G5, b"malformed");
    let ctx = &wd.ctx;
    let parties: Vec<usize> = (0..ctx.setup.n).collect();
    let (rc, z1) = release(&wd, b"height 3");
    let good = combine(ctx, &wd.mk.mpk, &rc, &parties, &z1)
        .expect("combines")
        .0;
    let w: Vec<Vec<Poly>> = wd
        .shares
        .iter()
        .map(|s| w_share(ctx, &wd.mk.mpk, s))
        .collect();
    let spoil: [fn(&mut Vec<u64>, u64); 4] = [
        |p, _| p[0] = u64::MAX,
        |p, q| p[0] += q,
        |p, _| p.truncate(p.len() - 1),
        |p, _| p.push(0),
    ];
    for (i, spoil) in spoil.into_iter().enumerate() {
        let mut shares = z1.clone();
        spoil(&mut shares[i].0, ctx.ring.m.q);
        let (key, off) = combine(ctx, &wd.mk.mpk, &rc, &parties, &shares).expect("combines");
        assert_eq!((off, key.z_full0), (vec![i], good.z_full0.clone()));
        let mut shares = w.clone();
        spoil(&mut shares[i][1].0, ctx.ring.m.q);
        assert_eq!(
            certify_w(ctx, &parties, &shares),
            Some((wd.w.clone(), vec![i]))
        );
    }
    // Two polynomials whose lengths are wrong and whose total is right.
    let mut shares = w.clone();
    let c = shares[2][0].0.pop().unwrap();
    shares[2][1].0.insert(0, c);
    assert_eq!(
        certify_w(ctx, &parties, &shares),
        Some((wd.w.clone(), vec![2]))
    );
}

/// The relation every released key has with the syndromes certified before the identity
/// existed: `(z0 - c1) + a z1 + (b - beta) c0 = w_0 + sum_j u_j w_j`.
/// A simulator has to meet it with short `z0, z1`; see REPORT.md.
#[test]
fn c1nm_released_key_satisfies_the_public_relation_with_w() {
    for nm in [NmParams::G5, NmParams::G10] {
        let wd = world(nm, b"star");
        let ctx = &wd.ctx;
        let ring = &ctx.ring;
        let id = b"some identity".to_vec();
        let (rc, z1_shares) = release(&wd, &id);
        let z0_shares: Vec<Poly> = (0..ctx.setup.n)
            .map(|i| release_share_z0(ctx, &rc, &wd.shares[i], &wd.mk.s_prime_shares[i]))
            .collect();
        let z0 = open_at_zero(ctx, &z0_shares);
        let z1 = open_at_zero(ctx, &z1_shares);
        let beta = ring.constant(ctx.setup.params.beta());
        let b_minus_beta = ring.ntt(&ring.sub(&wd.mk.mpk.key.b, &beta));
        let lhs = ring.add(
            &ring.add(&z0, &ring.mul(&wd.mk.mpk.a, &z1)),
            &ring.mul(&b_minus_beta, &rc.c0),
        );
        let mut rhs = wd.w[0].clone();
        for (wj, uj) in wd.w[1..].iter().zip(&rc.dv.u) {
            rhs = ring.add(&rhs, &ring.mul(&ring.ntt(wj), uj));
        }
        assert_eq!(lhs, rhs);
        // The first block of the completed key is z0 + c1.
        let parties: Vec<usize> = (0..ctx.setup.n).collect();
        let (key, _) = combine(ctx, &wd.mk.mpk, &rc, &parties, &z1_shares).expect("combines");
        let h_id = ring.expand_h_id(&id);
        let (_c0, c1) = ring.decomp(&ring.sub(&wd.mk.mpk.t, &w_id(ctx, &wd.w, &rc.dv, &h_id)));
        assert_eq!(key.z_full0, ring.add(&z0, &c1));
    }
}

/// Forks. `d_bar + 2` identities released on one pool give the master trapdoor by solving a
/// square linear system; `d_bar + 1` do not give it this way.
#[test]
fn c1nm_d_bar_plus_two_releases_on_one_pool_give_s_by_linear_algebra() {
    let wd = world(NmParams::G5, b"fork");
    let ctx = &wd.ctx;
    let k = ctx.nm.d_bar + 2;
    let mut rcs = Vec::new();
    let mut z1s = Vec::new();
    for i in 0..k {
        let id = format!("fork branch {i}").into_bytes();
        let (rc, shares) = release(&wd, &id);
        z1s.push(open_at_zero(ctx, &shares));
        rcs.push(rc);
    }
    let views: Vec<ForkView> = rcs
        .iter()
        .zip(&z1s)
        .map(|(rc, z1)| ForkView { rc, z1 })
        .collect();
    assert!(fork_recover_s(ctx, &views[..k - 1]).is_none());
    assert_eq!(fork_recover_s(ctx, &views), Some(wd.mk.s.clone()));
}

#[test]
fn c1nm_u_respects_the_spectral_cap() {
    let ctx = Ctx::new(C1Params::TOY_D256, 7, 2, NmParams::G5);
    let m = ctx.ring.m;
    // |1 + X|^2 at the roots of X^d + 1 is 2 + 2 cos(theta), at most 4 and close to it.
    let mut p = ctx.ring.zero();
    p.0[0] = 1;
    p.0[1] = 1;
    let got = joint_spectral_sq(m, &[p.clone()]);
    assert!(got <= 4.0 + 1e-9 && got > 3.99);
    // Parseval: the embeddings of a polynomial sum to d times its squared norm.
    let sum: f64 = embedding_sq(m, &p).iter().sum();
    assert!((sum - 2.0 * ctx.d() as f64).abs() < 1e-6);
    let unit = ctx.d() as f64 * ctx.nm.sigma_u * ctx.nm.sigma_u;
    let mut rehashed = 0;
    for i in 0..40u8 {
        let dv = derive(&ctx, 1, &[i], &[0u8; 32]);
        let v = joint_spectral_sq(m, &dv.u) / unit;
        assert!(v <= ctx.nm.tau && v > ctx.nm.d_bar as f64);
        rehashed += dv.rehashes;
    }
    assert!(rehashed < 20);
}
