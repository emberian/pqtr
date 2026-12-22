//! Shapes are checked before anything is sized by them.

use crate::gauss::ShakeRng;
use crate::params::C1Params;
use crate::shamir::ShamirCtx;
use crate::v3s::{
    self, BlockProof, PartyPoint, SessionId, SessionKind, Shape, V3sError, V3sProof, V3sSpec,
};

/// A V3S spec is a caller's numbers. A degree so large that `masked * (degree + 1)` or
/// `projected * degree` wraps to a small product must not make a two-coefficient proof look
/// well formed, and a table of the
/// powers of a party's point is never as long as such a degree says. (Evidence is judged under
/// the spec the verifier derives, so no network input reaches these functions with a foreign
/// spec; they refuse one all the same.)
#[test]
fn c1v2_v3s_refuses_a_shape_before_it_allocates() {
    let q = C1Params::TOY_D256.q;
    let shamir = ShamirCtx::new(q, 7);
    let session = SessionId {
        kind: SessionKind::Prep,
        chain: 1,
        epoch: 0,
        pool: 3,
    };
    let good = V3sSpec {
        rows: 8,
        dim: 16,
        sigma_deal: 6.0,
        degree: 2,
    };
    let blocks = [good];
    let shape = Shape {
        session: &session,
        blocks: &blocks,
        masked: 2,
        projected: 2,
    };
    let mut rng = ShakeRng::from_parts(&[b"shapes"]);
    let secrets = vec![vec![1u64; good.dim]];
    let (proof, openings) = v3s::deal(&shape, &shamir, 5, &secrets, &mut rng);
    assert_eq!(
        v3s::verify_opening(&shape, &shamir, 5, 1, &proof, &openings[1]),
        Ok(())
    );

    // 2 * (2^63 + 1) wraps to 2 and 2 * 2^63 wraps to 0.
    for degree in [usize::MAX, 1usize << 63, (1usize << 63) - 1 + (1 << 62)] {
        let huge_blocks = [V3sSpec {
            rows: 2,
            degree,
            ..good
        }];
        let huge = Shape {
            blocks: &huge_blocks,
            ..shape
        };
        for len in [0usize, 2] {
            let small = V3sProof {
                root: proof.root,
                g: vec![0; len],
                blocks: vec![BlockProof {
                    v0: vec![0; 2],
                    u: vec![0; len],
                }],
            };
            assert_eq!(
                v3s::verify_public(shamir.m, &huge, &small),
                Err(V3sError::Malformed),
                "degree {degree}, {len} coefficients"
            );
            assert!(v3s::verify_opening(&huge, &shamir, 5, 1, &small, &openings[1]).is_err());
            assert!(v3s::verify_share(&huge, &shamir, 5, 1, &small, &openings[1]).is_err());
        }
    }
    // Both products wrap to lengths a proof can have: 4 * (2^62 + 1) to 4 and 4 * 2^62 to 0.
    let both_blocks = [V3sSpec {
        rows: 2,
        degree: 1usize << 62,
        ..good
    }];
    let both = Shape {
        blocks: &both_blocks,
        masked: 4,
        projected: 4,
        ..shape
    };
    let small = V3sProof {
        root: proof.root,
        g: vec![0; 4],
        blocks: vec![BlockProof {
            v0: vec![0; 2],
            u: Vec::new(),
        }],
    };
    assert_eq!(
        v3s::verify_public(shamir.m, &both, &small),
        Err(V3sError::Malformed)
    );
    assert_eq!(
        v3s::verify_share(&both, &shamir, 5, 1, &small, &openings[1]),
        Err(V3sError::Malformed)
    );
    // A degree of n or more is no sharing degree among n parties: the share check refuses it
    // without building the table of powers, for a proof of exactly that (large) shape too.
    let degree = 1usize << 20;
    let wide_blocks = [V3sSpec { degree, ..good }];
    let wide = Shape {
        blocks: &wide_blocks,
        ..shape
    };
    let long = V3sProof {
        root: proof.root,
        g: vec![0; 2 * (degree + 1)],
        blocks: vec![BlockProof {
            v0: vec![0; good.rows],
            u: vec![0; 2 * degree],
        }],
    };
    assert_eq!(
        v3s::verify_share(&wide, &shamir, 5, 1, &long, &openings[1]),
        Err(V3sError::Malformed)
    );
    let point = PartyPoint::new(&shamir, 1, usize::MAX);
    let share = v3s::DealtShare {
        dealer: 5,
        proof: &proof,
        opening: &openings[1],
    };
    // The honest share under the honest shape, checked with a point made for another degree.
    assert_eq!(
        v3s::verify_shares(&shape, &shamir, &point, &[share]),
        vec![Err(V3sError::Malformed)]
    );
    let wrong_degree = PartyPoint::new(&shamir, 1, 3);
    assert_eq!(
        v3s::verify_shares(&shape, &shamir, &wrong_degree, &[share]),
        vec![Err(V3sError::Malformed)]
    );
    let right = PartyPoint::new(&shamir, 1, 2);
    assert_eq!(
        v3s::verify_shares(&shape, &shamir, &right, &[share]),
        vec![Ok(())]
    );
}
