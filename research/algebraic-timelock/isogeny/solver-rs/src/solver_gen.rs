//! The per-puzzle sequential path of the isogeny time-lock puzzle of eprint 2026/2306 (pqTLP),
//! written as a macro over the field type so that it can be instantiated twice: once over the real
//! GF(p^2) for timing, once over an instrumented GF(p^2) that counts operations and tracks the depth
//! of the dependency graph.
//!
//! Expects in scope: `Fq`, the `ec` items (`Curve`, `Point`, `PointX`, `CouplePoint`,
//! `EllipticProduct`), `theta::product_isogeny_sqrt`, and two hooks:
//! `stage_mark(&'static str)` (called at the end of each phase of a chunk) and
//! `depth_floor(&mut Fq)` (called where a value depends on integers read out of field elements).

macro_rules! define_solver {
    () => {
        use num_bigint::BigUint;
        use num_traits::{One, Zero};

        pub const F_EXP: usize = 324; // 2^324 | p + 1
        pub const A_EXP: usize = 257; // psi is represented on the 2^257 torsion
        pub const U_EXP: usize = 67; // one chunk of the public walk is a 2^67-isogeny

        // ------------------------------------------------------------------
        // x-only arithmetic on Montgomery curves, projective constants
        // (A24p : C24) = (A + 2C : 4C)
        // ------------------------------------------------------------------

        #[derive(Clone, Copy, Debug)]
        pub struct XZ {
            pub X: Fq,
            pub Z: Fq,
        }

        #[derive(Clone, Copy, Debug)]
        pub struct ACurve {
            pub A24p: Fq,
            pub C24: Fq,
        }

        impl ACurve {
            pub fn from_affine(A: &Fq) -> Self {
                ACurve {
                    A24p: A + &Fq::TWO,
                    C24: Fq::FOUR,
                }
            }
            pub fn to_affine(&self) -> Fq {
                &(&self.A24p.mul4() * &self.C24.invert()) - &Fq::TWO
            }
        }

        impl XZ {
            pub fn from_point(P: &Point) -> Self {
                XZ { X: P.X, Z: P.Z }
            }
            pub fn equals(&self, o: &XZ) -> bool {
                (&self.X * &o.Z).equals(&(&o.X * &self.Z)) != 0
            }
        }

        #[inline(always)]
        pub fn xdbl(c: &ACurve, P: &XZ) -> XZ {
            let t0 = (&P.X - &P.Z).square();
            let t1 = (&P.X + &P.Z).square();
            let z = &c.C24 * &t0;
            let x = &z * &t1;
            let t1 = &t1 - &t0;
            let t0 = &c.A24p * &t1;
            let z = &(&z + &t0) * &t1;
            XZ { X: x, Z: z }
        }

        pub fn xdbl_iter(c: &ACurve, P: &XZ, n: usize) -> XZ {
            let mut R = *P;
            for _ in 0..n {
                R = xdbl(c, &R);
            }
            R
        }

        /// x(P + Q) from x(P), x(Q), x(P - Q).
        #[inline(always)]
        pub fn xadd(P: &XZ, Q: &XZ, PmQ: &XZ) -> XZ {
            let t0 = &(&P.X + &P.Z) * &(&Q.X - &Q.Z);
            let t1 = &(&P.X - &P.Z) * &(&Q.X + &Q.Z);
            let x = &PmQ.Z * &(&t0 + &t1).square();
            let z = &PmQ.X * &(&t0 - &t1).square();
            XZ { X: x, Z: z }
        }

        fn bit(m: &BigUint, i: usize) -> bool {
            m.bit(i as u64)
        }

        /// x(P + [m]Q) from x(P), x(Q), x(P - Q); m < 2^nbits.
        pub fn ladder3pt(c: &ACurve, P: &XZ, Q: &XZ, PmQ: &XZ, m: &BigUint, nbits: usize) -> XZ {
            let mut R0 = *Q;
            let mut R1 = *P;
            let mut R2 = *PmQ;
            for i in 0..nbits {
                if bit(m, i) {
                    R1 = xadd(&R0, &R1, &R2);
                } else {
                    R2 = xadd(&R0, &R2, &R1);
                }
                R0 = xdbl(c, &R0);
            }
            R1
        }

        /// Codomain constants of the 2-isogeny with kernel <K2>, K2 != (0,0).
        #[inline(always)]
        fn two_isog_codomain(K2: &XZ) -> ACurve {
            let xx = K2.X.square();
            let zz = K2.Z.square();
            ACurve {
                A24p: &zz - &xx,
                C24: zz,
            }
        }

        #[inline(always)]
        fn two_isog_eval(K2: &XZ, P: &XZ) -> XZ {
            let t0 = &K2.X + &K2.Z;
            let t1 = &K2.X - &K2.Z;
            let t2 = &P.X + &P.Z;
            let t3 = &P.X - &P.Z;
            let t0 = &t0 * &t3;
            let t1 = &t1 * &t2;
            let t2 = &t0 + &t1;
            let t3 = &t0 - &t1;
            XZ {
                X: &P.X * &t2,
                Z: &P.Z * &t3,
            }
        }

        /// The 2^e-isogeny with kernel <K> (K of exact order 2^e) from the curve `c`; the points in
        /// `pts` are replaced by their images. Returns the codomain constants.
        pub fn isog_2e_chain(c: &ACurve, K: &XZ, e: usize, pts: &mut [XZ]) -> ACurve {
            let mut cur = *c;
            let mut stack: Vec<(XZ, usize)> = Vec::with_capacity(16);
            stack.push((*K, e));
            let mut first = true;
            while let Some(&(P, h)) = stack.last() {
                if h == 1 {
                    stack.pop();
                    let mut K2 = P;
                    if K2.X.iszero() != 0 {
                        // Kernel (0,0): move another point of order two to (0,0) first.
                        assert!(
                            first,
                            "kernel (0,0) after the first step: backtracking walk"
                        );
                        let A = cur.to_affine();
                        let (r, ok) = (&A.square() - &Fq::FOUR).sqrt();
                        assert!(ok != 0);
                        let alpha = (&r - &A).half();
                        let (beta, ok2) = (&alpha.square() - &Fq::ONE).sqrt();
                        assert!(ok2 != 0);
                        let iso = |Q: &XZ| XZ {
                            X: &Q.X - &(&alpha * &Q.Z),
                            Z: &beta * &Q.Z,
                        };
                        // (the codomain computed below depends only on the moved kernel)
                        K2 = iso(&K2);
                        for s in stack.iter_mut() {
                            s.0 = iso(&s.0);
                        }
                        for q in pts.iter_mut() {
                            *q = iso(q);
                        }
                    }
                    first = false;
                    cur = two_isog_codomain(&K2);
                    for s in stack.iter_mut() {
                        s.0 = two_isog_eval(&K2, &s.0);
                        s.1 -= 1;
                    }
                    for q in pts.iter_mut() {
                        *q = two_isog_eval(&K2, q);
                    }
                } else {
                    let d = h / 2;
                    let R = xdbl_iter(&cur, &P, d);
                    stack.push((R, h - d));
                }
            }
            cur
        }

        pub fn j_invariant(A: &Fq) -> Fq {
            // j = 256 (A^2 - 3)^3 / (A^2 - 4)
            let a2 = A.square();
            let t = &a2 - &Fq::THREE;
            let num = (&t.square() * &t).mul4().mul4().mul4().mul4();
            &num * &(&a2 - &Fq::FOUR).invert()
        }

        // ------------------------------------------------------------------
        // Full points: lifting, signs, scalar multiplication
        // ------------------------------------------------------------------

        pub fn lift(E: &Curve, P: &XZ) -> Point {
            let (Q, ok) = E.complete_pointX(&PointX::new_xz(&P.X, &P.Z));
            assert!(ok != 0, "lift: x is not the abscissa of a rational point");
            Q
        }

        pub fn neg(P: &Point) -> Point {
            let mut Q = *P;
            Q.set_neg();
            Q
        }

        pub fn sub(E: &Curve, P: &Point, Q: &Point) -> Point {
            E.add(P, &neg(Q))
        }

        /// Lift x(P), x(Q) to points whose difference has abscissa x(P - Q).
        pub fn lift_pair(E: &Curve, P: &XZ, Q: &XZ, PmQ: &XZ) -> (Point, Point) {
            let Pf = lift(E, P);
            let mut Qf = lift(E, Q);
            let D = sub(E, &Pf, &Qf);
            if !XZ::from_point(&D).equals(PmQ) {
                Qf = neg(&Qf);
                let D2 = sub(E, &Pf, &Qf);
                assert!(
                    XZ::from_point(&D2).equals(PmQ),
                    "lift_pair: inconsistent triple"
                );
            }
            (Pf, Qf)
        }

        fn le_bytes(m: &BigUint, nbits: usize) -> Vec<u8> {
            let mut b = m.to_bytes_le();
            b.resize((nbits + 7) / 8 + 1, 0);
            b
        }

        pub fn smul(E: &Curve, P: &Point, m: &BigUint, nbits: usize) -> Point {
            E.mul(P, &le_bytes(m, nbits), nbits)
        }

        /// [a]P + [b]Q, simultaneous double-and-add.
        pub fn dsmul(
            E: &Curve,
            P: &Point,
            a: &BigUint,
            Q: &Point,
            b: &BigUint,
            nbits: usize,
        ) -> Point {
            let PQ = E.add(P, Q);
            let mut R = Point::INFINITY;
            for i in (0..nbits).rev() {
                R = E.double(&R);
                match (bit(a, i), bit(b, i)) {
                    (true, true) => R = E.add(&R, &PQ),
                    (true, false) => R = E.add(&R, P),
                    (false, true) => R = E.add(&R, Q),
                    _ => {}
                }
            }
            R
        }

        pub fn affine(P: &Point) -> (Fq, Fq) {
            let zi = P.Z.invert();
            (&P.X * &zi, &P.Y * &zi)
        }

        /// Some basis of E[2^f], f = F_EXP (the cofactor of 2^f in p + 1 is 3).
        pub fn torsion_basis_2f(E: &Curve) -> (Point, Point) {
            let c = ACurve::from_affine(&E.A);
            let mut found: Vec<(Point, XZ)> = Vec::new();
            let mut k: i32 = 1;
            while found.len() < 2 {
                k += 1;
                // x = k + i
                let x = &Fq::ONE.mul_small(k) + &Fq::ZETA;
                let rhs = &(&(&(&x + &E.A) * &x) * &x) + &x;
                if rhs.legendre() < 0 {
                    continue;
                }
                let P0 = lift(E, &XZ { X: x, Z: Fq::ONE });
                let P = E.add(&E.double(&P0), &P0);
                let T = xdbl_iter(&c, &XZ::from_point(&P), F_EXP - 1);
                if T.Z.iszero() != 0 {
                    continue; // order less than 2^f
                }
                if let Some((_, T0)) = found.first() {
                    if T0.equals(&T) {
                        continue; // same point of order two: not independent
                    }
                }
                found.push((P, T));
            }
            (found[0].0, found[1].0)
        }

        // ------------------------------------------------------------------
        // Reduced Tate pairing of order 2^f and discrete logarithms in mu_{2^f}
        // ------------------------------------------------------------------

        /// Miller function f_{2^f,T} at the affine points `qs`, each returned as (numerator,
        /// denominator). T must have exact order 2^f and no q may be a multiple of T.
        pub fn miller_2f(E: &Curve, T: &Point, qs: &[(Fq, Fq)]) -> Vec<(Fq, Fq)> {
            let (mut X, mut Y, mut Z) = (T.X, T.Y, T.Z);
            let mut n: Vec<Fq> = vec![Fq::ONE; qs.len()];
            let mut d: Vec<Fq> = vec![Fq::ONE; qs.len()];
            let mut cn = Fq::ONE; // factors common to all evaluation points
            let mut cd = Fq::ONE;
            for _ in 0..(F_EXP - 1) {
                // tangent slope = lam_n / lam_d
                let xx = X.square();
                let zz = Z.square();
                let xz = &X * &Z;
                let lam_n = &(&xx.mul3() + &zz) + &(&E.A * &xz).mul2();
                let lam_d = (&Y * &Z).mul2();
                let (X3, Y3, Z3) = E.double_from_coords(&X, &Y, &Z);
                // l(q) * (lam_d * Z) = lam_d (yq Z - Y) - lam_n (xq Z - X)
                // v(q) * Z3 = xq Z3 - X3
                for (i, (xq, yq)) in qs.iter().enumerate() {
                    let l = &(&lam_d * &(&(yq * &Z) - &Y)) - &(&lam_n * &(&(xq * &Z) - &X));
                    let v = &(xq * &Z3) - &X3;
                    n[i] = &n[i].square() * &l;
                    d[i] = &d[i].square() * &v;
                }
                cn = &cn.square() * &Z3;
                cd = &cd.square() * &(&lam_d * &Z);
                X = X3;
                Y = Y3;
                Z = Z3;
            }
            // T now has order two: the tangent is the vertical through it.
            assert!(Y.iszero() != 0, "miller_2f: point is not of order 2^f");
            for (i, (xq, _)) in qs.iter().enumerate() {
                let l = &(xq * &Z) - &X;
                n[i] = &n[i].square() * &l;
                d[i] = &d[i].square() * &Z;
            }
            cn = cn.square();
            cd = cd.square();
            n.iter()
                .zip(d.iter())
                .map(|(a, b)| (a * &cn, b * &cd))
                .collect()
        }

        /// Reduced Tate pairings from Miller values: (n/d)^((p^2-1)/2^f) = (conj(g)/g)^3, g = n/d.
        pub fn tate_reduce(vals: &[(Fq, Fq)]) -> Vec<Fq> {
            // conj(n) d / (n conj(d))
            let mut dens: Vec<Fq> = vals.iter().map(|(n, d)| n * &d.conj()).collect();
            Fq::batch_invert(&mut dens);
            vals.iter()
                .zip(dens.iter())
                .map(|((n, d), di)| {
                    let g = &(&n.conj() * d) * di;
                    &g.square() * &g
                })
                .collect()
        }

        pub struct DlogTable {
            pub pows: Vec<Fq>, // zeta^(2^j)
        }

        impl DlogTable {
            pub fn new(zeta: &Fq) -> Self {
                let mut pows = Vec::with_capacity(F_EXP);
                let mut g = *zeta;
                for _ in 0..F_EXP {
                    pows.push(g);
                    g = g.square();
                }
                assert!(g.equals(&Fq::ONE) != 0, "dlog base is not in mu_{{2^f}}");
                assert!(
                    pows[F_EXP - 1].equals(&Fq::ONE) == 0,
                    "dlog base has order below 2^f"
                );
                DlogTable { pows }
            }

            /// x in [0, 2^e) with pows[j]^x = h, where j + e = F_EXP.
            fn rec(&self, h: &Fq, j: usize, e: usize) -> BigUint {
                if e == 1 {
                    if h.equals(&Fq::ONE) != 0 {
                        return BigUint::zero();
                    }
                    assert!(
                        h.equals(&Fq::MINUS_ONE) != 0,
                        "dlog: element outside the subgroup"
                    );
                    return BigUint::one();
                }
                let e1 = e / 2;
                let e2 = e - e1;
                let mut h1 = *h;
                for _ in 0..e2 {
                    h1 = h1.square();
                }
                let lo = self.rec(&h1, j + e2, e1);
                let mut g = Fq::ONE;
                depth_floor(&mut g); // `lo` was read out of field elements
                for b in 0..e1 {
                    if bit(&lo, b) {
                        g = &g * &self.pows[j + b];
                    }
                }
                // elements of mu_{2^f} have norm one: the inverse is the conjugate
                let h2 = h * &g.conj();
                let hi = self.rec(&h2, j + e1, e2);
                lo + (hi << e1)
            }

            pub fn dlog(&self, h: &Fq) -> BigUint {
                self.rec(h, 0, F_EXP)
            }
        }

        pub fn pow_big(g: &Fq, e: &BigUint) -> Fq {
            let mut r = Fq::ONE;
            for i in (0..e.bits() as usize).rev() {
                r = r.square();
                if bit(e, i) {
                    r = &r * g;
                }
            }
            r
        }

        // ------------------------------------------------------------------
        // Strategy for the (2,2)-chain (the dynamic programme of the upstream code)
        // ------------------------------------------------------------------

        pub fn optimised_strategy(n: usize) -> Vec<usize> {
            let left_cost = [47u64, 333u64]; // doubling: regular, on the elliptic product
            let right_cost = [24u64, 250u64]; // image: regular, through the gluing
            let mut cost = vec![[0u64; 2]; n + 1];
            let mut check = vec![[0usize; 2]; n + 1];
            for m in 2..=n {
                for lm in 0..2 {
                    let mut best = u64::MAX;
                    for i in 1..m {
                        let c = cost[m - i][lm]
                            + (i as u64) * left_cost[lm]
                            + cost[i][0]
                            + right_cost[lm]
                            + ((m - i - 1) as u64) * right_cost[0];
                        if c < best {
                            best = c;
                            check[m][lm] = i;
                        }
                    }
                    cost[m][lm] = best;
                }
            }
            let mut kernels = vec![n];
            let mut doubles = Vec::new();
            let mut leftmost = 1;
            while let Some(&point) = kernels.last() {
                if point == 1 {
                    kernels.pop();
                    for k in kernels.iter_mut() {
                        *k -= 1;
                    }
                    leftmost = 0;
                } else {
                    let dd = check[point][leftmost];
                    doubles.push(dd);
                    kernels.push(point - dd);
                }
            }
            doubles
        }

        // ------------------------------------------------------------------
        // The walk data (public, independent of the puzzle) and the solver state
        // ------------------------------------------------------------------

        /// What a solver can compute once for a public walk, before any puzzle on it exists.
        pub struct WalkChunk {
            pub E: Curve,
            pub P: Point, // (P, Q): the public basis of E[2^f]
            pub Q: Point,
            pub PmQ: Point,
            pub qPa: Point, // [q 2^(f-a)] P and Q: the E-side of the kernel of the 2D isogeny
            pub qQa: Point,
            pub s: BigUint,      // chunk kernel = 2^(f-u) (P + s Q)
            pub m: [BigUint; 4], // dual(phi)(P', Q') in the basis (P, Q); absent on the last chunk
            pub tE_q: Fq,        // t(P, Q)^q, to tell the two factors of the 2D codomain apart
            pub last: bool,
        }

        pub struct State {
            pub F: Curve,
            pub imgP: Point, // psi_i(2^(f-a) P), psi_i(2^(f-a) Q) on F
            pub imgQ: Point,
        }

        pub struct Consts {
            pub q: BigUint,
            pub two_a_minus_q: BigUint,
            pub strategy: Vec<usize>,
            pub mod_f: BigUint,
        }

        impl Consts {
            pub fn new(q: &BigUint) -> Self {
                let two_a = BigUint::one() << A_EXP;
                Consts {
                    q: q.clone(),
                    two_a_minus_q: &two_a - q,
                    strategy: optimised_strategy(A_EXP - 2),
                    mod_f: BigUint::one() << F_EXP,
                }
            }
        }

        pub fn precompute_chunk(
            A: &Fq,
            P: &Point,
            Q: &Point,
            s: &BigUint,
            m: Option<[BigUint; 4]>,
            cs: &Consts,
        ) -> WalkChunk {
            let E = Curve::new(A);
            let last = m.is_none();
            let PmQ = sub(&E, P, Q);
            let Pa = E.double_iter(P, F_EXP - A_EXP);
            let Qa = E.double_iter(Q, F_EXP - A_EXP);
            let qPa = smul(&E, &Pa, &cs.q, A_EXP);
            let qQa = smul(&E, &Qa, &cs.q, A_EXP);
            let tE_q = if last {
                Fq::ONE
            } else {
                let t = tate_reduce(&miller_2f(&E, P, &[affine(Q)]))[0];
                pow_big(&t, &cs.q)
            };
            WalkChunk {
                E,
                P: *P,
                Q: *Q,
                PmQ,
                qPa,
                qQa,
                s: s.clone(),
                m: m.unwrap_or([
                    BigUint::zero(),
                    BigUint::zero(),
                    BigUint::zero(),
                    BigUint::zero(),
                ]),
                tE_q,
                last,
            }
        }

        /// Kernel of the pushed chunk isogeny on F: 2^(a-u) (psi(Pa) + s psi(Qa)).
        fn pushed_kernel(st: &State, w: &WalkChunk) -> XZ {
            let c = ACurve::from_affine(&st.F.A);
            let d = sub(&st.F, &st.imgP, &st.imgQ);
            let R = ladder3pt(
                &c,
                &XZ::from_point(&st.imgP),
                &XZ::from_point(&st.imgQ),
                &XZ::from_point(&d),
                &w.s,
                U_EXP,
            );
            xdbl_iter(&c, &R, A_EXP - U_EXP)
        }

        /// Last chunk: only the codomain is needed.
        pub fn final_step(st: &State, w: &WalkChunk) -> Fq {
            let c = ACurve::from_affine(&st.F.A);
            let K = pushed_kernel(st, w);
            let c2 = isog_2e_chain(&c, &K, U_EXP, &mut []);
            j_invariant(&c2.to_affine())
        }

        /// One full chunk: from psi_i on E_i[2^a] to psi_{i+1} on E_{i+1}[2^a].
        pub fn step(st: &State, w: &WalkChunk, cs: &Consts) -> State {
            let F = st.F;
            let cF = ACurve::from_affine(&F.A);

            // (1) kernel of phi'_i on F
            let K = pushed_kernel(st, w);
            stage_mark("1 pushed kernel");

            // (2) a basis of F[2^f]
            let (BP, BQ) = torsion_basis_2f(&F);
            let BPmQ = sub(&F, &BP, &BQ);
            stage_mark("2 basis of F[2^f]");

            // (3) the 2D isogeny with kernel {([q]X, psi(X)) : X in E[2^a]}, evaluated on both bases
            let EF = EllipticProduct::new(&w.E, &F);
            let T1 = CouplePoint::new(&w.qPa, &st.imgP);
            let T2 = CouplePoint::new(&w.qQa, &st.imgQ);
            let O = Point::INFINITY;
            let pts = [
                CouplePoint::new(&w.P, &O),
                CouplePoint::new(&w.Q, &O),
                CouplePoint::new(&w.PmQ, &O),
                CouplePoint::new(&O, &BP),
                CouplePoint::new(&O, &BQ),
                CouplePoint::new(&O, &BPmQ),
            ];
            let (C1C2, imgs) = product_isogeny_sqrt(&EF, &T1, &T2, &pts, A_EXP, &cs.strategy);
            let (C1, _) = C1C2.curves();
            stage_mark("3 2D isogeny, 6 images");

            // (4) on the first factor: images of the E-basis (X1, X2) and of the F-basis (Y1, Y2)
            let comp = |k: usize| imgs[k].points().0;
            let fix = |a: Point, b: Point, d: Point| -> (Point, Point) {
                let t = sub(&C1, &a, &b);
                if XZ::from_point(&t).equals(&XZ::from_point(&d)) {
                    (a, b)
                } else {
                    let nb = neg(&b);
                    let t2 = sub(&C1, &a, &nb);
                    assert!(
                        XZ::from_point(&t2).equals(&XZ::from_point(&d)),
                        "2D images inconsistent"
                    );
                    (a, nb)
                }
            };
            let (X1, X2) = fix(comp(0), comp(1), comp(2));
            let (Y1, Y2) = fix(comp(3), comp(4), comp(5));
            stage_mark("4 sign fixing");

            // (5) X_k = a_k Y1 + b_k Y2 by pairings and discrete logarithms
            let (x1a, x2a, y2a) = (affine(&X1), affine(&X2), affine(&Y2));
            let m1 = tate_reduce(&miller_2f(&C1, &Y1, &[y2a, x1a, x2a]));
            let m2 = tate_reduce(&miller_2f(&C1, &Y2, &[x1a, x2a]));
            stage_mark("5a pairings");
            let zeta = m1[0];
            let tab = DlogTable::new(&zeta);
            let b1 = tab.dlog(&m1[1]); // t(Y1, X1) = zeta^b1
            let b2 = tab.dlog(&m1[2]);
            let a1 = tab.dlog(&m2[0].conj()); // t(Y2, X1) = zeta^(-a1)
            let a2 = tab.dlog(&m2[1].conj());
            stage_mark("5b discrete logs");

            // (6) which factor is this? t(X1, X2) = zeta^det = t(P, Q)^deg
            let md = &cs.mod_f;
            let det = (&(&a1 * &b2) + md - (&(&a2 * &b1) % md)) % md;
            let scal = if pow_big(&zeta, &det).equals(&w.tE_q) != 0 {
                &cs.two_a_minus_q
            } else {
                &cs.q
            };

            // (7) psi(P) = scal (a1 BP + b1 BQ); new images = phi'( M (psi P, psi Q) )
            let mm = |r: usize| -> (BigUint, BigUint) {
                let (u0, u1) = (&w.m[2 * r], &w.m[2 * r + 1]);
                let ca = (u0 * &a1 + u1 * &a2) % md;
                let cb = (u0 * &b1 + u1 * &b2) % md;
                ((ca * scal) % md, (cb * scal) % md)
            };
            let (p1, p2) = mm(0);
            let (q1, q2) = mm(1);
            let mut WP = dsmul(&F, &BP, &p1, &BQ, &p2, F_EXP);
            let mut WQ = dsmul(&F, &BP, &q1, &BQ, &q2, F_EXP);
            for c in [
                &mut WP.X, &mut WP.Y, &mut WP.Z, &mut WQ.X, &mut WQ.Y, &mut WQ.Z,
            ] {
                depth_floor(c); // the scalars were read out of field elements
            }
            let WD = sub(&F, &WP, &WQ);
            stage_mark("7 double scalar mults");

            // (8) phi'_i and the three images
            let mut push = [
                XZ::from_point(&WP),
                XZ::from_point(&WQ),
                XZ::from_point(&WD),
            ];
            let c2 = isog_2e_chain(&cF, &K, U_EXP, &mut push);
            let F2 = Curve::new(&c2.to_affine());
            let (imgP, imgQ) = lift_pair(&F2, &push[0], &push[1], &push[2]);
            stage_mark("8 chunk isogeny, 3 images, lift");
            State { F: F2, imgP, imgQ }
        }
    };
}

pub(crate) use define_solver;
