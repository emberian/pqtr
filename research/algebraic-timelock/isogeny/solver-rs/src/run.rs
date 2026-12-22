//! Driver. Reads a puzzle exported by `export_puzzle.py` and
//!   time   <export> [repeats]   checks the result against the prototype, then times the
//!                               per-puzzle sequential path, phase by phase
//!   count  <export>             runs the same path over the instrumented field and prints
//!                               operation counts per phase and the critical-path depth per chunk
//!   field  [iterations]         times GF(p) and GF(p^2) multiplication and squaring

use num_bigint::BigUint;
use std::collections::HashMap;
use std::time::Instant;

fn big(s: &str) -> BigUint {
    BigUint::parse_bytes(s.as_bytes(), 10).expect("integer")
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

/// Process CPU time in seconds.
fn cpu_s() -> f64 {
    cpu_time::ProcessTime::now().as_duration().as_secs_f64()
}

pub struct Export {
    pub q: BigUint,
    pub f0: String,
    pub img0: [String; 4],
    pub chunks: Vec<HashMap<String, Vec<String>>>,
    pub j_final: String,
    pub sage: Vec<(String, String)>,
}

pub fn parse(path: &str) -> Export {
    let text = std::fs::read_to_string(path).expect("read export");
    let (mut q, mut f0, mut img0, mut j_final) = (None, None, None, None);
    let mut chunks: Vec<HashMap<String, Vec<String>>> = Vec::new();
    let mut sage = Vec::new();
    for line in text.lines() {
        let w: Vec<&str> = line.split_whitespace().collect();
        if w.is_empty() {
            continue;
        }
        match w[0] {
            "params" => {}
            "q" => q = Some(big(w[1])),
            "F0" => f0 = Some(w[1].to_string()),
            "img0" => {
                img0 = Some([
                    w[1].to_string(),
                    w[2].to_string(),
                    w[3].to_string(),
                    w[4].to_string(),
                ])
            }
            "chunk" => chunks.push(HashMap::new()),
            "j_final" => j_final = Some(w[1].to_string()),
            "time" => {
                for kv in w[1..].chunks(2) {
                    sage.push((kv[0].to_string(), kv[1].to_string()));
                }
            }
            "phase" => sage.push((format!("phase {}", w[1]), w[2].to_string())),
            key => {
                let c = chunks.last_mut().expect("record outside a chunk");
                c.insert(
                    key.to_string(),
                    w[1..].iter().map(|s| s.to_string()).collect(),
                );
            }
        }
    }
    Export {
        q: q.unwrap(),
        f0: f0.unwrap(),
        img0: img0.unwrap(),
        chunks,
        j_final: j_final.unwrap(),
        sage,
    }
}

macro_rules! define_driver {
    () => {
        use super::{big, hex_bytes, Export};

        pub fn fq(hex: &str) -> Fq {
            let (x, ok) = Fq::decode(&hex_bytes(hex));
            assert!(ok != 0, "field element out of range");
            x
        }

        pub fn build_walk(ex: &Export, cs: &Consts) -> Vec<WalkChunk> {
            ex.chunks
                .iter()
                .map(|c| {
                    let a = fq(&c["EA"][0]);
                    let p = Point::new_xy(&fq(&c["EP"][0]), &fq(&c["EP"][1]));
                    let q = Point::new_xy(&fq(&c["EQ"][0]), &fq(&c["EQ"][1]));
                    let s = big(&c["s"][0]);
                    let m = c
                        .get("M")
                        .map(|v| [big(&v[0]), big(&v[1]), big(&v[2]), big(&v[3])]);
                    precompute_chunk(&a, &p, &q, &s, m, cs)
                })
                .collect()
        }

        pub fn initial_state(ex: &Export) -> State {
            State {
                F: Curve::new(&fq(&ex.f0)),
                imgP: Point::new_xy(&fq(&ex.img0[0]), &fq(&ex.img0[1])),
                imgQ: Point::new_xy(&fq(&ex.img0[2]), &fq(&ex.img0[3])),
            }
        }
    };
}

mod plain_driver {
    use crate::plain::solver::*;
    define_driver! {}
}

mod cnt_driver {
    use crate::cnt::solver::*;
    define_driver! {}
}

fn time_mode(path: &str, repeats: usize) {
    use crate::plain::hooks::MARKS;
    use crate::plain::solver::*;
    use plain_driver::*;

    let ex = parse(path);
    let cs = Consts::new(&ex.q);
    let walk = build_walk(&ex, &cs);
    let j_expect = fq(&ex.j_final);

    // correctness: every intermediate curve and the final j-invariant against the prototype
    let mut st = initial_state(&ex);
    for (i, w) in walk.iter().enumerate() {
        let j = j_invariant(&st.F.A);
        assert!(
            j.equals(&fq(&ex.chunks[i]["jF_expect"][0])) != 0,
            "chunk {i}: j(F_i) differs from the prototype"
        );
        if w.last {
            let ok = final_step(&st, w).equals(&j_expect) != 0;
            println!(
                "chunks {} result {}",
                walk.len(),
                if ok { "MATCH" } else { "MISMATCH" }
            );
            if !ok {
                std::process::exit(1);
            }
        } else {
            st = step(&st, w, &cs);
        }
    }

    let mut wall: Vec<f64> = Vec::new();
    let mut cpu: Vec<f64> = Vec::new();
    let mut last: Vec<f64> = Vec::new();
    let mut phase: Vec<(&'static str, Vec<f64>)> = Vec::new();
    for _ in 0..repeats {
        let mut st = initial_state(&ex);
        for w in walk.iter() {
            if w.last {
                let t = Instant::now();
                let j = final_step(&st, w);
                last.push(t.elapsed().as_secs_f64());
                assert!(j.equals(&j_expect) != 0);
                break;
            }
            MARKS.with(|m| m.borrow_mut().clear());
            let c0 = cpu_s();
            let t = Instant::now();
            st = step(&st, w, &cs);
            wall.push(t.elapsed().as_secs_f64());
            cpu.push(cpu_s() - c0);
            MARKS.with(|m| {
                let mut prev = t;
                for (k, (label, at)) in m.borrow().iter().enumerate() {
                    if phase.len() <= k {
                        phase.push((*label, Vec::new()));
                    }
                    phase[k].1.push(at.duration_since(prev).as_secs_f64());
                    prev = *at;
                }
            });
        }
    }
    let med = |v: &mut Vec<f64>| -> (f64, f64) {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        (v[0] * 1e3, v[v.len() / 2] * 1e3)
    };
    if !wall.is_empty() {
        let n = wall.len();
        let (wmin, wmed) = med(&mut wall);
        let (cmin, cmed) = med(&mut cpu);
        println!("full_chunk wall_ms min {wmin:.3} median {wmed:.3}  cpu_ms min {cmin:.3} median {cmed:.3}  samples {n}");
        let mut sum = 0.0;
        for (label, v) in phase.iter_mut() {
            let (pmin, pmed) = med(v);
            sum += pmin;
            println!("  phase {label:<34} min_ms {pmin:8.3} median_ms {pmed:8.3}");
        }
        println!("  phases, sum of minima: {sum:.3} ms");
    }
    let (lmin, lmed) = med(&mut last);
    println!("last_chunk wall_ms min {lmin:.3} median {lmed:.3}");
    for (k, v) in ex.sage.iter() {
        println!("sage {k} {v}");
    }
}

fn count_mode(path: &str) {
    use crate::cnt::hooks::MARKS;
    use crate::cnt::solver::*;
    use crate::counted::{counts, reset, set_costs, Counts};
    use cnt_driver::*;

    let ex = parse(path);
    let cs = Consts::new(&ex.q);
    for (inv_d, sqrt_d) in [(330u32, 660u32), (0, 0)] {
        set_costs(inv_d, sqrt_d);
        let walk = build_walk(&ex, &cs);
        let mut st = initial_state(&ex);
        println!("depth model: inversion {inv_d}, square root {sqrt_d} (GF(p) multiplications)");
        for (i, w) in walk.iter().enumerate() {
            if w.last {
                break;
            }
            let d_in = [st.F.A.d, st.imgP.X.d, st.imgP.Y.d, st.imgQ.X.d, st.imgQ.Y.d]
                .into_iter()
                .max()
                .unwrap();
            // the chunk starts from fresh inputs: only the dependence on the state counts
            reset();
            MARKS.with(|m| m.borrow_mut().clear());
            st = step(&st, w, &cs);
            let c = counts();
            let d_out = [
                st.F.A.d,
                st.imgP.X.d,
                st.imgP.Y.d,
                st.imgP.Z.d,
                st.imgQ.X.d,
                st.imgQ.Y.d,
                st.imgQ.Z.d,
            ]
            .into_iter()
            .max()
            .unwrap();
            let work = 3 * c.mul + 2 * c.sq;
            println!(
                "chunk {i}: GF(p^2) mul {} sq {} inv {} sqrt {} legendre {}; depth in {d_in} out {d_out} (+{})",
                c.mul,
                c.sq,
                c.inv,
                c.sqrt,
                c.leg,
                d_out - d_in
            );
            println!(
                "  GF(p) multiplications outside inversions and roots: {work}; work/depth = {:.1}",
                work as f64 / (d_out - d_in) as f64
            );
            if i == 0 {
                MARKS.with(|m| {
                    let mut prev = Counts::default();
                    for (label, at) in m.borrow().iter() {
                        println!(
                            "  phase {label:<34} mul {:7} sq {:7} inv {:3} sqrt {:3} legendre {:3}",
                            at.mul - prev.mul,
                            at.sq - prev.sq,
                            at.inv - prev.inv,
                            at.sqrt - prev.sqrt,
                            at.leg - prev.leg
                        );
                        prev = *at;
                    }
                });
            }
        }
    }
}

fn field_mode(iters: u64) {
    type Fp = crate::theta_rs::fields::Fp326::Fp;
    type Fp2 = crate::theta_rs::fields::Fp326Ext::Fp2;
    let mut a = Fp::decode_reduce(&[0x17u8; 41]);
    let b = Fp::decode_reduce(&[0x29u8; 41]);
    // process CPU time, best of seven: the machine may be busy
    let best = |f: &mut dyn FnMut()| -> f64 {
        let mut m = f64::MAX;
        for _ in 0..7 {
            let t = cpu_s();
            f();
            m = m.min(cpu_s() - t);
        }
        m / iters as f64 * 1e9
    };
    // chained, so each operation waits for the previous one: this is latency, not throughput
    let fp_mul = best(&mut || {
        for _ in 0..iters {
            a = &a * &b;
        }
    });
    let fp_sq = best(&mut || {
        for _ in 0..iters {
            a = a.square();
        }
    });
    let (mut x, ok) = Fp2::decode(&[[0x13u8; 41], [0x07u8; 41]].concat());
    let (y, ok2) = Fp2::decode(&[[0x05u8; 41], [0x0bu8; 41]].concat());
    assert!(ok != 0 && ok2 != 0);
    let fp2_mul = best(&mut || {
        for _ in 0..iters {
            x = &x * &y;
        }
    });
    let fp2_sq = best(&mut || {
        for _ in 0..iters {
            x = x.square();
        }
    });
    let inv_iters = (iters / 200).max(1);
    let t = cpu_s();
    for _ in 0..inv_iters {
        x = x.invert();
    }
    let fp2_inv = (cpu_s() - t) / inv_iters as f64 * 1e9;
    let t = cpu_s();
    for _ in 0..inv_iters {
        x = x.square();
        x.set_sqrt();
    }
    let fp2_sqrt = (cpu_s() - t) / inv_iters as f64 * 1e9;
    println!("chained latency, ns: Fp mul {fp_mul:.1}  Fp sq {fp_sq:.1}  Fp2 mul {fp2_mul:.1}  Fp2 sq {fp2_sq:.1}  Fp2 inv {fp2_inv:.0}  Fp2 sq+sqrt {fp2_sqrt:.0}");
    println!("(check value {})", x.encode()[0] ^ a.encode()[0]);
}

pub fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("time") if args.len() >= 3 => time_mode(
            &args[2],
            args.get(3)
                .map(|s| s.parse().expect("repeats"))
                .unwrap_or(5),
        ),
        Some("count") if args.len() >= 3 => count_mode(&args[2]),
        Some("field") => field_mode(
            args.get(2)
                .map(|s| s.parse().expect("iterations"))
                .unwrap_or(2_000_000),
        ),
        _ => {
            eprintln!(
                "usage: pqtlp-solver time <export> [repeats] | count <export> | field [iterations]"
            );
            std::process::exit(2);
        }
    }
}
