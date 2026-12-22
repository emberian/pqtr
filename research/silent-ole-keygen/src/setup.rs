//! Pairwise DPF setup with silent random OT.
//! The simulator routes messages in a fixed order. Each party derives its OT tape from its own seed.
//! A replay checks each message up to the first mismatch, so all inputs to the two programs
//! through that send are identical to the ones in the recorded run.
use crate::{
    dpf::{DpfKey, Prg, Scratch},
    field::L5,
    ot::{Channel, RandomOt},
    rng::{Hash, Rng},
};
use pqtr_mpc::{
    ext::{EXT_DEG, Ext},
    field::F,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    OtCorrection,
    Choice,
    StringCorrection,
    Level,
    FieldCorrection,
    Last,
}

/// One bit/field change on the wire, used only by the simulator's fault injector.
#[derive(Clone, Copy, Debug)]
pub struct Fault {
    pub side: usize,
    pub message: Message,
}

/// A lossless simulator log. The deterministic sender program and its prior
/// inputs predict every byte. Only actual differences need explicit storage.
/// Replay rechecks both stream commitments after applying the sparse edits.
#[derive(Default, Clone)]
pub(crate) struct Transcript {
    pub bits: [u64; 2],
    pub digest: [Hash; 2],
    edits: Vec<(u64, u128)>,
}

impl Transcript {
    pub fn bytes(&self) -> usize {
        80 + 24 * self.edits.len()
    }
}

enum Mode<'a> {
    Record(&'a mut Transcript),
    Replay(&'a Transcript),
}

struct Wire<'a> {
    mode: Mode<'a>,
    fault: Option<Fault>,
    stream: [blake3::Hasher; 2],
    index: u64,
    cursor: usize,
    first: Option<usize>,
    bits: [u64; 2],
}

impl Wire<'_> {
    fn digest(&self) -> [Hash; 2] {
        self.stream.each_ref().map(|h| *h.finalize().as_bytes())
    }

    fn finish(self) -> Result<Option<usize>, ()> {
        let digest = self.digest();
        match self.mode {
            Mode::Record(log) => {
                log.bits = self.bits;
                log.digest = digest;
                Ok(None)
            }
            Mode::Replay(log) => {
                if self.cursor != log.edits.len() || self.bits != log.bits || digest != log.digest {
                    return Err(());
                }
                Ok(self.first)
            }
        }
    }

    // Delta-code the channel relative to the sender program, including
    // the actual inputs delivered by earlier messages. Store replacement
    // values, never a conclusion about which party to blame.
    fn deliver(&mut self, side: usize, kind: Message, expected: u128) -> u128 {
        let index = self.index;
        self.index += 1;
        match &mut self.mode {
            Mode::Record(log) => {
                let mut sent = expected;
                if self
                    .fault
                    .is_some_and(|f| f.side == side && f.message == kind)
                {
                    self.fault = None;
                    sent = match kind {
                        Message::Choice => expected ^ 1,
                        Message::FieldCorrection | Message::Last => (expected + 1) % 3329,
                        _ => expected ^ 2,
                    };
                }
                if sent != expected {
                    log.edits.push((index, sent));
                }
                sent
            }
            Mode::Replay(log) => {
                if let Some(&(at, sent)) = log.edits.get(self.cursor)
                    && index == at
                {
                    self.cursor += 1;
                    if sent != expected {
                        self.first.get_or_insert(side);
                    }
                    return sent;
                }
                expected
            }
        }
    }

    // The fixed protocol schedule fixes the message boundaries.
    fn send(&mut self, side: usize, bytes: &[u8], bits: u64) {
        self.bits[side] += bits;
        self.stream[side].update(bytes);
    }
    fn choice(&mut self, side: usize, bit: bool) -> usize {
        let sent = self.deliver(side, Message::Choice, bit as u128) != 0;
        self.send(side, &[sent as u8], 1);
        sent as usize
    }
    fn word(&mut self, side: usize, kind: Message, word: u128) -> u128 {
        let sent = self.deliver(side, kind, word);
        self.send(side, &sent.to_le_bytes(), 128);
        sent
    }
    fn fields<const N: usize>(&mut self, side: usize, kind: Message, mut v: [F; N]) -> [F; N] {
        v[0] = F((self.deliver(side, kind, v[0].0 as u128) % 3329) as u16);
        for x in v {
            self.send(side, &x.0.to_le_bytes(), 12);
        }
        v
    }
}

impl Channel for Wire<'_> {
    fn send(&mut self, side: usize, bytes: &[u8]) {
        self.send(side, bytes, bytes.len() as u64 * 8);
    }
    fn correction(&mut self, side: usize, v: u128) -> u128 {
        self.word(side, Message::OtCorrection, v)
    }
}

/// Pair sides always follow committee-member order, including the reverse MAC direction.
pub(crate) struct PairSetup<'a> {
    wire: Wire<'a>,
    ot: [RandomOt; 2],
    roots: [Rng; 2],
    scratch: [Scratch; 2],
}

impl<'a> PairSetup<'a> {
    fn new(
        roots: [Hash; 2],
        context: Hash,
        counts: [usize; 2],
        mode: Mode<'a>,
        fault: Option<Fault>,
    ) -> Self {
        let mut wire = Wire {
            mode,
            fault,
            stream: Default::default(),
            index: 0,
            cursor: 0,
            first: None,
            bits: [0; 2],
        };
        let seeds = roots.map(|r| crate::rng::h256(&[b"private OT coins", &context, &r]));
        let ot = std::array::from_fn(|sender| {
            RandomOt::new(seeds, sender, counts[1 - sender], &mut wire)
        });
        assert!(wire.fault.is_none(), "unknown OT sender");
        Self {
            wire,
            ot,
            roots: roots.map(|seed| Rng::new(&[b"DPF roots", &seed])),
            scratch: Default::default(),
        }
    }
    pub fn record(
        roots: [Hash; 2],
        context: Hash,
        counts: [usize; 2],
        log: &'a mut Transcript,
        fault: Option<Fault>,
    ) -> Self {
        Self::new(roots, context, counts, Mode::Record(log), fault)
    }
    pub fn replay(
        roots: [Hash; 2],
        context: Hash,
        counts: [usize; 2],
        log: &'a Transcript,
    ) -> Self {
        Self::new(roots, context, counts, Mode::Replay(log), None)
    }
    pub fn finish(self) -> Result<Option<usize>, ()> {
        self.wire.finish()
    }
    pub fn inject(&mut self, fault: Fault) {
        self.wire.fault = Some(fault);
    }

    /// XOR shares of a receiver bit times a sender string, in side order.
    fn bit_string(&mut self, receiver: usize, bit: bool, word: u128) -> [u128; 2] {
        let (pads, r) = self.ot[1 - receiver].draw(Rng::u128);
        let e = self.wire.choice(receiver, r.bit ^ bit);
        let correction = self.wire.word(
            1 - receiver,
            Message::StringCorrection,
            pads[0] ^ pads[1] ^ word,
        );
        let mut shares = [0; 2];
        shares[1 - receiver] = pads[e];
        shares[receiver] = r.pad ^ if bit { correction } else { 0 };
        shares
    }

    /// Gilboa product. The receiver holds x and the sender holds v. Each bit uses one
    /// vector OT. The sender's negative pad cancels the receiver's selected pad after correction.
    fn scale<const N: usize>(&mut self, receiver: usize, x: F, v: [F; N]) -> [[F; N]; 2] {
        let mut out = [[F(0); N]; 2];
        for j in 0..12 {
            let bit = (x.0 >> j) & 1 != 0;
            let (pads, r) = self.ot[1 - receiver]
                .draw(|rng| std::array::from_fn::<_, N, _>(|_| rng.field::<F>()));
            let e = self.wire.choice(receiver, r.bit ^ bit);
            let correction = self.wire.fields(
                1 - receiver,
                Message::FieldCorrection,
                std::array::from_fn::<_, N, _>(|l| v[l] * F(1 << j) + pads[e][l] - pads[1 - e][l]),
            );
            for l in 0..N {
                out[1 - receiver][l] = out[1 - receiver][l] - pads[e][l];
                out[receiver][l] =
                    out[receiver][l] + r.pad[l] + if bit { correction[l] } else { F(0) };
            }
        }
        out
    }
    pub fn product(&mut self, x: L5, y: L5) -> [[F; 5]; 2] {
        let mut out = [L5::ZERO; 2];
        for (j, limb) in x.0.into_iter().enumerate() {
            let parts = self.scale(0, limb, y.0);
            for b in 0..2 {
                out[b] = out[b] + L5::basis(j) * L5(parts[b]);
            }
        }
        out.map(|v| v.0)
    }
    pub fn mac(&mut self, holder: usize, x: L5, key: Ext) -> [[F; 5 * EXT_DEG]; 2] {
        let mut out = [[F(0); 5 * EXT_DEG]; 2];
        for (j, limb) in x.0.into_iter().enumerate() {
            let parts = self.scale(holder, limb, key.0);
            for b in 0..2 {
                out[b][j * EXT_DEG..(j + 1) * EXT_DEG].copy_from_slice(&parts[b]);
            }
        }
        out
    }

    /// Distributed tree generation. Each party expands its whole frontier. Matching nodes
    /// away from the point cancel in the two parties' XORs (and in the leaf differences).
    pub fn generate<const N: usize>(
        &mut self,
        prg: &Prg,
        depth: u32,
        alpha: [u32; 2],
        beta: [[F; N]; 2],
    ) -> [DpfKey; 2] {
        let root = self.roots.each_mut().map(|rng| rng.u128() & !1);
        for b in 0..2 {
            self.scratch[b].start(root[b], b);
        }
        let mut cw_seed = Vec::with_capacity(depth as usize);
        let mut cw_t = Vec::with_capacity(depth as usize);
        for level in (0..depth).rev() {
            let bits = alpha.map(|a| (a >> level) & 1 != 0);
            let branches = self.scratch.each_mut().map(|sc| sc.branches(prg));
            // Seed correction = right XOR alpha * (left XOR right). Local terms
            // need no interaction. Share the two cross terms with opposite OT directions.
            let diff = branches.map(|[l, r]| (l ^ r) & !1);
            let a = self.bit_string(0, bits[0], diff[1]);
            let b = self.bit_string(1, bits[1], diff[0]);
            let mut seed = 0;
            let (mut tl, mut tr) = (true, false);
            for i in 0..2 {
                let [l, r] = branches[i];
                let share = (r & !1) ^ if bits[i] { diff[i] } else { 0 } ^ a[i] ^ b[i];
                seed ^= self.wire.word(i, Message::Level, share);
                let t = ((l & 1) as u8 ^ bits[i] as u8) | (((r & 1) as u8 ^ bits[i] as u8) << 1);
                self.wire.send(i, &[t], 2);
                tl ^= t & 1 != 0;
                tr ^= t & 2 != 0;
            }
            cw_seed.push(seed);
            cw_t.push((tl, tr));
            for sc in &mut self.scratch {
                sc.descend(seed, (tl, tr));
            }
        }
        // tau = T0 - T1 is +/-1. The last word is tau * (beta - C0 + C1).
        let [(t0, c0), (t1, c1)] = self.scratch.each_mut().map(|s| s.totals::<N>(prg));
        let tau = [t0, F(0) - t1];
        let z: [[_; N]; 2] = [
            std::array::from_fn(|l| beta[0][l] - c0[l]),
            std::array::from_fn(|l| beta[1][l] + c1[l]),
        ];
        let a = self.scale(0, tau[0], z[1]);
        let b = self.scale(1, tau[1], z[0]);
        let mut last = vec![F(0); N];
        for i in 0..2 {
            let share = self.wire.fields(
                i,
                Message::Last,
                std::array::from_fn::<_, N, _>(|l| tau[i] * z[i][l] + a[i][l] + b[i][l]),
            );
            for l in 0..N {
                last[l] = last[l] + share[l];
            }
        }
        assert!(self.wire.fault.is_none(), "no matching setup message");
        root.map(|root| DpfKey {
            root,
            cw_seed: cw_seed.clone(),
            cw_t: cw_t.clone(),
            last: last.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dpf;

    #[test]
    fn distributed_keys_match_reference() {
        let prg = Prg::new();
        let mut rng = Rng::new(&[b"DPF test"]);
        let mut log = Transcript::default();
        let mut setup = PairSetup::record([[1; 32], [2; 32]], [3; 32], [16384; 2], &mut log, None);
        let mut signs = [false; 2];
        for depth in [0, 1, 4, 9] {
            for pos in 0..(1 << depth).min(16) {
                let a = rng.below(1 << depth) as u32;
                let alpha = [a, a ^ pos];
                let [x, y] = [0, 1].map(|_| L5(std::array::from_fn(|_| rng.field())));
                let shares = setup.product(x, y);
                let keys = setup.generate(&prg, depth, alpha, shares);
                let roots = keys.each_ref().map(|k| k.root);
                assert_eq!(
                    keys,
                    dpf::reference(&prg, roots, depth, pos as usize, &(x * y).0)
                );
                let t = setup.scratch[0].totals::<5>(&prg).0 - setup.scratch[1].totals::<5>(&prg).0;
                assert!(matches!(t, F(1) | F(3328)));
                signs[(t == F(1)) as usize] = true;
                let delta = rng.ext::<F, Ext>();
                let mac = setup.mac(pos as usize % 2, x, delta);
                let keys = setup.generate(&prg, depth, alpha, mac);
                let payload: Vec<_> = x.0.into_iter().flat_map(|v| delta.scale(v).0).collect();
                assert_eq!(
                    keys,
                    dpf::reference(
                        &prg,
                        keys.each_ref().map(|k| k.root),
                        depth,
                        pos as usize,
                        &payload
                    )
                );
            }
        }
        assert_eq!(signs, [true, true]);
        setup.finish().unwrap();
        assert_eq!(log.bytes(), 80);
    }

    #[test]
    fn replay_identifies_first_changed_message() {
        let prg = Prg::new();
        for side in 0..2 {
            for message in [
                Message::Choice,
                Message::StringCorrection,
                Message::Level,
                Message::FieldCorrection,
                Message::Last,
            ] {
                let mut log = Transcript::default();
                let roots = [[4; 32], [5; 32]];
                let ot = [6; 32];
                let mut pair = PairSetup::record(roots, ot, [256; 2], &mut log, None);
                let generate = |s: &mut PairSetup| s.generate(&prg, 5, [14, 27], [[F(42); 5]; 2]);
                pair.inject(Fault { side, message });
                generate(&mut pair);
                pair.inject(Fault {
                    side: 1 - side,
                    message: Message::Last,
                });
                generate(&mut pair);
                pair.finish().unwrap();
                let mut replay = PairSetup::replay(roots, ot, [256; 2], &log);
                generate(&mut replay);
                generate(&mut replay);
                assert_eq!(replay.finish().unwrap(), Some(side));
                assert_eq!(log.bytes(), 128);
                log.edits.clear();
                let mut forged = PairSetup::replay(roots, ot, [256; 2], &log);
                generate(&mut forged);
                generate(&mut forged);
                assert_eq!(forged.finish(), Err(()));
            }
        }
    }
}
