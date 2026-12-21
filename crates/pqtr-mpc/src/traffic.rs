//! Account for each point-to-point payload. Coalesce fields per directed
//! link per round, rounding to bytes only once per packet.
use crate::{ext::Ext, field::F};

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub random: usize,
    pub zero_masks: usize,
    pub squares: usize,
    pub pairs: usize,
    pub differences: usize,
    pub verification: usize,
    pub public_key: usize,
    /// Bytes sent if kings also disseminate full 1,152-byte t̂ vectors to every validator
    /// (rather than committing `ek`s under a verified on-chain pool Merkle root).
    pub ek_dissemination_bytes: usize,
}

#[derive(Default, Debug, Clone)]
pub struct Transcript {
    /// Public squares `y = x^2` reconstructed by rotating collectors.
    pub opened_squares: Vec<Vec<F>>,
    /// Masked degree-reduction / transpose differences `W` reconstructed by collectors.
    pub opened_differences: Vec<Vec<F>>,
    /// Public extension-field verification vectors opened during active checks.
    pub opened_checks: Vec<Vec<Ext>>,
}

#[derive(Debug, Clone)]
pub struct Traffic {
    /// Per-validator MPC bytes sent (including active verification and `ek` batch hash echo;
    /// full `ek` body dissemination is tracked separately in `sent_ek_dissemination`).
    pub sent: Vec<usize>,
    /// Per-validator bytes sent by rotating collectors to disseminate full `ek` bodies (`t̂`)
    /// to all peers when every validator stores every full 1,184-byte `ek` locally.
    pub sent_ek_dissemination: Vec<usize>,
    pub rounds: usize,
    pub elements: Counts,
    pub retries: usize,
    pub keys_generated: usize,
}

impl Traffic {
    pub fn total_mpc_bytes(&self) -> usize {
        self.sent.iter().sum()
    }

    pub fn mean_mpc_bytes_per_key(&self) -> f64 {
        let k = self.keys_generated.max(1) as f64;
        self.total_mpc_bytes() as f64 / (self.sent.len() as f64 * k)
    }

    pub fn mean_total_bytes_with_ek_per_key(&self) -> f64 {
        let k = self.keys_generated.max(1) as f64;
        let tot: usize = self.sent.iter().sum::<usize>()
            + self.sent_ek_dissemination.iter().sum::<usize>();
        tot as f64 / (self.sent.len() as f64 * k)
    }
}

pub(crate) struct Network {
    pub stats: Traffic,
    pub transcript: Option<Transcript>,
    n: usize,
    dealer: usize,
    king: usize,
    // A broadcast from each sender and a collection for each king.
    fanout: Vec<usize>,
    gather: Vec<usize>,
}
impl Network {
    pub fn new(n: usize) -> Self {
        Self::with_transcript(n, false)
    }

    pub fn with_transcript(n: usize, record_transcript: bool) -> Self {
        Self {
            n,
            dealer: 0,
            king: 0,
            stats: Traffic {
                sent: vec![0; n],
                sent_ek_dissemination: vec![0; n],
                rounds: 0,
                elements: Counts::default(),
                retries: 0,
                keys_generated: 1,
            },
            transcript: record_transcript.then(Transcript::default),
            fanout: vec![0; n],
            gather: vec![0; n],
        }
    }

    pub fn deal(&mut self, dealers: usize, rows: usize) -> usize {
        for _ in 0..dealers {
            self.fanout[self.dealer] += rows;
            self.dealer = (self.dealer + 1) % self.n;
        }
        dealers * rows * (self.n - 1)
    }

    pub fn finish_deal(&mut self) {
        for (bytes, count) in self.stats.sent.iter_mut().zip(&mut self.fanout) {
            *bytes += (*count * 12).div_ceil(8) * (self.n - 1);
            *count = 0;
        }
        self.stats.rounds += 1;
    }

    /// Gather 1 field element per peer at a rotating king for each of `count` rows,
    /// and have the king return `return_fields_per_peer` field elements per row to each peer.
    pub fn openings(&mut self, count: usize, return_fields_per_peer: usize) -> usize {
        if count == 0 {
            return 0;
        }
        for _ in 0..count {
            self.gather[self.king] += 1;
            self.king = (self.king + 1) % self.n;
        }
        let mut total = 0;
        for (incoming, outgoing) in self.gather.iter_mut().zip(&mut self.fanout) {
            total += (*incoming * 12).div_ceil(8);
            *outgoing = *incoming * return_fields_per_peer;
        }
        for (sent, incoming) in self.stats.sent.iter_mut().zip(&mut self.gather) {
            *sent += total - (*incoming * 12).div_ceil(8);
            *incoming = 0;
        }
        self.stats.rounds += 1;
        if return_fields_per_peer > 0 {
            self.finish_deal();
        } else {
            self.fanout.fill(0);
        }
        count * (self.n - 1) * (1 + return_fields_per_peer)
    }

    /// Gather `count` rows at rotating kings without point-to-point return (e.g. `t̂` collection
    /// before batch `ek` dissemination). Returns field elements gathered.
    pub fn gather_only(&mut self, count: usize) -> usize {
        self.openings(count, 0)
    }

    /// Record optional full `t̂` (`1152` bytes/key) dissemination from rotating kings to all peers.
    pub fn record_ek_dissemination(&mut self, num_keys: usize) {
        for _ in 0..num_keys {
            let k = self.king;
            self.king = (self.king + 1) % self.n;
            let bytes = 1152 * (self.n - 1);
            self.stats.sent_ek_dissemination[k] += bytes;
            self.stats.elements.ek_dissemination_bytes += bytes;
        }
    }

    /// One all-to-all round where every validator sends `bytes_per_link` bytes to every peer
    /// (used for commit-reveal coins, extension-field check openings, and `ek` batch hash echoes).
    pub fn all_to_all_bytes(&mut self, bytes_per_link: usize) {
        if bytes_per_link == 0 {
            return;
        }
        let per_sender = bytes_per_link * (self.n - 1);
        for sent in &mut self.stats.sent {
            *sent += per_sender;
        }
        // Account in 12-bit field equivalents (ceil(total_bits / 12)) for `Counts::verification`.
        let total_bytes = per_sender * self.n;
        self.stats.elements.verification += (total_bytes * 8).div_ceil(12);
        self.stats.rounds += 1;
    }

    /// Sparse zero-slot index announcement from kings (2 bytes per retried zero slot).
    pub fn announce_zero_slots(&mut self, zero_count: usize) {
        if zero_count == 0 {
            return;
        }
        // Folded into the king's outgoing square-evaluation round packet (no extra round).
        let bytes = 2 * zero_count * (self.n - 1);
        self.stats.sent[self.king % self.n] += bytes;
        self.stats.elements.squares += (bytes * 8).div_ceil(12);
    }
}

#[test]
fn link_padding_and_rotation() {
    let mut net = Network::new(4);
    net.deal(2, 1);
    net.deal(3, 2);
    net.finish_deal();
    // Sender field counts [3,1,2,2], each over three directed links.
    assert_eq!(net.stats.sent, [15, 6, 9, 9]);
    assert_eq!(net.openings(5, 3), 60);
    // King 0 collects two fields per link, the rest collect one.
    // It returns six per link, the rest return three.
    assert_eq!(
        net.stats.sent,
        [15 + 6 + 27, 6 + 7 + 15, 9 + 7 + 15, 9 + 7 + 15]
    );
    assert_eq!(net.stats.rounds, 3);
}
