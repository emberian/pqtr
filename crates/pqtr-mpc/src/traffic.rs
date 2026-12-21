//! Account for each point-to-point payload. Coalesce fields per directed
//! link per round, rounding to bytes only once per packet.
#[derive(Default, Debug, Clone, Copy)]
pub struct Counts {
    pub random: usize,
    pub zero_masks: usize,
    pub squares: usize,
    pub pairs: usize,
    pub differences: usize,
    pub public_key: usize,
}
#[derive(Debug)]
pub struct Traffic {
    pub sent: Vec<usize>,
    pub rounds: usize,
    pub elements: Counts,
    pub retries: usize,
}
pub(crate) struct Network {
    pub stats: Traffic,
    n: usize,
    dealer: usize,
    king: usize,
    // A broadcast from each sender and a collection for each king.
    fanout: Vec<usize>,
    gather: Vec<usize>,
}
impl Network {
    pub fn new(n: usize) -> Self {
        Self {
            n,
            dealer: 0,
            king: 0,
            stats: Traffic {
                sent: vec![0; n],
                rounds: 0,
                elements: Counts::default(),
                retries: 0,
            },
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
    pub fn openings(&mut self, count: usize, w: usize) -> usize {
        for _ in 0..count {
            self.gather[self.king] += 1;
            self.king = (self.king + 1) % self.n;
        }
        let mut total = 0;
        for (incoming, outgoing) in self.gather.iter_mut().zip(&mut self.fanout) {
            total += (*incoming * 12).div_ceil(8);
            *outgoing = *incoming * w;
        }
        for (sent, incoming) in self.stats.sent.iter_mut().zip(&mut self.gather) {
            *sent += total - (*incoming * 12).div_ceil(8);
            *incoming = 0;
        }
        self.stats.rounds += 1;
        self.finish_deal();
        count * (self.n - 1) * (1 + w)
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
