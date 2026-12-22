//! Emulated wide-area links: what the sender does to a frame before it
//! goes to the socket.
//!
//! A frame leaves the validator's uplink after the frames before it (all
//! peers share the uplink), and arrives one one-way delay later. Links are
//! TCP, so a lost packet does not lose a frame: it holds the frame and
//! everything behind it up by a retransmission, taken as one round trip.
//! A cut link carries nothing in either direction until it heals; if that
//! is longer than the silence limit, both ends drop the connection.
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Bytes of a frame in one packet.
const PACKET: usize = 1400;

/// One validator's way to one peer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Link {
    /// One way, in milliseconds.
    pub delay_ms: f64,
    /// Each frame waits up to this much longer.
    pub jitter_ms: f64,
    /// The probability that a packet is lost.
    pub loss: f64,
}

/// A partition: validators in different groups do not reach each other.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Cut {
    /// Milliseconds from the start of the run.
    pub from_ms: u64,
    pub until_ms: u64,
    /// The group of each seat.
    pub groups: Vec<u32>,
}

impl Cut {
    pub fn separates(&self, a: u32, b: u32, at_ms: u64) -> bool {
        let of = |s: u32| self.groups.get(s as usize);
        (self.from_ms..self.until_ms).contains(&at_ms) && of(a) != of(b)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Shape {
    /// To each seat. Empty: the network as it is.
    pub links: Vec<Link>,
    /// Megabits per second of this validator's uplink. None: no limit.
    pub uplink_mbit: Option<f64>,
    pub cuts: Vec<Cut>,
    /// When the run started, in milliseconds of the Unix epoch.
    pub start_ms: u64,
}

impl Shape {
    pub fn cut(&self, a: u32, b: u32, unix_ms: u64) -> bool {
        let at = unix_ms.checked_sub(self.start_ms);
        at.is_some_and(|at| self.cuts.iter().any(|c| c.separates(a, b, at)))
    }

    /// Time on the uplink.
    pub fn sending(&self, bytes: usize) -> Duration {
        let rate = self.uplink_mbit.filter(|r| *r > 0.0);
        rate.map_or(Duration::ZERO, |r| {
            Duration::from_secs_f64(bytes as f64 * 8.0 / (r * 1e6))
        })
    }

    /// Time on the way, given a source of numbers in [0, 1).
    pub fn travel(&self, to: u32, bytes: usize, mut draw: impl FnMut() -> f64) -> Duration {
        let Some(l) = self.links.get(to as usize) else {
            return Duration::ZERO;
        };
        let mut ms = l.delay_ms + l.jitter_ms * draw();
        let packets = bytes.div_ceil(PACKET).max(1);
        // The packets still missing are sent again each round trip.
        let mut missing = packets as f64;
        while l.loss > 0.0 && draw() < 1.0 - (1.0 - l.loss).powf(missing) {
            ms += 2.0 * l.delay_ms;
            missing = (missing * l.loss).max(1.0);
        }
        Duration::from_secs_f64(ms.max(0.0) / 1e3)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_delay_lose_and_cut() {
        let link = Link {
            delay_ms: 50.0,
            jitter_ms: 10.0,
            loss: 0.0,
        };
        let mut s = Shape {
            links: vec![Link::default(), link],
            uplink_mbit: Some(8.0),
            ..Shape::default()
        };
        assert_eq!(s.sending(1000), Duration::from_millis(1));
        assert_eq!(s.travel(0, 1, || 0.5), Duration::ZERO);
        assert_eq!(s.travel(1, 1, || 0.5), Duration::from_millis(55));
        // One loss, then none: one more round trip.
        s.links[1].loss = 0.01;
        let mut draws = [0.0, 0.001, 0.9].into_iter();
        let t = s.travel(1, 1, || draws.next().unwrap());
        assert_eq!(t, Duration::from_millis(150));
        // A larger frame is lost sooner.
        let mut draws = [0.0, 0.5, 0.9].into_iter();
        let t = s.travel(1, 100 * PACKET, || draws.next().unwrap());
        assert_eq!(t, Duration::from_millis(150));
        s.start_ms = 1000;
        s.cuts = vec![Cut {
            from_ms: 10,
            until_ms: 20,
            groups: vec![0, 0, 1],
        }];
        assert!(s.cut(0, 2, 1010) && s.cut(2, 1, 1019));
        assert!(!s.cut(0, 1, 1010) && !s.cut(0, 2, 1020) && !s.cut(0, 2, 900));
    }
}
