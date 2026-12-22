//! What a node needs from the outside, as one interface: a real transport
//! and the simulated network of [crate::sim] both implement it.
//!
//! A host owns one node and its [Network], and does with each event what
//! [carry_out] says. The network promises nothing but that a message says
//! who delivered it; the node checks everything it is given. For liveness
//! what an honest member broadcasts must reach every honest member in the
//! end, and a message refused with [Reject::Ahead] must be offered again.
use crate::machine::Timer;
use crate::msg::Msg;
use crate::node::{App, Durable, Node, Out, Reject};

/// Height, timer, round.
pub type Alarm = (u64, Timer, u32);

pub trait Network {
    type Error;

    /// Write to storage, and return only when it is there. Nothing that
    /// follows may leave if this fails.
    fn store(&mut self, state: Durable) -> Result<(), Self::Error>;
    /// To every other member, and again to one that reconnects while the
    /// message's height is open or in the record window.
    fn broadcast(&mut self, msg: Msg);
    /// To one member.
    fn send(&mut self, to: usize, msg: Msg);
    /// Fire once after this many units of `Waits`.
    fn set_alarm(&mut self, alarm: Alarm, after: u64);
    /// Alarms of earlier heights are of no more use.
    fn drop_alarms_below(&mut self, height: u64);
    /// Ask others for the commits from this height on: [Event::Asked].
    fn ask_commits(&mut self, from: u64);
}

#[derive(Clone, Debug)]
pub enum Event {
    /// A message, and the member that delivered it.
    Message(usize, Msg),
    Alarm(Alarm),
    /// A member asks for commits from this height on.
    Asked(usize, u64),
}

/// Commits sent for one [Event::Asked].
pub const COMMITS_PER_ASK: u64 = 16;

/// Storage first, then what is sent.
pub fn carry_out<A: App, N: Network>(
    node: &Node<A>,
    out: Out,
    net: &mut N,
) -> Result<(), N::Error> {
    if let Some(d) = out.durable {
        net.store(*d)?;
    }
    out.send.into_iter().for_each(|m| net.broadcast(m));
    for alarm in out.timers {
        net.set_alarm(alarm, node.chain().config().waits.of(alarm.1, alarm.2));
    }
    net.drop_alarms_below(node.height());
    if let Some(from) = out.behind {
        net.ask_commits(from);
    }
    Ok(())
}

/// Give a node one event and carry out what follows. The inner result says
/// whether the node took a message.
pub fn step<A: App, N: Network>(
    node: &mut Node<A>,
    event: Event,
    net: &mut N,
) -> Result<Result<(), Reject>, N::Error> {
    let out = match event {
        Event::Message(_, msg) => match node.handle(&msg) {
            Ok(out) => out,
            Err(e) => {
                if e == Reject::Ahead {
                    net.ask_commits(node.height());
                }
                return Ok(Err(e));
            }
        },
        Event::Alarm((height, timer, round)) => node.timeout(height, timer, round),
        Event::Asked(who, from) => {
            let to = from.saturating_add(COMMITS_PER_ASK);
            let commits = (from..to).map_while(|h| node.commit(h));
            commits.for_each(|m| net.send(who, m));
            return Ok(Ok(()));
        }
    };
    carry_out(node, out, net)?;
    Ok(Ok(()))
}
