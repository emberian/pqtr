//! Who is blamed and who is silent after a published dispute: pqtr-mpc's `resolve_dispute`
//! against `blamed` and `silent` of Dispute.thy (export `coupling`, `Conf_Dispute`; driver
//! `runner/dispute.sml`).
//!
//! Each case is a real unpacked key-generation session (`protocol::run_session`, n = 7, f = 2,
//! corrupt seats 3 and 4) whose adversary makes the public check fail, so that every party
//! posts its seed and inbox. The adversary keeps the chain it sees in the dispute round and
//! the dispute posts of the corrupt seats; the test rebuilds from them the chain the resolver
//! judges and checks that `resolve_dispute` on it gives what the session gave.
//!
//! The chain is then handed to the model as the tables of `Conf_Dispute`: the expected
//! messages (`Plan::expects`), the relayed links, the readable messages among all that occur
//! (`readable`), the posts by round and party, the roots, the relays, the complaint lists, the
//! answers and the reveals. Bodies, posts and the authenticating part of a message (session,
//! salt and path) are numbered, distinct values by distinct numbers, since the model compares
//! them for equality only. For every party with a reveal the model returns the inbox the
//! resolver replays it on (`conf_rinbox`); the test runs the code's program on it
//! (`conformance::replay`) and gives the model what it sends and posts. The model's two sets
//! must be the code's.
use pqtr_conformance::{Reply, Rng, Runner};
use pqtr_mpc::Params;
use pqtr_mpc::conformance::{keygen_plan, readable, replay};
use pqtr_mpc::field::F;
use pqtr_mpc::protocol::{
    AbortReason, AdvCtx, Chain, DisputeResult, FnAdversary, Msg, Outgoing, OutputInput, Pid, Pki,
    Plan, Post, PostBody, RootPost, Round, SessionResult, Traffic, commit_round, resolve_dispute,
    run_session,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

const NEEDS: &[&str] = &["dispute_judge", "dispute_rinbox"];

/// Distinct values by distinct numbers, in the order they are first seen.
struct Numbers<T>(Vec<T>);

impl<T: PartialEq + Clone> Numbers<T> {
    fn of(&mut self, x: &T) -> usize {
        match self.0.iter().position(|y| y == x) {
            Some(i) => i,
            None => {
                self.0.push(x.clone());
                self.0.len() - 1
            }
        }
    }
}

/// What a corrupt seat does, beyond its honest program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dev {
    /// Its honest program.
    None,
    /// A check value that is not its program's: the check fails.
    SpoilCheck,
    /// No dispute post.
    NoReveal,
    /// A dispute post that is not a reveal.
    JunkReveal,
    /// No post in the check round.
    NoCheck,
    /// Its deal to 0 shifted by one in the first element.
    WrongDeal,
    /// Its deal to 0 committed and withheld; the honest answer to 0's complaint.
    WithholdAnswer,
    /// Its deal to 0 withheld with a second version committed; the second version as answer.
    AnswerOther,
    /// Its deal to 0 withheld and answered; the deal delivered directly after its round.
    AnswerThenLate,
    /// Two versions of its deal to 0, both committed, both in 0's inbox.
    TwoVersions,
    /// In its reveal, the deal it received from 0 left out.
    DropReceived,
    /// In its reveal, the deal it received from 0 altered (not readable).
    AlterReceived,
    /// On the relayed link to 0: the deal relayed with a path that does not open.
    RelayBadPath,
    /// On the relayed link to 0: the deal relayed one round late.
    RelayLate,
    /// On the relayed link to 0: no relay.
    RelayNone,
}

impl Dev {
    fn relayed(self) -> bool {
        matches!(self, Dev::RelayBadPath | Dev::RelayLate | Dev::RelayNone)
    }
    /// Does it make the check fail by itself?
    fn fails_check(self) -> bool {
        matches!(
            self,
            Dev::SpoilCheck | Dev::WrongDeal | Dev::RelayBadPath | Dev::RelayLate | Dev::RelayNone
        )
    }
}

fn act(dev: Dev, ctx: &AdvCtx<'_>, me: Pid, mut out: Outgoing) -> Outgoing {
    let deal_to_0 = |ctx: &AdvCtx<'_>| -> Vec<Msg> {
        ctx.sent[&me]
            .iter()
            .filter(|m| m.round == Round::Deal && m.to == 0)
            .cloned()
            .collect()
    };
    match (dev, ctx.round) {
        (Dev::SpoilCheck, Round::Check) => {
            if let Some(PostBody::Check { values, .. }) = out.post.as_mut() {
                values[0].0[0] = values[0].0[0] + F(1);
            }
        }
        (Dev::NoReveal, Round::Dispute) => out.post = None,
        (Dev::JunkReveal, Round::Dispute) => out.post = Some(PostBody::Fields(Vec::new())),
        (Dev::NoCheck, Round::Check) => out.post = None,
        (Dev::WrongDeal, Round::Deal) => {
            let (_, body) = out.p2p.iter_mut().find(|(to, _)| *to == 0).unwrap();
            body[0] = body[0] + F(1);
        }
        (Dev::WithholdAnswer | Dev::AnswerOther | Dev::AnswerThenLate, Round::Deal) => {
            let i = out.p2p.iter().position(|(to, _)| *to == 0).unwrap();
            let entry = out.p2p.remove(i);
            let mut other = entry.1.clone();
            other[0] = other[0] + F(1);
            out.withheld.push(entry);
            if dev == Dev::AnswerOther {
                out.withheld.push((0, other));
            }
        }
        (Dev::AnswerOther, Round::Answer(0)) => {
            let first = out.relays[0].body.clone();
            out.relays = vec![
                deal_to_0(ctx)
                    .into_iter()
                    .find(|m| m.body != first)
                    .unwrap(),
            ];
        }
        (Dev::AnswerThenLate, Round::Answer(0)) => out.inject.push(deal_to_0(ctx).remove(0)),
        (Dev::TwoVersions, Round::Deal) => {
            // Both versions under one signed root, every message delivered with its path.
            let (_, body) = out.p2p.iter().find(|(to, _)| *to == 0).unwrap();
            let mut other = body.clone();
            other[0] = other[0] + F(1);
            let mut entries = std::mem::take(&mut out.p2p);
            entries.push((0, other));
            let (root, count, msgs) =
                commit_round(&ctx.plan.session, Round::Deal, me, &entries).unwrap();
            let sig = ctx.sign_root(Round::Deal, me, count, &root).unwrap();
            out.root = RootPost::Raw(PostBody::Root { root, count, sig });
            out.inject = msgs;
        }
        (Dev::DropReceived | Dev::AlterReceived, Round::Dispute) => {
            if let Some(PostBody::Dispute(d)) = out.post.as_mut() {
                let i = d
                    .inbox
                    .iter()
                    .position(|m| m.from == 0 && m.round == Round::Deal)
                    .unwrap();
                if dev == Dev::DropReceived {
                    d.inbox.remove(i);
                } else {
                    d.inbox[i].body[0] = d.inbox[i].body[0] + F(1);
                }
            }
        }
        (Dev::RelayBadPath | Dev::RelayLate | Dev::RelayNone, Round::Deal) => {
            // Committed to, and not carried on the chain in its round.
            let i = out.p2p.iter().position(|(to, _)| *to == 0).unwrap();
            let entry = out.p2p.remove(i);
            out.withheld.push(entry);
            if dev == Dev::RelayBadPath {
                let entries: Vec<_> = out.p2p.iter().chain(&out.withheld).cloned().collect();
                let (_, _, msgs) =
                    commit_round(&ctx.plan.session, Round::Deal, me, &entries).unwrap();
                let mut m = msgs.into_iter().find(|m| m.to == 0).unwrap();
                m.path.siblings[0][0] ^= 1;
                let mut sr = ctx.seal_relay(&m).unwrap();
                sr.path = m.path;
                out.post = Some(PostBody::Relay(sr));
            }
        }
        (Dev::RelayLate, Round::Square) => {
            out.post = Some(PostBody::Relay(ctx.seal_relay(&deal_to_0(ctx).remove(0)).unwrap()));
        }
        _ => {}
    }
    out
}

struct Case {
    plan: Plan,
    pki: Pki,
    chain: Chain,
    code: DisputeResult,
}

/// One session with seats 3 and 4 corrupt, the result of its dispute, and the chain judged.
fn session(devs: [Dev; 2], seed: u64) -> Option<Case> {
    let params = Params::new(7).unwrap();
    let relay: BTreeSet<(Pid, Pid)> = if devs[0].relayed() {
        BTreeSet::from([(0, 3)])
    } else {
        BTreeSet::new()
    };
    let mut s = [0u8; 32];
    s[..8].copy_from_slice(&seed.to_le_bytes());
    let plan = keygen_plan(params, s, &[[seed as u8; 32]], relay);
    let pki = Pki::new(b"conformance/dispute", 7);
    // the chain the corrupt seats see in the dispute round, then their dispute posts
    let seen: Rc<RefCell<(Option<Chain>, Vec<Post>)>> = Rc::default();
    let keep = seen.clone();
    let mut adv = FnAdversary {
        corrupt: BTreeSet::from([3, 4]),
        act: move |ctx: &AdvCtx<'_>, me: Pid, out: Outgoing| {
            let out = act(devs[me - 3], ctx, me, out);
            if ctx.round == Round::Dispute {
                let mut k = keep.borrow_mut();
                if k.0.is_none() {
                    k.0 = Some(ctx.chain.clone());
                }
                if let Some(body) = &out.post {
                    k.1.push(Post {
                        round: Round::Dispute,
                        from: me,
                        body: body.clone(),
                    });
                }
            }
            out
        },
    };
    let result = run_session(
        &plan,
        &pki,
        &mut adv,
        OutputInput::KeyGen,
        &mut Traffic::default(),
    );
    let SessionResult::Aborted {
        reason: AbortReason::Check(_),
        dispute,
    } = result
    else {
        return None;
    };
    let (chain, posts) = std::mem::take(&mut *seen.borrow_mut());
    let mut chain = chain.expect("the corrupt seats acted in the dispute round");
    for p in posts {
        assert!(chain.push(p));
    }
    chain.finalize(Round::Dispute);
    assert_eq!(
        resolve_dispute(&plan, &pki, &chain).as_ref(),
        Some(&dispute),
        "the rebuilt chain is the one the session judged"
    );
    Some(Case {
        plan,
        pki,
        chain,
        code: dispute,
    })
}

/// The tables and the chain in the model's terms.
struct Tables {
    bodies: Numbers<Vec<F>>,
    posts: Numbers<PostBody>,
    sigs: Numbers<(pqtr_core::Hash, [u8; 32], pqtr_core::merkle::Path)>,
    /// `<ps> <ex> <rl> <vs>`
    head: String,
    /// `<po> <ml> <ro> <rel> <cl> <an> <rv> <jk>`
    chain: String,
    p2p: BTreeMap<i128, Round>,
}

fn code(r: Round) -> i128 {
    i128::from(r.code())
}

impl Tables {
    fn imsg(&mut self, m: &Msg) -> String {
        let body = self.bodies.of(&m.body);
        let sig = self.sigs.of(&(m.session, m.salt, m.path.clone()));
        format!("{} {} {} 1 {body} {sig}", code(m.round), m.from, m.to)
    }

    fn msgs<'a>(&mut self, ms: impl IntoIterator<Item = &'a Msg>) -> String {
        let ms: Vec<&Msg> = ms.into_iter().collect();
        let items: Vec<String> = ms.iter().map(|m| self.imsg(m)).collect();
        format!("{} {}", items.len(), items.join(" "))
    }

    fn new(c: &Case) -> Self {
        let (plan, pki, chain) = (&c.plan, &c.pki, &c.chain);
        let mut t = Tables {
            bodies: Numbers(vec![]),
            posts: Numbers(vec![]),
            sigs: Numbers(vec![]),
            head: String::new(),
            chain: String::new(),
            p2p: BTreeMap::new(),
        };
        let ps = plan.participants();
        let schedule = plan.schedule();
        let p2p: Vec<Round> = schedule.iter().copied().filter(|r| r.is_p2p()).collect();
        t.p2p = p2p.iter().map(|&r| (code(r), r)).collect();
        let mut ex = vec![];
        for &r in &p2p {
            for &a in &ps {
                for &b in &ps {
                    if plan.expects(r, a, b) {
                        ex.push(format!("{} {a} {b}", code(r)));
                    }
                }
            }
        }
        let mut rl = vec![];
        for &a in &ps {
            for &b in &ps {
                if a < b && plan.relayed(a, b) {
                    rl.push(format!("{a} {b}"));
                }
            }
        }
        let relay_as_msg = |sr: &pqtr_mpc::protocol::SealedRelay| -> Msg {
            chain.inspect_disputed_relay(plan, pki, sr).unwrap_or_else(|| Msg {
                session: sr.session,
                round: sr.round,
                from: sr.from,
                to: sr.to,
                body: Vec::new(),
                salt: [0u8; 32],
                path: sr.path.clone(),
            })
        };
        // every message that occurs on the chain, and the readable ones among them
        let mut relay_decoded: Vec<Msg> = vec![];
        for post in &chain.posts {
            if let PostBody::Relay(sr) = &post.body {
                relay_decoded.push(relay_as_msg(sr));
            }
        }
        let mut all: Vec<&Msg> = relay_decoded.iter().collect();
        for post in &chain.posts {
            if let PostBody::Dispute(d) = &post.body {
                all.extend(&d.inbox);
            }
        }
        let vs: Vec<&Msg> = all
            .into_iter()
            .filter(|m| p2p.contains(&m.round) && readable(plan, pki, chain, m))
            .collect();
        let vs = t.msgs(vs);
        t.head = format!(
            "{} {} {} {} {} {} {vs}",
            ps.len(),
            ps.iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(" "),
            ex.len(),
            ex.join(" "),
            rl.len(),
            rl.join(" ")
        );
        // the chain
        let first = |round: Round, p: Pid| {
            chain
                .posts
                .iter()
                .find(|q| q.round == round && q.from == p && !matches!(q.body, PostBody::Relay(_)))
        };
        let relays = |round: Round, p: Pid| -> Vec<Msg> {
            chain
                .posts
                .iter()
                .filter_map(|q| match &q.body {
                    PostBody::Relay(sr) if q.round == round && q.from == p => Some(relay_as_msg(sr)),
                    _ => None,
                })
                .collect()
        };
        let (mut po, mut ml) = (vec![], vec![]);
        for &k in schedule.iter().filter(|r| !r.is_p2p()) {
            for &p in &ps {
                match chain.get(k, p) {
                    Some(body) => {
                        let n = t.posts.of(body);
                        po.push(format!("{} {p} 1 {n}", code(k)));
                    }
                    None if chain.posted(k, p) => ml.push(format!("{} {p}", code(k))),
                    None => {}
                }
            }
        }
        let (mut ro, mut rel, mut cl, mut an) = (vec![], vec![], vec![], vec![]);
        for &r in &p2p {
            for &p in &ps {
                if chain.signed_root(plan, pki, r, p).is_some() {
                    ro.push(format!("{} {p} 1", code(r)));
                } else if chain.posted(r, p) {
                    ro.push(format!("{} {p} 0", code(r)));
                }
                let rs = relays(r, p);
                if !rs.is_empty() {
                    let ms = t.msgs(&rs);
                    rel.push(format!("{} {p} {ms}", code(r)));
                }
                if let Some((complain, answer)) = plan.complaint_rounds(r) {
                    if let Some(Post {
                        body: PostBody::Complain(list),
                        ..
                    }) = first(complain, p)
                    {
                        let l: Vec<String> = list.iter().map(|x| x.to_string()).collect();
                        cl.push(format!("{} {p} {} {}", code(r), l.len(), l.join(" ")));
                    }
                    let rs = relays(answer, p);
                    if !rs.is_empty() {
                        let ms = t.msgs(&rs);
                        an.push(format!("{} {p} {ms}", code(r)));
                    }
                }
            }
        }
        let (mut rv, mut jk) = (vec![], vec![]);
        for &p in &ps {
            match chain.get(Round::Dispute, p) {
                Some(PostBody::Dispute(d)) => {
                    let ms = t.msgs(&d.inbox);
                    rv.push(format!("{p} 0 {ms}"));
                }
                _ if chain.posted(Round::Dispute, p) => jk.push(p.to_string()),
                _ => {}
            }
        }
        let l = |v: &Vec<String>| format!("{} {}", v.len(), v.join(" "));
        t.chain = [&po, &ml, &ro, &rel, &cl, &an, &rv, &jk]
            .iter()
            .map(|v| l(v))
            .collect::<Vec<_>>()
            .join(" ");
        t
    }
}

/// The model's sets for a case, and the inboxes it replays the parties on.
fn model(r: &mut Runner, c: &Case) -> (BTreeSet<Pid>, BTreeSet<Pid>) {
    let mut t = Tables::new(c);
    let (plan, chain) = (&c.plan, &c.chain);
    let mut tb = vec![];
    for p in plan.participants() {
        let Some(PostBody::Dispute(d)) = chain.get(Round::Dispute, p) else {
            continue;
        };
        let reply = r.call(&format!("dispute_rinbox {} {} {p}", t.head, t.chain));
        let mut rd = Reply::new(&reply);
        let entries = rd.list(|e| (e.int(), e.int(), e.ints()));
        rd.end();
        let mut inbox: BTreeMap<Round, BTreeMap<Pid, Vec<F>>> = BTreeMap::new();
        for (round, from, body) in entries {
            assert_eq!(body.len(), 1);
            let body = t.bodies.0[body[0] as usize].clone();
            inbox
                .entry(t.p2p[&round])
                .or_default()
                .insert(from as Pid, body);
        }
        let (sends, posts) = replay(plan, p, d.seed, &inbox, chain);
        let sends: Vec<String> = sends
            .iter()
            .map(|((round, to), body)| format!("{} {to} 1 {}", code(*round), t.bodies.of(body)))
            .collect();
        let posts: Vec<String> = posts
            .iter()
            .map(|(round, post)| format!("{} 1 {}", code(*round), t.posts.of(post)))
            .collect();
        tb.push(format!(
            "{p} {} {} {} {}",
            sends.len(),
            sends.join(" "),
            posts.len(),
            posts.join(" ")
        ));
    }
    let req = format!(
        "dispute_judge {} {} {} {}",
        t.head,
        tb.len(),
        tb.join(" "),
        t.chain
    );
    let reply = r.call(&req);
    let mut rd = Reply::new(&reply);
    let blamed = rd.ints().into_iter().map(|p| p as Pid).collect();
    let silent = rd.ints().into_iter().map(|p| p as Pid).collect();
    rd.end();
    (blamed, silent)
}

fn check(r: &mut Runner, devs: [Dev; 2], seed: u64) -> Option<DisputeResult> {
    let c = session(devs, seed)?;
    let (blamed, silent) = model(r, &c);
    assert_eq!(
        (&blamed, &silent),
        (&c.code.blamed, &c.code.silent),
        "{devs:?}, seed {seed}: (blamed, silent) of the model, then of the code"
    );
    Some(c.code)
}

#[test]
fn named_cases_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    use Dev::*;
    // (seat 3, seat 4), and what the code gives: (blamed, silent)
    let cases: &[([Dev; 2], &[Pid], &[Pid])] = &[
        ([None, SpoilCheck], &[4], &[]),
        ([NoReveal, SpoilCheck], &[4], &[3]),
        ([JunkReveal, SpoilCheck], &[3, 4], &[]),
        ([NoCheck, SpoilCheck], &[4], &[3]),
        ([WrongDeal, None], &[3], &[]),
        ([WithholdAnswer, SpoilCheck], &[4], &[]),
        ([AnswerOther, SpoilCheck], &[3, 4], &[]),
        ([AnswerThenLate, SpoilCheck], &[4], &[]),
        ([TwoVersions, SpoilCheck], &[3, 4], &[]),
        ([DropReceived, SpoilCheck], &[4], &[3]),
        ([AlterReceived, SpoilCheck], &[4], &[3]),
        ([RelayBadPath, None], &[3], &[]),
        ([RelayLate, None], &[], &[3]),
        ([RelayNone, None], &[], &[3]),
    ];
    for (i, &(devs, blamed, silent)) in cases.iter().enumerate() {
        let code = check(&mut r, devs, 1000 + i as u64)
            .unwrap_or_else(|| panic!("{devs:?}: the session has no dispute"));
        let want = (
            blamed.iter().copied().collect(),
            silent.iter().copied().collect(),
        );
        assert_eq!(
            (code.blamed, code.silent),
            want,
            "{devs:?}: the case is what it is named"
        );
    }
}

#[test]
fn random_cases_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    use Dev::*;
    let menu = [
        None,
        SpoilCheck,
        NoReveal,
        JunkReveal,
        NoCheck,
        WrongDeal,
        WithholdAnswer,
        AnswerOther,
        AnswerThenLate,
        TwoVersions,
        DropReceived,
        AlterReceived,
    ];
    let mut rng = Rng::new(7);
    let mut judged = 0;
    for seed in 0..24 {
        let mut devs = [*rng.pick(&menu), *rng.pick(&menu)];
        if !devs[0].fails_check() && !devs[1].fails_check() {
            devs[1] = SpoilCheck;
        }
        // seat 4 deviates towards 0 only where seat 3's deviation does not need the same slot
        if devs[0] != None && devs[1] != SpoilCheck && devs[1] != None {
            devs[1] = SpoilCheck;
        }
        if check(&mut r, devs, 2000 + seed).is_some() {
            judged += 1;
        }
    }
    assert!(
        judged >= 20,
        "only {judged} of 24 sessions reached a dispute"
    );
}

/// A control: the model's sets at a table with one reveal left out are not the code's at the
/// whole chain. The comparison would notice a lost reveal.
#[test]
fn a_lost_reveal_is_noticed() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let c = session([Dev::None, Dev::SpoilCheck], 3000).expect("a dispute");
    let mut cut = Case {
        chain: Chain::default(),
        plan: c.plan,
        pki: c.pki,
        code: c.code.clone(),
    };
    for post in &c.chain.posts {
        if !(post.round == Round::Dispute && post.from == 0) {
            cut.chain.push(post.clone());
        }
    }
    for r in cut.plan.sequence() {
        cut.chain.finalize(r);
    }
    cut.chain.finalize(Round::Dispute);
    let (_, silent) = model(&mut r, &cut);
    assert!(silent.contains(&0) && !c.code.silent.contains(&0));
}
