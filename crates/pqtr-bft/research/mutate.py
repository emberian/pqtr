#!/usr/bin/env python3
"""Drop or weaken one rule of pqtr-bft at a time; a test must fail.

Run from anywhere: python3 -I crates/pqtr-bft/research/mutate.py
It copies the crate and pqtr-core into a scratch workspace and rewrites each
listed condition there so that an environment variable switches it off. The
copy is built once. Each entry then runs the tests named for it, one process
per entry. "unlisted" means that the unmutated run of a test failed or ran
nothing. The exhaustive search is not used: the point tests must suffice.
Arguments select entries whose name contains one of them.
"""
import json, os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CRATE = Path(__file__).resolve().parents[1]
ROOT = CRATE.parents[1]
R, S, C = "rules", "schedules", "record"
CASES = []


def swap(name, file, old, new, tests):
    """Another expression. `@` in `new` is the switch."""
    CASES.append((name, file, old, lambda i, c: new.replace("@", f"crate::off({i})"), tests))


M, N, H, G, E, F, O = "machine", "node", "chain", "msg", "evidence", "follow", "roster"

# Algorithm 1, by line.
swap("L49 needs no quorum", M, "return self.quorum(Kind::Precommit, round, Some(id))", "return (@ || self.quorum(Kind::Precommit, round, Some(id)))", [R])
swap("L49 needs no valid proposal", M, "&& self.proposed(round, &id, valid);", "&& (@ || self.proposed(round, &id, valid));", [R])
swap("a decided process goes on", M, "if c.decision.is_some() {", "if !@ && c.decision.is_some() {", [R])
swap("a watcher votes", M, "if self.params.seat.is_none() {", "if !@ && self.params.seat.is_none() {", [R])
swap("start twice", M, "return !c.started;", "return @ || !c.started;", [R])
swap("rules before the start", M, "if !c.started {\n            return false;", "if !@ && !c.started {\n            return false;", [R])
swap("L22 takes a proposal with a valid round", M, "p.id == id && (unlocks || p.valid_round.is_none())", "p.id == id && (@ || unlocks || p.valid_round.is_none())", [R])
swap("L22 outside step propose", M, "c.step == Step::Propose && self.log.proposals(round).iter().any(fresh)", "(@ || c.step == Step::Propose) && self.log.proposals(round).iter().any(fresh)", [R])
swap("L22 without a proposal", M, "self.log.proposals(round).iter().any(fresh)", "(@ || self.log.proposals(round).iter().any(fresh))", [R])
swap("L23 ignores the lock", M, "Some((_, v)) => (ok && v == id).then_some(id)", "Some((_, v)) => (ok && (@ || v == id)).then_some(id)", [R])
swap("L23 ignores valid(v)", M, "None => ok.then_some(id)", "None => (@ || ok).then_some(id)", [R])
swap("L28 without a proposal", M, "&& self.log.proposals(round).iter().any(again)", "&& (@ || self.log.proposals(round).iter().any(again))", [R])
swap("L28 outside step propose", M, "!unlocks\n                    && c.step == Step::Propose", "!unlocks\n                    && (@ || c.step == Step::Propose)", [R])
swap("L28 vr not below the round", M, "&& vr < round\n", "&& (@ || vr < round)\n", [R])
swap("L28 without the quorum at vr", M, "&& self.quorum(Kind::Prevote, vr, Some(id))", "&& (@ || self.quorum(Kind::Prevote, vr, Some(id)))", [R])
swap("L29 ignores the locked round", M, "lr <= vr || v == id", "@ || lr <= vr || v == id", [R])
swap("L29 needs a lower locked round", M, "lr <= vr || v == id", "(if @ { lr < vr } else { lr <= vr }) || v == id", [R])
swap("L29 locked value not enough", M, "lr <= vr || v == id", "lr <= vr || (!@ && v == id)", [R])
swap("L29 ignores valid(v)", M, "let ok = self.proposed(round, &id, valid)\n                    && locked", "let ok = (@ || self.proposed(round, &id, valid))\n                    && locked", [R])
swap("L34 outside step prevote", M, "c.step == Step::Prevote\n                    && !c.once.contains(&(Once::L34, round))", "(@ || c.step == Step::Prevote)\n                    && !c.once.contains(&(Once::L34, round))", [R])
swap("L34 more than once", M, "!c.once.contains(&(Once::L34, round))", "(@ || !c.once.contains(&(Once::L34, round)))", [R])
swap("L34 without a quorum", M, "&& self.quorum_any(Kind::Prevote, round)\n", "&& (@ || self.quorum_any(Kind::Prevote, round))\n", [R])
swap("L36 in step propose", M, "(c.step >= Step::Prevote || self.may_precommit())", "(@ || c.step >= Step::Prevote || self.may_precommit())", [R])
swap("L36 not in step precommit", M, "(c.step >= Step::Prevote || self.may_precommit())", "((!@ && c.step >= Step::Prevote) || self.may_precommit())", [R])
swap("L36 more than once", M, "!c.once.contains(&(Once::L36, round))", "(@ || !c.once.contains(&(Once::L36, round)))", [R])
swap("L36 without a valid proposal", M, "&& held\n", "&& (@ || held)\n", [R])
swap("L36 without a quorum", M, "&& self.quorum(Kind::Prevote, round, Some(id))\n            }\n            Rule::L44", "&& (@ || self.quorum(Kind::Prevote, round, Some(id)))\n            }\n            Rule::L44", [R])
swap("L38 does not lock", M, "self.control.locked = Some((round, id));", "if !@ { self.control.locked = Some((round, id)); }", [R])
swap("L38 locks after a nil precommit", M, "                if self.may_precommit() {\n", "                if @ || self.may_precommit() {\n", [R])
swap("L42 does not set the valid value", M, "self.control.valid = Some((round, id));", "if !@ { self.control.valid = Some((round, id)); }", [R])
swap("L44 outside step prevote", M, "Rule::L44 => self.may_precommit()", "Rule::L44 => (@ || self.may_precommit())", [R])
swap("L44 without a quorum for nil", M, "&& self.quorum(Kind::Prevote, round, None)", "&& (@ || self.quorum(Kind::Prevote, round, None))", [R])
swap("L47 more than once", M, "!c.once.contains(&(Once::L47, round))", "(@ || !c.once.contains(&(Once::L47, round)))", [R])
swap("L47 without a quorum", M, "&& self.quorum_any(Kind::Precommit, round)\n", "&& (@ || self.quorum_any(Kind::Precommit, round))\n", [R])
swap("L55 back or to the same round", M, "later > round\n", "(@ || later > round)\n", [R])
swap("L55 on F senders", M, "self.log.power_messages(p, self.params.height, later) > p.faults()", "self.log.power_messages(p, self.params.height, later) + u64::from(@) > p.faults()", [R])
swap("L55 does not count the proposer", M, "if !self.proposals(round).is_empty() {", "if !@ && !self.proposals(round).is_empty() {", [R, S])
swap("L55 counts prevotes only", M, ".flat_map(|k| self.at(k, round).map(|(s, _)| s))", ".filter(|k| !@ || *k == Kind::Prevote).flat_map(|k| self.at(k, round).map(|(s, _)| s))", [R])
swap("L57 outside step propose", M, "Timer::Propose => c.step == Step::Propose,", "Timer::Propose => @ || c.step == Step::Propose,", [R])
swap("L61 outside step prevote", M, "Timer::Prevote => c.step == Step::Prevote,", "Timer::Prevote => @ || c.step == Step::Prevote,", [R])
swap("a timer of another round", M, "step && of == round &&", "step && (@ || of == round) &&", [R])
swap("a timer nobody set", M, "&& c.timers.contains(&(timer, of))", "&& (@ || c.timers.contains(&(timer, of)))", [R])
swap("L65 stays in the round", M, "round.checked_add(1) {\n                        self.start_round", "round.checked_add(u32::from(!@)) {\n                        self.start_round", [R])
swap("L16 proposes afresh over a valid value", M, "value: self.control.valid.map(|v| v.1),", "value: self.control.valid.filter(|_| !@).map(|v| v.1),", [R])
swap("L17 forgets the valid round", M, "valid_round: self.control.valid.map(|v| v.0),", "valid_round: self.control.valid.filter(|_| !@).map(|v| v.0),", [R])
swap("L21 sets no timer", M, "        } else {\n            self.schedule(Timer::Propose, out);", "        } else if !@ {\n            self.schedule(Timer::Propose, out);", [R])
swap("a seat counts for its first vote only", M, ".filter(|(_, vs)| vs.iter().any(|v| v.0 == id))", ".filter(|(_, vs)| vs.iter().take(if @ { 1 } else { usize::MAX }).any(|v| v.0 == id))", [R])
swap("L36 and L49 see the first proposal only", M, "let mut held = self.log.proposals(round).iter();", "let mut held = self.log.proposals(round).iter().take(if @ { 1 } else { usize::MAX });", [R, S])
# CometBFT's rules.
swap("unlock by an old quorum", M, "r < at && at <= round", "(@ || r < at) && at <= round", [R])
swap("unlock by a later round", M, "r < at && at <= round", "r < at && (@ || at <= round)", [R])
swap("unlock by the locked value", M, "&& to != Some(v);", "&& (@ || to != Some(v));", [R])
swap("unlock without a quorum", M, "&& self.quorum(Kind::Prevote, at, to)", "&& (@ || self.quorum(Kind::Prevote, at, to))", [R])
swap("unlock under Algorithm 1", M, "unlocks && c.locked.is_some_and(later)", "(@ || unlocks) && c.locked.is_some_and(later)", [R])
swap("nil quorum keeps the lock", M, "                if unlocks {\n", "                if !@ && unlocks {\n", [R])
swap("a locked seat times out to nil", M, "locked.filter(|_| unlocks)", "locked.filter(|_| !@ && unlocks)", [R])
swap("a locked seat follows the proposal", M, "Some((_, v)) if unlocks => Some(v),", "Some((_, v)) if unlocks => Some(if @ { id } else { v }),", [R])
swap("comet skips on F + 1", M, "&& if comet {", "&& if !@ && comet {", [R])
swap("early precommit under Algorithm 1", M, "|| (self.params.rule != LockRule::Algorithm1\n", "|| ((@ || self.params.rule != LockRule::Algorithm1)\n", [R])
# Bounds.
swap("no cap on values", M, "if id.is_some() && values >= self.params.limits.values && !certified {", "if !@ && id.is_some() && values >= self.params.limits.values && !certified {", [R])
swap("certified votes are capped", M, ">= self.params.limits.values && !certified", ">= self.params.limits.values && (@ || !certified)", [R, S])
swap("a nil vote is capped", M, "if id.is_some() && values >=", "if (@ || id.is_some()) && values >=", [R])
swap("nil votes count toward the cap", M, "vs.iter().filter(|v| v.0.is_some()).count()", "vs.iter().filter(|v| @ || v.0.is_some()).count()", [R])
swap("certified votes take far places", M, "        if !certified {\n            self.log", "        if @ || !certified {\n            self.log", [R])
swap("a proposal with its polka is capped", M, "        if !polka {\n", "        if @ || !polka {\n", [R])
swap("a polka at a valid round not below the round", M, "vr < round && self.log.power(p, Kind::Prevote, vr, Some(prop.id)) >= p.quorum()", "(@ || vr < round) && self.log.power(p, Kind::Prevote, vr, Some(prop.id)) >= p.quorum()", [R])
swap("a polka short of a quorum", M, "self.log.power(p, Kind::Prevote, vr, Some(prop.id)) >= p.quorum()", "self.log.power(p, Kind::Prevote, vr, Some(prop.id)) + u64::from(@) >= p.quorum()", [R])
swap("no cap on proposals", M, "if held.len() >= l.proposals && !backed(Kind::Prevote)", "if !@ && held.len() >= l.proposals && !backed(Kind::Prevote)", [R])
swap("a backed proposal is refused", M, "&& !backed(Kind::Prevote) &&", "&& (@ || !backed(Kind::Prevote)) &&", [R])
swap("far rounds without end", M, "if far.len() >= l.far_rounds {", "if !@ && far.len() >= l.far_rounds {", [R])
swap("eviction takes another's proposal", M, "if on.powers.proposer(on.height, low) == seat {", "if @ || on.powers.proposer(on.height, low) == seat {", [R])
swap("messages far ahead are kept", N, "if h > self.height().saturating_add(self.cfg.heights_ahead) {", "if !@ && h > self.height().saturating_add(self.cfg.heights_ahead) {", [S])
# Powers.
swap("a quorum less one", O, "        self.total - self.faults\n", "        self.total - self.faults - u64::from(@)\n", [R])
swap("a rule below the quorum", O, "Self::TwoThirds => q.max(", "Self::TwoThirds => (if @ { 0 } else { q }).max(", [R])
# Messages and certificates.
swap("a vote's signature", G, "Kind::Precommit => roster.check(", "Kind::Precommit => @ || roster.check(", [C])
swap("a prevote with an extension", G, "self.ext == Extension::default()", "(@ || self.ext == Extension::default())", [C])
swap("a stray vote counts", G, "if self.fits(v) &&", "if (@ || self.fits(v)) &&", [C])
swap("a stray vote voids the quorum", G, "        let mut counted = BTreeMap::new();\n", "        if @ && votes.iter().any(|v| !self.fits(v) || !v.verify(roster)) { return None; }\n        let mut counted = BTreeMap::new();\n", [C])
swap("an endless certificate", G, "if votes.len() > 4 * p.n() {", "if !@ && votes.len() > 4 * p.n() {", [C])
swap("a certificate without power", G, "(p.sum(counted.keys().copied()) >= p.quorum())", "(@ || p.sum(counted.keys().copied()) >= p.quorum())", [C])
swap("a signer's signature", G, "&& roster.check(s.seat, b\"\", &self.statement(s).digest(), &s.sig)", "&& (@ || roster.check(s.seat, b\"\", &self.statement(s).digest(), &s.sig))", [C])
swap("statements of unchecked signers", G, "s.root.is_some() && signed.contains(&s.seat)", "s.root.is_some() && (@ || signed.contains(&s.seat))", [C])
swap("a hand-off of another epoch closes", G, "if self.cert.epoch.checked_add(1) == Some(h.epoch)", "if (@ || self.cert.epoch.checked_add(1) == Some(h.epoch))", [C])
swap("a hand-off below the last block closes", G, "&& self.height() == self.cert.height", "&& (@ || self.height() == self.cert.height)", [C])
swap("a receipt that does not open", G, "self.path.verify(&self.root, self.blocks, leaf)", "(@ || self.path.verify(&self.root, self.blocks, leaf))", [C])
swap("a receipt for another digest", G, "&& chain_digest(instance, blocks, &self.root) == *digest", "&& (@ || chain_digest(instance, blocks, &self.root) == *digest)", [C])
# The chain.
swap("a height's record closes with any power", H, "power == p.total()\n            ||", "@ || power == p.total()\n            ||", [C])
swap("a height's record closes with a quorum at the next block", H, "(power >= p.quorum() && at >= height + 2)", "(power >= p.quorum() && (@ || at >= height + 2))", [C])
swap("a height's record never closes on a quorum", H, "(power >= p.quorum() && at >= height + 2)", "(!@ && power >= p.quorum() && at >= height + 2)", [C])
swap("a height's record stays open past the window", H, "|| at >= height + self.cfg.late", "|| (!@ && at >= height + self.cfg.late)", [C])
swap("block header", H, "|| h.parent != self.head()", "|| (!@ && h.parent != self.head())", [C])
swap("block of another instance", H, "if h.instance != self.cfg.instance", "if (!@ && h.instance != self.cfg.instance)", [C])
swap("block of another maker", H, "|| h.maker != roster", "|| !@ && h.maker != roster", [C])
swap("hand-off left out", H, "if b.handoff() != self.cfg.handoff(height).as_ref() {", "if !@ && b.handoff() != self.cfg.handoff(height).as_ref() {", [C])
swap("record out of order or twice", H, "place(&w[0]) < place(&w[1])", "@ || place(&w[0]) < place(&w[1])", [C])
swap("a vote recorded again", H, "&& !self.has_vote(v)", "&& (@ || !self.has_vote(v))", [C])
swap("a RATIFY recorded again", H, "&& self.ratify(x.height, x.seat).is_none()", "&& (@ || self.ratify(x.height, x.seat).is_none())", [C])
swap("the record window", H, "self.height() - height < self.cfg.late", "(@ || self.height() - height < self.cfg.late)", [C])
swap("record of any round", H, "v.round < self.record_rounds", "(@ || v.round < self.record_rounds)", [C])
swap("a recorded vote's signature", H, "|| !r.votes.iter().all(sound)", "|| (!@ && !r.votes.iter().all(sound))", [C])
swap("a recorded RATIFY's signature", H, "!r.ratifies.iter().all(|x| self.sound_ratify(x))", "(!@ && !r.ratifies.iter().all(|x| self.sound_ratify(x)))", [C])
# The node.
swap("no evidence of a double vote", N, "if let Some(w) = other {", "if let Some(w) = other.filter(|_| !@) {", [S])
swap("only a quorum of votes on record", N, "            .retain(|k, v| chain.in_window(k.0) && !chain.has_vote(v));", "            .retain(|k, v| chain.in_window(k.0) && !chain.has_vote(v) && !(@ && k.3 == 0));", [C])
swap("late votes are not kept", N, "            self.keep(v.clone());\n            return Ok(());", "            if !@ { self.keep(v.clone()); }\n            return Ok(());", [C])
swap("a RATIFY that does not extend", N, "(last.height >= height ||", "((!@ && last.height >= height) ||", [C])
swap("restart forgets the votes", N, "node.own = (d.votes, d.proposals);", "if !@ { node.own = (d.votes, d.proposals); }", [S])
swap("restart forgets the variables", N, "node.machine.control = d.control;", "if !@ { node.machine.control = d.control; }", [S])
swap("the prevotes of a proposal are ignored", N, "for v in polka.unwrap_or_default() {", "for v in polka.filter(|_| !@).unwrap_or_default() {", [S])
swap("a commit is not checked", N, "c.settle(b, roster).ok_or(Reject::Commit)?", "(if @ { Some(c.clone()) } else { c.settle(b, roster) }).ok_or(Reject::Commit)?", [S])
swap("a certificate at any power", N, "&& cert.power(p) >= self.threshold.of(p)", "&& (@ || cert.power(p) >= self.threshold.of(p))", [S])
swap("a signature is not checked", N, "if !self.chain.sound_vote(v) {", "if !@ && !self.chain.sound_vote(v) {", [S])
# Evidence.
swap("double vote: any two votes", E, "&& a.statement() != b.statement()\n                    && a.verify", "&& (@ || a.statement() != b.statement())\n                    && a.verify", [C])
swap("double vote: place", E, "(a.kind, a.epoch, a.height, a.round, a.seat)\n                        == (b.kind, b.epoch, b.height, b.round, b.seat)", "(a.kind, a.epoch, a.height, if @ { 0 } else { a.round }, a.seat)\n                        == (b.kind, b.epoch, b.height, if @ { 0 } else { b.round }, b.seat)", [C])
swap("double RATIFY: heights", E, "(a.height == b.height && a.statement() != b.statement())", "((@ || a.height == b.height) && a.statement() != b.statement())", [C])
swap("double RATIFY: closing digest", E, "&& (a.closing != b.closing\n", "&& ((!@ && a.closing != b.closing)\n", [C])
swap("double RATIFY: seats", E, "&& (a.epoch, a.seat) == (b.epoch, b.seat)", "&& (@ || (a.epoch, a.seat) == (b.epoch, b.seat))", [C])
swap("fork: one digest twice", E, "return a.digest != b.digest;", "return @ || a.digest != b.digest;", [C])
swap("fork: leaves agree", E, "&& at.short.0 != at.long.0", "&& (@ || at.short.0 != at.long.0)", [C])
swap("fork: height of the short leaf", E, "at.short.1.height() == short.height", "(@ || at.short.1.height() == short.height)", [C])
swap("fork: height of the long leaf", E, "&& at.long.1.height() == short.height", "&& (@ || at.long.1.height() == short.height)", [C])
swap("fork: short leaf not in its chain", E, "&& at\n                .short\n                .1\n                .holds(&short.instance, &short.digest, short.height, at.short.0)", "&& (@ || at.short.1.holds(&short.instance, &short.digest, short.height, at.short.0))", [C])
swap("fork: long leaf not in its chain", E, "&& at\n                .long\n                .1\n                .holds(&long.instance, &long.digest, long.height, at.long.0)", "&& (@ || at.long.1.holds(&long.instance, &long.digest, long.height, at.long.0))", [C])
swap("hand-offs of one digest", E, "&& a.cert.digest != b.cert.digest", "&& (@ || a.cert.digest != b.cert.digest)", [C])
swap("hand-offs that close nothing", E, "&& b.closes().is_some()", "&& (@ || b.closes().is_some())", [C])
# Followers.
swap("follower: closing digest", F, "&& c.closing == e.closing", "&& (@ || c.closing == e.closing)", [C])
swap("follower: epoch", F, "&& c.epoch == e.epoch", "&& (@ || c.epoch == e.epoch)", [C])
swap("follower: threshold", F, "&& c.verify(&e.roster, self.rule.of(e.roster.powers()))", "&& (@ || c.verify(&e.roster, self.rule.of(e.roster.powers())))", [C])
swap("follower: another roster", F, "if handoff.roster != roster.digest() {", "if !@ && handoff.roster != roster.digest() {", [C])
swap("follower: old statements on any proof", F, "r.opens_under(&next.closing, next.start)", "(@ || r.opens_under(&next.closing, next.start))", [C])


def main():
    pick = sys.argv[1:]
    base = Path(os.environ.get("CARGO_TARGET_DIR", tempfile.gettempdir()))
    base.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="pqtr-bft-mutate-", dir=base))
    try:
        for c in ["pqtr-bft", "pqtr-core"]:
            shutil.copytree(ROOT / "crates" / c, work / "crates" / c, ignore=shutil.ignore_patterns("target"))
        shutil.copy(ROOT / "Cargo.toml", work)
        shutil.copy(ROOT / "Cargo.lock", work)
        src = work / "crates/pqtr-bft/src"
        # Longer texts first, so that one entry does not break another's.
        texts = {p.stem: p.read_text() for p in src.glob("*.rs")}
        spots = {}
        for i, (name, file, old, new, _) in enumerate(CASES, 1):
            assert texts[file].count(old) == 1, (name, texts[file].count(old))
            at = texts[file].index(old)
            spots.setdefault((file, at, at + len(old)), []).append((i, old, new))
        # Entries on overlapping text go into separate builds.
        builds = []
        for key, entries in sorted(spots.items()):
            for e in entries:
                for b in builds:
                    if all(k[0] != key[0] or k[2] <= key[1] or key[2] <= k[1] for k, _ in b):
                        b.append((key, e))
                        break
                else:
                    builds.append([(key, e)])
        off = ('\npub(crate) fn off(i: usize) -> bool {\n    static ON: std::sync::OnceLock<usize> = std::sync::OnceLock::new();\n'
               '    *ON.get_or_init(|| std::env::var("OFF").map_or(0, |v| v.parse().unwrap_or(0))) == i\n}\n')
        survived, ran = [], 0
        for b in builds:
            out = dict(texts)
            for (file, lo, hi), (i, old, new) in sorted(b, key=lambda x: -x[0][1]):
                out[file] = out[file][:lo] + new(i, old) + out[file][hi:]
            for stem, text in out.items():
                (src / f"{stem}.rs").write_text(text + (off if stem == "lib" else ""))
            tests = [a for t in (R, S, C) for a in ("--test", t)]
            r = subprocess.run(["cargo", "test", "--release", "-p", "pqtr-bft", *tests, "--no-run", "--message-format=json"],
                               cwd=work, capture_output=True, text=True,
                               env={**os.environ, "CARGO_TARGET_DIR": str(base / "mutate-bft")})
            if r.returncode:
                sys.exit(r.stderr[-6000:])
            bins = {}
            for line in r.stdout.splitlines():
                m = json.loads(line)
                if m.get("executable") and m["target"]["name"] in (R, S, C):
                    bins[m["target"]["name"]] = m["executable"]

            def run(test, i):
                p = subprocess.run([bins[test], "--test-threads=4"], cwd=work / "crates/pqtr-bft", capture_output=True, text=True,
                                   timeout=900, env={**os.environ, "OFF": str(i)})
                return p.returncode, [l.split()[1] for l in p.stdout.splitlines() if l.startswith("test ") and "FAILED" in l], p.stdout

            for t in (R, S, C):
                code, _, stdout = run(t, 0)
                if code or "test result: ok. 0 passed" in stdout:
                    sys.exit(f"unlisted: {t} fails without a mutation\n{stdout[-3000:]}")

            def case(i):
                tests = CASES[i - 1][4]
                for t in tests:
                    try:
                        code, failed, _ = run(t, i)
                    except subprocess.TimeoutExpired:
                        return i, f"killed by {t}: no end"
                    if code:
                        return i, f"killed by {t}: {', '.join(failed[:3]) or 'abort'}"
                return i, None

            todo = [i for _, (i, _, _) in b if not pick or any(p in CASES[i - 1][0] for p in pick)]
            with ThreadPoolExecutor(4) as pool:
                for i, how in pool.map(case, todo):
                    ran += 1
                    print(f"{CASES[i - 1][0]}: {how or 'SURVIVED'}", flush=True)
                    if not how:
                        survived.append(CASES[i - 1][0])
        print(f"{ran - len(survived)} of {ran} killed in {len(builds)} builds")
        sys.exit("SURVIVED: " + "; ".join(survived) if survived else 0)
    finally:
        shutil.rmtree(work, ignore_errors=True)


main()
