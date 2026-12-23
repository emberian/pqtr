#!/usr/bin/env python3
"""Mutation runs for the rules of 2026-12-22 (silence against wrong posts, fault records, the
bench of the opening, the claim guard, salted leaves, closed rounds, the bounds on what a party
stores and computes, finality of rounds, the quorum of the opening, the square check's blind,
and the anchors and the anchored release).

Each mutant is one exact replacement in one source file. The runner applies it, runs the lib
tests of the crate, records which tests fail, and puts the file back. A mutant that fails no
test is a check the suite cannot tell from a broken one.

Run from the repository root, in a private copy of the tree (the sources are edited in place):

    python3 crates/pqtr-mpc/research/mutations.py            # all
    python3 crates/pqtr-mpc/research/mutations.py M05 M29    # some
    python3 crates/pqtr-mpc/research/mutations.py --filter tests_anchor --filter evidence A01 A02

`--filter` (repeatable) restricts the tests run to those whose names contain one of the given
strings: name the tests that exercise the check, which is all a mutant needs, rather than the
whole suite.

Add a mutant here with every new check.
"""
import re
import subprocess
import sys

SRC = "crates/pqtr-mpc/src/"
CMD = ["cargo", "test", "--release", "-p", "pqtr-mpc", "--lib"]

# (id, what breaks, file, old, new)
MUTANTS = [
    ("M02", "coin: a missing commitment or reveal is filed as a wrong post", "protocol.rs",
     "        if wrong { self.wrong.insert(p) } else { self.missing.insert(p) };",
     "        if wrong || true { self.wrong.insert(p) } else { self.missing.insert(p) };"),
    ("M03", "coin: a reveal that does not open, or a commitment that is not one, is filed as missing", "protocol.rs",
     "        if wrong { self.wrong.insert(p) } else { self.missing.insert(p) };",
     "        if wrong && false { self.wrong.insert(p) } else { self.missing.insert(p) };"),
    ("M04", "coin: a commitment post that is not a commitment is filed as missing", "protocol.rs",
     "let wrong = if committed { chain.posted(reveal_round, p) } else { chain.posted(Round::Commit, p) };",
     "let wrong = if committed { chain.posted(reveal_round, p) } else { false };"),
    ("M05", "a message due on the chain and not readable there is never a wrong post", "protocol.rs",
     "        if self.signed_root(plan, pki, round, from).is_none() {\n            return self.posted(round, from);\n        }\n        self.posts",
     "        if self.signed_root(plan, pki, round, from).is_none() {\n            return self.posted(round, from);\n        }\n        false && self.posts"),
    ("M06", "an unanswered complaint is always a wrong post", "protocol.rs",
     "if self.chain.carried_wrongly(plan, pki, answer, round, from, to) { fault.blamed.insert(from) }",
     "if true || self.chain.carried_wrongly(plan, pki, answer, round, from, to) { fault.blamed.insert(from) }"),
    ("M07", "a root post without its author's signature is an omission", "protocol.rs",
     "            return self.posted(round, from);\n        }\n        self.posts",
     "            return false;\n        }\n        self.posts"),
    ("M08", "dispute: no reveal is a wrong post", "protocol.rs",
     "            _ if chain.posted(Round::Dispute, p) => {\n                res.blamed.insert(p);\n            }\n            _ => {\n                res.silent.insert(p);",
     "            _ if chain.posted(Round::Dispute, p) => {\n                res.blamed.insert(p);\n            }\n            _ => {\n                res.blamed.insert(p);"),
    ("M09", "dispute: a post that is no reveal is an omission", "protocol.rs",
     "            _ if chain.posted(Round::Dispute, p) => {\n                res.blamed.insert(p);",
     "            _ if chain.posted(Round::Dispute, p) => {\n                res.silent.insert(p);"),
    ("M10", "dispute: a missing chain post is a wrong post", "protocol.rs",
     "                Some(found) if plan.replayable(*round, p, found) == plan.replayable(*round, p, post) => {}\n                _ if chain.posted(*round, p) => {",
     "                Some(found) if plan.replayable(*round, p, found) == plan.replayable(*round, p, post) => {}\n                _ if true => {"),
    ("M11", "dispute: a chain post that differs from the replay is an omission", "protocol.rs",
     "                Some(found) if plan.replayable(*round, p, found) == plan.replayable(*round, p, post) => {}\n                _ if chain.posted(*round, p) => {",
     "                Some(found) if plan.replayable(*round, p, found) == plan.replayable(*round, p, post) => {}\n                _ if false => {"),
    ("M12", "dispute: a recipient that neither complained nor presents is not excluded", "protocol.rs",
     "                None if plan.expects(*round, p, *to) => {\n                    res.silent.insert(*to);",
     "                None if plan.expects(*round, p, *to) => {"),
    ("M13", "dispute: a recipient that neither complained nor presents is blamed (the rule before)", "protocol.rs",
     "                None if plan.expects(*round, p, *to) => {\n                    res.silent.insert(*to);",
     "                None if plan.expects(*round, p, *to) => {\n                    res.blamed.insert(*to);"),
    ("M14", "dispute: a relay that is missing from the chain is a wrong post", "protocol.rs",
     "                    None if !chain.carried_wrongly(plan, pki, posted_in, *round, p, *to) => {",
     "                    None if false => {"),
    ("M15", "a party with a wrong post is also listed as silent", "protocol.rs",
     "        silent.retain(|p| !blamed.contains(p));",
     "        silent.retain(|p| !blamed.contains(p) || true);"),
    ("M16", "driver: silent parties are not excluded", "lib.rs",
     "                report.excluded.extend(dispute.excluded());",
     "                report.excluded.extend(dispute.blamed.iter().copied());"),
    ("M17", "driver: silent parties are slashed", "lib.rs",
     "                report.slashed.extend(dispute.blamed.iter().copied());\n                report.absent",
     "                report.slashed.extend(dispute.excluded());\n                report.absent"),
    ("M18", "driver: the corrupt bound falls only for slashed parties", "lib.rs",
     "            bounds.push(f[c] - gone);",
     "            bounds.push(f[c] - gone.min(members.iter().filter(|p| report.slashed.contains(p)).count()));"),
    ("M19", "dispute: two readable messages for one slot blame nobody", "protocol.rs",
     "                    Some(prev) if **prev != m.body => {\n                        res.blamed.insert(m.from);\n                    }",
     "                    Some(prev) if **prev != m.body => {}"),
    ("M20", "record: a run does not start from the excluded members of the record", "lib.rs",
     "let mut report = RunReport { excluded: record.excluded, pairs: record.pairs, ..RunReport::default() };",
     "let mut report = RunReport { pairs: record.pairs, ..RunReport::default() };"),
    ("M21", "record: an aborted attempt is not written to the record", "lib.rs",
     "                faults.add(&FaultRecord { excluded: gone, slashed: dispute.blamed.clone(), pairs: dispute.pairs.clone(), benched: BTreeSet::new() });",
     ""),
    ("M22", "record: a wrong post in an output phase does not exclude its author later", "lib.rs",
     "faults.add(&FaultRecord { excluded: slashed.clone(), slashed: slashed.clone(), pairs: pairs.clone(), benched: benched.clone() });",
     "faults.add(&FaultRecord { excluded: BTreeSet::new(), slashed: slashed.clone(), pairs: pairs.clone(), benched: benched.clone() });"),
    ("M23", "record: bytes after an encoding are accepted", "faults.rs",
     "        if !rest.is_empty() || pairs.len() % 2 != 0",
     "        if pairs.len() % 2 != 0"),
    ("M24", "record: a run does not start from the pairs of the record", "lib.rs",
     "let mut report = RunReport { excluded: record.excluded, pairs: record.pairs, ..RunReport::default() };",
     "let mut report = RunReport { excluded: record.excluded, ..RunReport::default() };"),
    ("M25", "opening: a benched member counts as taking part", "packed.rs",
     "(0..self.m()).filter(|&j| !self.benched.contains(&j) && matches!(chain.get(Round::OSend, self.mem[j]), Some(PostBody::Root { .. }))).collect()",
     "(0..self.m()).filter(|&j| matches!(chain.get(Round::OSend, self.mem[j]), Some(PostBody::Root { .. }))).collect()"),
    ("M26", "opening: a benched king stays the king", "packed.rs",
     "            self.open_king = king;\n        }\n    }",
     "            let _ = king;\n        }\n    }"),
    ("M27", "opening: nobody is benched for sending it to the chain", "packed.rs",
     "let benched = slashed.union(&absent).filter(|p| took_part.contains(p)).copied().collect();",
     "let benched = slashed.union(&absent).filter(|p| took_part.contains(p) && false).copied().collect();"),
    ("M28", "opening: a benched member still reveals its coin of the claim check", "packed.rs",
     "            if party.erased && !pk.benched.contains(&me) {",
     "            if party.erased {"),
    ("M29", "opening: the claim is taken while at most t members are missing (the rule before; N15)", "packed.rs",
     "ready > self.t && ready + self.chain_opened(plan, chain).len() >= self.opening_quorum()",
     "ready > self.t && ready + self.chain_opened(plan, chain).len() + self.t >= self.m()"),
    ("M30", "leaves: the leaf does not contain the salt", "protocol.rs",
     "        out.extend_from_slice(salt);\n        out\n    }",
     "        let _ = salt;\n        out\n    }"),
    ("M31", "leaves: every salt is zero", "protocol.rs",
     "        getrandom::fill(salt).expect(\"OS randomness\");\n    }\n    let leaves",
     "        let _ = salt;\n    }\n    let leaves"),
    ("M32", "a message from a validator outside the session is read", "protocol.rs",
     "    plan.committee_of(m.from).is_some()\n        && canonical(&m.body)",
     "    canonical(&m.body)"),
    ("M33", "a message of a closed round is stored", "protocol.rs",
     "if self.closed.contains(&m.round) || m.to != self.me || plan.relayed(m.from, self.me) || plan.body_len(m.round, m.from, self.me) != Some(m.body.len()) {",
     "if m.to != self.me || plan.relayed(m.from, self.me) || plan.body_len(m.round, m.from, self.me) != Some(m.body.len()) {"),
    ("M34", "opening: a member that was not in the opening is benched for the fallback too", "packed.rs",
     "let benched = slashed.union(&absent).filter(|p| took_part.contains(p)).copied().collect();",
     "let benched = slashed.union(&absent).copied().collect();"),
    ("M36", "a key generation is planned with fewer than 2 * degree + 1 honest members", "protocol.rs",
     "                assert!(n - com.corrupt_bound >= size, \"the square check needs 2 * degree + 1 honest members\");",
     ""),
    ("M37", "inbox: any number of messages is stored for a slot", "protocol.rs",
     "        if held.len() >= Self::HELD_PER_SLOT || held.iter()",
     "        if held.iter()"),
    ("M38", "inbox: a message that does not open under its sender's root is stored", "protocol.rs",
     " || !readable(plan, pki, chain, &m) {\n            return;\n        }\n        self.held.entry",
     " {\n            return;\n        }\n        self.held.entry"),
    ("M39", "inbox: a message of a length the plan does not give its slot is stored", "protocol.rs",
     "if self.closed.contains(&m.round) || m.to != self.me || plan.relayed(m.from, self.me) || plan.body_len(m.round, m.from, self.me) != Some(m.body.len()) {",
     "if self.closed.contains(&m.round) || m.to != self.me || plan.relayed(m.from, self.me) || plan.body_len(m.round, m.from, self.me).is_none() {"),
    ("M44", "inbox: a message in a slot the plan does not have is stored", "protocol.rs",
     "plan.relayed(m.from, self.me) || plan.body_len(m.round, m.from, self.me) != Some(m.body.len()) {",
     "plan.relayed(m.from, self.me) || plan.body_len(m.round, m.from, self.me).is_some_and(|len| len != m.body.len()) {"),
    ("M40", "a rejected root signature is verified again at every question", "protocol.rs",
     "            if known.invalid.iter().any(|s| s == sig) {\n                return false;\n            }\n",
     ""),
    ("M41", "a root signature of the wrong length is verified", "protocol.rs",
     "        if sig.len() != sig::SIG_LEN {\n            return false;\n        }\n",
     ""),
    ("M42", "a list of complaints in any order is a post", "protocol.rs",
     "            PostBody::Complain(list) => list.windows(2).all(|w| w[0] < w[1]),",
     "            PostBody::Complain(_) => true,"),
    ("M43", "a malformed post is not marked when it is put on the chain", "protocol.rs",
     "                if !post.body.well_formed() {\n                    self.malformed.insert(self.posts.len());",
     "                if false {\n                    self.malformed.insert(self.posts.len());"),
    # Finality, the acceptance rule of the packed release, the quorum of the opening (lane mpc-code3).
    ("M45", "a party acts for a round on a chain in which an earlier round is not final", "protocol.rs",
     "        if !plan.final_before(chain, round) {\n            return Outgoing::default();\n        }\n",
     ""),
    ("M46", "the chain admits a post of a round that is final", "protocol.rs",
     "        if self.finals.contains(&post.round) {\n            return false;\n        }\n",
     ""),
    ("M47", "a party lists what is missing of a round that is not final", "protocol.rs",
     "        if !self.plan.final_before(chain, complain) {\n            return None;\n        }\n",
     ""),
    ("M48", "a party answers complaints before the complaint round is final", "protocol.rs",
     "        if !self.plan.complaint_rounds(round).is_some_and(|(_, answer)| self.plan.final_before(chain, answer)) {\n            return out;\n        }\n",
     ""),
    ("M49", "a dispute is judged on a chain whose dispute round is not final", "protocol.rs",
     "    if !plan.final_before(chain, Round::Dispute) || !chain.is_final(Round::Dispute) {\n        return None;\n    }\n",
     ""),
    ("M50", "a step does not close the point-to-point rounds it reads", "protocol.rs",
     "            self.closed.extend(before.into_iter().filter(|r| r.is_p2p()));",
     "            let _ = before;"),
    ("M52", "opening: a benched member's opening on the chain does not count", "packed.rs",
     "ready > self.t && ready + self.chain_opened(plan, chain).len() >= self.opening_quorum()",
     "ready > self.t && ready >= self.opening_quorum()"),
    ("M53", "opening: a claim is checked with a coin of t members or fewer", "packed.rs",
     "ready > self.t && ready + self.chain_opened(plan, chain).len() >= self.opening_quorum()",
     "ready + self.chain_opened(plan, chain).len() >= self.opening_quorum()"),
    ("M54", "opening: a member that stays out of an opening that goes to the chain for want of members is not benched", "packed.rs",
     "            benched.extend((0..self.m()).filter(|j| !self.benched.contains(j)).map(|j| self.mem[j]).filter(|p| !took_part.contains(p)));\n",
     ""),
    ("M55", "opening: an opening on the chain that is not the committed one counts", "packed.rs",
     "                Some(PostBody::Fields(body)) if self.opening_is_authentic(plan, chain, j, body) => Some((j, body)),\n                _ => None,",
     "                Some(PostBody::Fields(body)) => Some((j, body)),\n                _ => None,"),
    ("M56", "opening: the rounds of the claim are run although too few take part", "protocol.rs",
     "                if enough {\n                    let outs = net.step_all(round);",
     "                if enough || true {\n                    let outs = net.step_all(round);"),
    ("M57", "KeyValid: a coefficient of 3 or -3 is in range", "release.rs",
     "    v.0.wrapping_sub(3).ct_lt(&(Q - 5))",
     "    v.0.wrapping_sub(4).ct_lt(&(Q - 7))"),
    ("M58", "opening: a benched member posts its opening a second time in the fallback", "packed.rs",
     "        Round::ChainOpen if pk.benched.contains(&me) && chain.posted(Round::OSend, party.me) => {}\n",
     ""),
    ("M61", "square check: only the first real point counts as an exposing challenge", "packed.rs",
     "    (1..total).any(|i| r == Ext::from_base(F(i as u16)))",
     "    (1..2).any(|i| r == Ext::from_base(F(i as u16)))"),
    ("M59", "opening: a benched member sends its opening to the king and not to the chain", "packed.rs",
     "        Round::OSend if pk.benched.contains(&me) => post = st.kept.as_ref().map(|k| PostBody::Fields(k.opening.clone())),\n",
     ""),
    ("M65", "square check: the blind is assembled from one row of degree f, not f", "protocol.rs",
     "        for b in self.rows[0][range].chunks_exact(BLIND) {",
     "        for b in self.rows[0][range].chunks_exact(BLIND).take(1) {"),
    ("M66", "square check: the assembled blind is not zero at 0 (its first power is x^0)", "protocol.rs",
     "        let mut pow = x;\n        let mut acc = Ext::ZERO;\n        for b in self.rows[0][range]",
     "        let mut pow = F(1);\n        let mut acc = Ext::ZERO;\n        for b in self.rows[0][range]"),
    # Anchors and the anchored release (lane routef).
    ("A01", "anchor: a vote is valid without its fingerprint", "anchor.rs",
     "    let ok = opening.path.verify(root, header.keys, leaf) && fingerprint(&rho(&header.coin, header.key as usize, anchored.len()), &anchored, opening.mask) == fp;",
     "    let ok = opening.path.verify(root, header.keys, leaf);"),
    ("A02", "anchor: a vote is valid without opening its leaf", "anchor.rs",
     "    let ok = opening.path.verify(root, header.keys, leaf) && fingerprint(&rho(&header.coin, header.key as usize, anchored.len()), &anchored, opening.mask) == fp;",
     "    let ok = fingerprint(&rho(&header.coin, header.key as usize, anchored.len()), &anchored, opening.mask) == fp;"),
    ("A03", "unpacked engine: the fingerprints of a key are not checked", "protocol.rs",
     "            if ext_degree_and_value(&xs, &ys, a.degree).is_none() {\n                return Err(CheckFailure::Anchor { key: b });",
     "            if false && ext_degree_and_value(&xs, &ys, a.degree).is_none() {\n                return Err(CheckFailure::Anchor { key: b });"),
    ("A04", "packed engine: the fingerprints of a key are not checked", "packed.rs",
     "        if open(10 + key, pk.ds, 0).is_none() {",
     "        if false && open(10 + key, pk.ds, 0).is_none() {"),
    ("A05", "refresh: wrong fingerprints that decoding finds are not named", "protocol.rs",
     "            wrong.extend(bad.into_iter().map(|i| com.members[i]));",
     "            let _ = bad;"),
    ("A06", "refresh: fingerprints of a stored degree above f are decoded and their authors named", "protocol.rs",
     "            if a.degree > com.degree {\n                return Err(());",
     "            if false {\n                return Err(());"),
    ("A07", "release: degree valid votes are enough", "release.rs",
     "        if valid.len() < k {\n            return Err(ReleaseError::Insufficient);",
     "        if valid.len() + 1 < k {\n            return Err(ReleaseError::Insufficient);"),
    ("A08", "dispute: a refresh member's anchor posts are compared with a replay that lacks its old shares", "protocol.rs",
     "        if !(matches!(self.kind, Kind::Refresh) && self.anchors(p)) {",
     "        if true {"),
    ("A09", "evidence: an anchor entry is taken without its path to the pool's anchor root", "bft.rs",
     "        if !KeyPool::verify_anchor(anchor_root, self.pool_count, slot, &self.anchor.record_digest(), &self.anchor_path) || !self.anchor.belongs() || self.anchor.validator != self.accused.seat as usize {",
     "        if !self.anchor.belongs() || self.anchor.validator != self.accused.seat as usize {"),
    ("A10", "evidence: a vote is judged against another validator's entry", "bft.rs",
     "        if !KeyPool::verify_anchor(anchor_root, self.pool_count, slot, &self.anchor.record_digest(), &self.anchor_path) || !self.anchor.belongs() || self.anchor.validator != self.accused.seat as usize {",
     "        if !KeyPool::verify_anchor(anchor_root, self.pool_count, slot, &self.anchor.record_digest(), &self.anchor_path) || !self.anchor.belongs() {"),
    ("A11", "reshare: the new shares are anchored without the offset W", "protocol.rs",
     "header: crate::anchor::AnchorHeader { session: self.session, coin, key: b as u32, keys: a.keys as u32, n: a.n as u32, offset: offsets.get(b).cloned().unwrap_or_default() },",
     "header: crate::anchor::AnchorHeader { session: self.session, coin, key: b as u32, keys: a.keys as u32, n: a.n as u32, offset: Vec::new() },"),
    ("A12", "pool: a member whose anchor record is void keeps a share", "pool.rs",
     "                .filter(|(p, _)| anchor.records.get(index_of(**p)).is_some_and(Option::is_some))\n",
     ""),
    ("R01", "dispute: a forged relay leaf seed in a dispute reveal is accepted unchecked", "protocol.rs",
     "                        || !pki.verify_relay_seed(&plan.session, round, from, p, d_seed)",
     "                        || false"),
    ("P01", "packed engine: pre-coin linear commitment opening is not verified", "packed.rs",
     "        if !crate::ligero::verify_opening(",
     "        if false && !crate::ligero::verify_opening("),
]

def run_tests(filters=()):
    out = subprocess.run(CMD + (["--", *filters] if filters else []), capture_output=True, text=True)
    text = out.stdout + out.stderr
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", text, re.M)))
    passed = re.search(r"test result: \w+\. (\d+) passed; (\d+) failed", text)
    built = passed is not None
    return built, failed, (passed.group(0) if passed else text[-2000:])


def main():
    args = sys.argv[1:]
    filters = [args[i + 1] for i, a in enumerate(args) if a == "--filter"]
    wanted = {a for i, a in enumerate(args) if a != "--filter" and (i == 0 or args[i - 1] != "--filter")}
    built, failed, summary = run_tests(filters)
    print(f"baseline: {summary}", flush=True)
    if not built or failed:
        sys.exit("the unmutated suite does not pass")
    survivors = []
    print("\n| Mutant | What it breaks | Failing tests |\n|---|---|---|", flush=True)
    for ident, what, name, old, new in MUTANTS:
        if wanted and ident not in wanted:
            continue
        path = SRC + name
        source = open(path).read()
        if source.count(old) != 1:
            sys.exit(f"{ident}: the text to replace occurs {source.count(old)} times in {name}")
        open(path, "w").write(source.replace(old, new))
        try:
            built, failed, summary = run_tests(filters)
        finally:
            open(path, "w").write(source)
        if not built:
            result = "DOES NOT BUILD: " + summary.strip().splitlines()[-1]
        elif failed:
            short = [t.split("::")[-1] for t in failed]
            result = ", ".join(f"`{t}`" for t in short[:4]) + (f" and {len(short) - 4} more" if len(short) > 4 else "")
        else:
            result = "**none**"
            survivors.append(ident)
        print(f"| {ident} | {what} | {result} |", flush=True)
    print(f"\nsurvivors: {survivors if survivors else 'none'}", flush=True)


if __name__ == "__main__":
    main()
