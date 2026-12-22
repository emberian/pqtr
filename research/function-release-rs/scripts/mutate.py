#!/usr/bin/env python3
"""Mutation runs: undo one check or rule at a time and see which tests notice.

    python3 scripts/mutate.py [--check] [--only NAME[,NAME...]]

Run it in a copy of the repository (sources are edited in place and restored after each
mutation), from this crate's directory. --check only verifies that every mutation still
matches the sources in exactly one place. A mutation is killed when a named test fails; a
build error or a crash that names no test is ERROR, not a kill. Exit status 0 if every
mutation is killed or is expected to survive for the reason given.
"""
import argparse
import re
import subprocess
import sys

SCHED = "../../crates/pqtr-sched"
S = f"{SCHED}/src/"
# name, file, old, new, test filters; a sixth entry is the reason why it survives.
M = [
    # The products' check and the preprocessing.
    ("check: result ignored", "src/prep.rs", "if ext.mul(a, b) != c {", "if false {", "frel_products frel_check"),
    ("check: products not recorded", "src/prep.rs", "            self.tuples.push((x, y, lows[q].clone().unwrap()))", "            let _ = (x, y, &lows[q]);", "frel_products"),
    ("check: one weight for a whole chunk", "src/prep.rs", "        let claims = (0..chunks)", "        let weights = vec![weights[0].clone(); l];\n        let claims = (0..chunks)", "frel_check"),
    ("check: a point in K allowed", "src/prep.rs", "if !self.s.ext.in_base(&r) {", "if true {", "frel_check"),
    ("check: random tuple is zero", "src/prep.rs", "now.a.push((0..ext.d).map(|_| f.random()).collect());", "now.a.push((0..ext.d).map(|_| f.random().iter().map(|_| 0).collect()).collect());", "same_view"),
    ("check: last claim not tied to the total", "src/prep.rs", "                        Claim::Rest(now.c.clone())\n                    }\n                })\n                .collect();\n            now =", "                        Claim::Made { summed: true }\n                    }\n                })\n                .collect();\n            now =", "frel_products frel_check"),
    ("check: last level's claim not tied", "src/prep.rs", "                    Claim::Rest(now.c.clone())\n                }\n            })\n            .collect();\n        claims.push", "                    Claim::Made { summed: true }\n                }\n            })\n            .collect();\n        claims.push", "frel_products frel_check"),
    ("extraction: n - f rows whoever is active", "src/prep.rs", "for _ in 0..na - self.p.f {", "for _ in 0..self.p.n - self.p.f {", "view_without_a_late frel_products"),
    ("audit: singles' degree unchecked", "src/prep.rs", "&& c.low.checked(&word(2)).is_some()", "", "frel_pre"),
    ("audit: singles without a sacrifice", "src/prep.rs", "let mut v = body[base + s.lone + j];", "let mut v = 0;", "same_view"),
    ("audit: pairs without a sacrifice", "src/prep.rs", "let mut v = body[2 * (s.chunks + j) + o];", "let mut v = 0;", "same_view"),
    ("audit: constants not compared", "src/prep.rs", "(Some(a), Some(b)) if a == b)", "(Some(_), Some(_)))", "frel_pre"),
    ("prep: deals of any length", "src/prep.rs", "                    && m.item.body.len() == self.s.deal_len();", ";", "frel_pre"),
    ("prep: posts of any length", "src/prep.rs", "if committed.items[0].body.len() == len", "if true", "frel_pre"),
    ("prep: dealer root not replayed", "src/prep.rs", "if live.board.root(DEAL, me) != Some(root) {", "if false {", "frel_pre"),
    ("prep: posts not compared with the replay", "src/prep.rs", "if rec.posts[pi].as_ref() != Some(e) {", "if false {", "frel_pre frel_products"),
    ("prep: attempts share statement rounds", "src/prep.rs", "Board::new(self.pki, number << 16)", "Board::new(self.pki, 0)", "frel_pre",
     "each attempt has a board of its own in this simulation, so nothing meets; on one chain two statements for a round would convict an honest validator"),
    # Transcripts.
    ("net: values not checked", "src/net.rs", "m.item.body.iter().all(|&x| x < p)\n            &&", "", "frel_forged"),
    ("net: rebuilt root not compared", "src/net.rs", ".is_some_and(|o| o.0 == root)", ".is_some()", "frel_forged"),
    ("net: label not in the place", "src/net.rs", "                self.label.as_bytes(),\n", "", "frel_forged"),
    ("net: index not in the place", "src/net.rs", "                &self.index.to_le_bytes(),\n", "", "frel_forged"),
    ("net: slot not in the place", "src/net.rs", "index: self.slot,", "index: 0,", "frel_forged"),
    ("net: second statement forgotten", "src/net.rs", "self.evidence.push(*e)", "drop(e)", "frel_forged equivocation"),
    ("batch: post at any place", "src/lib.rs", "it.body.len() == 1\n", "true\n", "equivocation", "the simulation's senders post one value; the slot, label and index beside it are tested by the next one"),
    ("batch: slot not looked up", "src/lib.rs", "if placed\n", "if true\n", "equivocation"),
    ("batch: two posts at one place kept quiet", "src/lib.rs", "net.board.evidence.push(twice);", "drop(twice);", "equivocation"),
    ("batch: a lane that is released", "src/lib.rs", "self.tag.kind != Kind::Sealed", "false", "reject_bad"),
    # Answers to owners.
    ("answer: need not be signed", "src/mask.rs", "        on.roots.readable(", "        true || on.roots.readable(", "answers owners_decode"),
    ("answer: address without the contact", "src/mask.rs", "&self.header, contact]),\n            kind: 0", "&self.header]),\n            kind: 0", "answers"),
    ("answer: address without the ticket's header", "src/mask.rs", "&self.header, contact]),\n            kind: 0", "contact]),\n            kind: 0", "answers", "the contact already fixes the header: its leaves hold it. `to` is the ticket's index"),
    ("answer: hello not checked", "src/mask.rs", "if !self.on_record(j, contact, hello) {", "if false {", "answers"),
    ("answer: value outside the field read", "src/mask.rs", "values.iter().all(|&v| v < k.p) && ", "", "answers wrong_answers"),
    ("answer: spare bits ignored", "src/mask.rs", " && pack(&values, width(k)) == *plain)", ")", "answers"),
    ("evidence: ciphertext not compared", "src/mask.rs", "let right = ct.as_ref()[..] == s.hello.ciphertext[..]\n            && ", "let right = ", "wrong_answers"),
    ("evidence: hello not on record", "src/mask.rs", "self.on_record(j, on.contact, &s.hello)", "true", "wrong_answers"),
    ("evidence: answer not the validator's", "src/mask.rs", "            && self.is_from(on, j, &s.answer);", ";", "wrong_answers"),
    ("evidence: too few others", "src/mask.rs", "if e.others.len() != 2 * f + 1 || ", "if ", "wrong_answers"),
    ("evidence: one validator twice", "src/mask.rs", "!e.others.iter().all(|o| seen.insert(o.validator))", "false", "wrong_answers"),
    ("evidence: others on no polynomial", "src/mask.rs", "            code.checked(&column)?;\n", "", "wrong_answers"),
    ("evidence: convicts on the polynomial", "src/mask.rs", "off.then_some(j)", "Some(j)", "wrong_answers"),
    # Erasure.
    ("erasure: stock kept", "src/clear.rs", "        self.stock = None;\n", "", "nothing_of_a_batch"),
    ("erasure: freed blocks not wiped", "src/wipe.rs", "            std::ptr::write_bytes(ptr, 0, layout.size());\n", "", "nothing_of_a_batch"),
    ("erasure: shares of the openings kept", "src/lib.rs", "            if self.record {", "            if true {", "nothing_of_a_batch", "they are one share a value and validator, not the rows the test looks for; the driver keeps none"),
    ("keys kept after the decision", "src/world.rs", "let released = m.resolve_tickets(e, &d)?;\n", "let released = Some(m).filter(|_| e.ticket_bits(d.tag()).is_none());\n", "keys_are"),
    # The sealed lane, in pqtr-sched.
    ("sealed: ticket_release works", S + "master.rs", "        if tag.kind == Kind::Sealed {\n            return Err(Error::NotReleasable);\n        }\n", "", "sched sealed_lane"),
    ("sealed: release works", S + "master.rs", "matches!(tag.kind, Kind::Aggregate | Kind::Sealed)", "tag.kind == Kind::Aggregate", "sched sealed_lane"),
    ("sealed: the release rule releases", S + "master.rs", "            _ if tag.kind == Kind::Sealed => None,\n", "", "sched sealed_lane"),
    ("sealed: committed without tickets", S + "master.rs", "if tags.iter().any(|t| t.kind == Kind::Sealed) {", "if false {", "sched sealed_lane"),
    ("sealed: seed of a released kind", S + "master.rs", "        if ticket.tag.kind != Kind::Sealed {\n            return Err(Error::WrongSlot);\n        }\n", "", "sched sealed_lane"),
    ("sealed: seed for another space", S + "master.rs", "if ticket.bits != table.bits || !ticket.valid() {", "if false {", "sched sealed_lane"),
    ("sealed: another master's seed", S + "tickets.rs", "    if root != table.seed_tree.root() {\n        return Err(Error::WrongRoot);\n    }\n    Ok(seed)", "    let _ = root;\n    Ok(seed)", "sched sealed_lane"),
    ("sealed: founded without tickets", S + "lanes.rs", " || (resolution.kind == Kind::Sealed && book.is_none())", "", "sched sealed_lane"),
    ("sealed: two outcomes", S + "lanes.rs", "Kind::Clock | Kind::Aggregate | Kind::Sealed => self.outcomes == 1", "Kind::Clock | Kind::Aggregate => self.outcomes == 1", "sched sealed_lane"),
    ("sealed: evidence closes it", S + "lanes.rs", "!matches!(kind, Kind::Clock | Kind::Sealed) && ", "kind != Kind::Clock && ", "sched sealed_lane", "with one outcome, which is the lane's failure, `o < failure` refuses every evidence already"),
    ("sealed: evidence for a released kind", S + "tickets.rs", "        if self.key.ticket.tag.kind != Kind::Sealed {\n            return Err(Error::NotSealed);\n        }\n", "", "sched sealed_lane"),
    ("sealed: evidence with any seed", S + "tickets.rs", "if *kem::generate_key_pair(self.seed).pk() != self.key.key {", "if false {", "sched sealed_lane"),
    ("sealed: evidence with an uncommitted key", S + "tickets.rs", "        self.key.verify(c, self.key.ticket)?;\n        if *kem", "        let _ = c;\n        if *kem", "sched sealed_lane"),
]


def run(filters):
    if filters[0] == "sched":
        cmd = ["cargo", "test", "--release", "--manifest-path", f"{SCHED}/Cargo.toml", "--test", "tickets", "--", *filters[1:]]
    elif filters[0].startswith("nothing_of"):
        cmd = ["cargo", "test", "--release", "--locked", "--test", "erasure"]
    else:
        cmd = ["cargo", "test", "--release", "--locked", "--lib", "--", *filters]
    r = subprocess.run(cmd, capture_output=True, text=True)
    out = r.stdout + r.stderr
    return r.returncode, sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", out, re.M))), re.findall(r"test result: .*", out), out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--only")
    a = ap.parse_args()
    todo = [m for m in M if not a.only or m[0] in a.only.split(",")]
    bad = [f"{n}: {open(f).read().count(old)} places" for n, f, old, *_ in todo if open(f).read().count(old) != 1]
    if bad or a.check:
        print("\n".join(bad) or f"{len(todo)} mutations match")
        return bool(bad)
    wrong = 0
    for name, path, old, new, filters, *why in todo:
        text = open(path).read()
        try:
            open(path, "w").write(text.replace(old, new))
            rc, failed, results, out = run(filters.split())
        finally:
            open(path, "w").write(text)
        ran = results and any(" 0 passed; 0 failed" not in r for r in results)
        verdict = "killed" if failed else "survived" if rc == 0 and ran else "ERROR"
        ok = verdict == ("survived" if why else "killed")
        wrong += not ok
        print(f"{'ok ' if ok else 'BAD'} {verdict:8} {name}: {', '.join(failed) if failed else ' '.join(why)}", flush=True)
        if verdict == "ERROR":
            print("\n".join([l for l in out.splitlines() if l.startswith("error") or "-->" in l][:6] or out.splitlines()[-8:]), flush=True)
    print(f"{len(todo)} mutations, {wrong} not as expected")
    return wrong > 0


sys.exit(main())
