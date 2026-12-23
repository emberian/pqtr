#!/usr/bin/env python3
"""Mutation runs: undo one check or rule at a time and see which tests notice.

    python3 scripts/mutate.py [--check] [--only NAME[,NAME...]] [--prefix WORD[,WORD...]]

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

# name, file, old, new, test filters; a sixth entry is the reason why it survives.
M = [
    # The products' check and the preprocessing.
    ("check: result ignored", "src/prep.rs", "if ext.mul(a, b) != c {", "if false {", "frel_products frel_check_w"),
    ("check: products not recorded", "src/prep.rs", "            self.tuples.push((x, y, lows[q].clone().unwrap()))", "            let _ = (x, y, &lows[q]);", "frel_products"),
    ("check: one weight for a whole chunk", "src/prep.rs", "        let claims = (0..chunks)", "        let weights = vec![weights[0].clone(); l];\n        let claims = (0..chunks)", "frel_check_w"),
    ("check: a point in K allowed", "src/prep.rs", "if !self.s.ext.in_base(&r) {", "if true {", "frel_check_w"),
    ("check: random tuple is zero", "src/prep.rs", "now.a.push((0..ext.d).map(|_| f.random()).collect());", "now.a.push((0..ext.d).map(|_| f.random().iter().map(|_| 0).collect()).collect());", "same_view"),
    ("check: last claim not tied to the total", "src/prep.rs", "                        Claim::Rest(now.c.clone())\n                    }\n                })\n                .collect();\n            now =", "                        Claim::Made { summed: true }\n                    }\n                })\n                .collect();\n            now =", "frel_products frel_check_w"),
    ("check: last level's claim not tied", "src/prep.rs", "                    Claim::Rest(now.c.clone())\n                }\n            })\n            .collect();\n        claims.push", "                    Claim::Made { summed: true }\n                }\n            })\n            .collect();\n        claims.push", "frel_products frel_check_w"),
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
    ("prep: a dealer's posts read one by one", "src/prep.rs", "None if read => commits[di] = Some(m.item.body),", "None => commits[di] = Some(m.item.body),", "frel_pre"),
    ("net: any posts of the round will do", "src/net.rs", ".eq(places.iter().copied())", ".count() > 0", "frel_two_posts"),
    ("prep: constant spares", "src/prep.rs", "        let draws = wanted + spares(wanted, 1.0 / k.p as f64, bound);", "        let draws = wanted + 32;", "frel_spares"),
    ("prep: a shortage blames nobody", "src/prep.rs", "(Err(Failure::Short), blamed, pairs)", "(Err(Failure::Short), BTreeSet::from_iter(blamed.into_iter().filter(|_| false)), pairs)", "frel_a_shortage"),
    ("prep: too few tables accepted", "src/prep.rs", "if stock.tables.len() < self.p.comparisons", "if stock.tables.len() < 0", "frel_a_shortage"),
    ("relay: key not compared with the seed", "src/prep.rs", "if net::relay_key(&seeds[i]).pk() != key.as_slice() {", "if false {", "frel_relayed"),
    ("relay: element outside the field accepted", "src/net.rs", "&& body.iter().all(|&x| x < p)", "", "frel_relayed"),
    ("relay: keystream without the place", "src/net.rs", "ss, at], &mut stream", "ss], &mut stream", "frel_relayed"),
    ("relay: deal in the clear", "src/prep.rs", "        if c.relayed(me, to) {", "        if false {", "frel_relayed frel_pre"),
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
    # The fills, computed inside (clear.rs `clamp`), and the certificate.
    ("clamp: block signs opened", "src/turning.rs", "        .into_iter();\n        let mut out = vec![];", "        .into_iter();\n        let leak: Vec<Row> = u.clone().collect();\n        self.open_all(leak.into_iter().map(|x| open(\"leak\", 0, x)).collect())?;\n        let mut out = vec![];", "view_around_a_victim view_depends_only_on_the_price"),
    ("clamp: last block never marked", "src/turning.rs", "                    None => us[j].clone(),", "                    None => self.constant(0),", "matches_reference blocks_match"),
    ("clamp: signs inside the marked block ignored", "src/clear.rs", "reqs.push((\"clip\", reqs.len(), t.v[q - 1].clone(), t.picked[o].clone()))", "reqs.push((\"clip\", reqs.len(), self.constant(1), t.picked[o].clone()))", "matches_reference blocks_match sandwich"),
    ("clamp: blocks before the marked one dropped", "src/clear.rs", "reqs.push((\"keep\", reqs.len(), t.u[j + 1].clone(), r[o].clone()))", "reqs.push((\"keep\", reqs.len(), self.constant(0), r[o].clone()))", "matches_reference blocks_match"),
    ("clamp: first place of the marked block dropped", "src/clear.rs", "                    t.picked[o].clone()\n                };", "                    self.constant(0)\n                };", "matches_reference blocks_match"),
    ("clamp: one comparison short in the stock", "src/lib.rs", "            self.count + self.size - 1\n", "            self.count + self.size - 2\n", "checked_stock"),
    ("certificate: not compared", "src/clear.rs", "            if cert.iter().any(|&v| v != 0) {", "            if false {", "crooked_preprocessing"),
    # Coupled books (goods.rs).
    ("coupled: units left unsold assumed sold", "src/clear.rs", "                    unsold: true,", "                    unsold: false,", "coupled_books_match"),
    ("coupled: the raise not clamped", "src/goods.rs", ".map(|(g, (s, x))| (\"raise\", g, s, x))", ".map(|(g, (_, x))| (\"raise\", g, self.constant(1), x))", "coupled_books_match"),
    ("coupled: a counterfactual price opened", "src/goods.rs", "        let (low, high) = counts.split_at(c.goods);\n", "        let (low, high) = counts.split_at(c.goods);\n        self.open_all(low.iter().map(|x| open(\"leak\", 0, x.clone())).collect())?;\n", "coupled_view"),
    ("coupled: book index unchecked", "src/clear.rs", "            || orders.iter().any(|o| o.good >= goods)\n", "\n", "coupled_parameters"),
    ("coupled: one digit not required", "src/lib.rs", "                    || self.shape().digits().len() != 1\n", "", "coupled_parameters"),
    ("coupled: stock for the kindest split", "src/goods.rs", ".map(|m| row[n - m] + f(Clamp::of(2 * m + 1)))\n                        .max()", ".map(|m| row[n - m] + f(Clamp::of(2 * m + 1)))\n                        .min()", "coupled_books_with_the_checked_stock"),
    ("coupled: signs not checked", "src/goods.rs", "            if signs[above..].iter().any(|&b| b != 0) {", "            if false {", "coupled_prices_add_up", "a guard: no crooked level vector tried made the hidden counts non-monotone in y (coupled_prices_add_up_under_crooked_preprocessing)"),
    ("coupled: price off the grid kept", "src/goods.rs", "        if prices.iter().any(|&p| p as usize >= t) {", "        if false {", "coupled_prices_add_up", "a guard: the prices telescope to the set's price, below T, whatever the counts"),
    # Erasure.
    ("erasure: stock kept", "src/clear.rs", "        self.stock = None;\n", "", "the_stock_goes"),
    ("erasure: freed blocks not wiped", "src/wipe.rs", "            std::ptr::write_bytes(ptr, 0, layout.size());\n", "", "nothing_of_a_batch"),
    ("erasure: shares of the openings kept", "src/lib.rs", "            if self.record {", "            if true {", "nothing_of_a_batch", "they are one share a value and validator, not the rows the test looks for; the driver keeps none"),
    ("keys kept after the decision", "src/world.rs", "let released = m.resolve_tickets(e, &d)?;\n", "let released = Some(m).filter(|_| e.ticket_bits(d.tag()).is_none());\n", "keys_are"),
]


def run(filters):
    if filters[0].startswith("nothing_of"):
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
    ap.add_argument("--prefix", help="entries whose name starts with one of these")
    a = ap.parse_args()
    todo = [m for m in M if not a.only or m[0] in a.only.split(",")]
    todo = [m for m in todo if not a.prefix or any(m[0].startswith(w) for w in a.prefix.split(","))]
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
