#!/usr/bin/env python3
"""Source-level mutation runs for linear release (src/linear.rs, route M). The runner is
mutate_tickets.py; this file is the list and the test targets.

Usage, in a private copy of the tree with a build directory of its own (see the runner):
    python3 crates/pqtr-sched/research/mutate_linear.py [--only NAME[,NAME...]] [--out FILE]
"""
import mutate_tickets as runner

runner.TEST = ["cargo", "test", "--release", "-p", "pqtr-sched", "--lib", "--test", "extensions",
               "--no-fail-fast", "linear"]
runner.TARGETS = 2

PAD = ("        .map(|(&s, &v)| add::<F32>(s, v))\n        .collect()\n}\n\n"
       "/// s = u − v, for any words u below p.\n"
       "fn unpadded(wire: &[u64], pad: &[u64]) -> Zeroizing<Vec<u64>> {\n"
       "    Zeroizing::new(\n        wire.iter()\n            .zip(pad)\n"
       "            .map(|(&u, &v)| sub::<F32>(u, v))\n")
KEYED = "            &[b\"pqtr/v2/linear-wrap\", ss, order, &(j as u32).to_le_bytes()],\n"
RULE = ("                if !seen.insert((j, ct)) {\n"
        "                    return Err(Error::RepeatedCiphertext);\n                }\n")

# (name, file, old text, new text, what the mutation removes)
runner.MUTATIONS = [
    ("pad-xor", "linear.rs",
     PAD,
     PAD.replace("add::<F32>(s, v)", "s ^ v").replace("sub::<F32>(u, v)", "u ^ v"),
     "the pad is added in the field (here: XORed into the share's bytes, as first built)"),
    ("unpad-adds", "linear.rs",
     "            .map(|(&u, &v)| sub::<F32>(u, v))\n",
     "            .map(|(&u, &v)| add::<F32>(u, v))\n",
     "a member subtracts the pad it was sealed with"),
    ("pad-reduced-not-rejected", "linear.rs",
     "        if v < F32::P && out.len() < count {\n            out.push(v);\n",
     "        if out.len() < count {\n            out.push(F32::reduce(v));\n",
     "pad, mask and coefficient words at or above p are skipped, not reduced"),
    ("pad-ignores-secret", "linear.rs",
     KEYED, KEYED.replace("ss, order", "&[0; 32], order"),
     "the pad is keyed by the member's KEM secret"),
    ("pad-ignores-order-digest", "linear.rs",
     KEYED, KEYED.replace("ss, order", "ss, &[0; 32]"),
     "the pad is keyed by the order digest"),
    ("pad-ignores-member", "linear.rs",
     KEYED, KEYED.replace("(j as u32)", "(0 * j as u32)"),
     "the pad is keyed by the member's position"),
    ("padded-word-unchecked", "linear.rs",
     "            if wraps.iter().any(|w| words(w.1).any(|v| v >= F32::P)) {\n"
     "                return Err(Error::InvalidEncoding);\n            }\n",
     "",
     "a padded share word at or above p is refused by the batch rule"),
    ("y-word-unchecked", "linear.rs",
     "            if words(y).any(|v| v >= F32::P) {\n"
     "                return Err(Error::InvalidEncoding);\n            }\n",
     "            let _ = y;\n",
     "a masked word at or above p is refused by the batch rule"),
    ("batch-digest-omits-padded-shares", "linear.rs",
     "            entry.extend(wraps.iter().map(|w| w.1));\n",
     "            entry.extend(wraps.iter().map(|w| &w.1[..0]));\n",
     "a release names the padded shares its member summed"),
    ("digest-omits-last-tick", "linear.rs",
     "vec![b\"pqtr/v2/linear-order\", head];\n",
     "vec![b\"pqtr/v2/linear-order\", &head[..head.len() - 4]];\n",
     "the order digest covers every tick of the masked vector"),
    ("digest-omits-ciphertexts", "linear.rs",
     "        parts.extend(cts);\n        sha3_256(&parts)\n",
     "        let _ = cts;\n        sha3_256(&parts)\n",
     "the order digest covers the KEM ciphertexts"),
    ("digest-skips-first-ciphertext", "linear.rs",
     "        parts.extend(cts);\n        sha3_256(&parts)\n",
     "        parts.extend(cts.skip(1));\n        sha3_256(&parts)\n",
     "the order digest covers every member's KEM ciphertext"),
    ("no-batch-rule", "linear.rs",
     RULE, "                seen.insert((j, ct));\n",
     "a batch with one KEM ciphertext twice for a member is refused"),
    ("batch-rule-first-member-only", "linear.rs",
     RULE, RULE.replace("if !seen", "if j == 0 && !seen"),
     "the batch rule holds for every member's ciphertexts"),
    ("no-puncture", "linear.rs",
     "        drop(pair);\n        self.puncture(tag);\n",
     "        drop(pair);\n",
     "a member's release is its only one for the tag"),
]

if __name__ == "__main__":
    runner.main()
