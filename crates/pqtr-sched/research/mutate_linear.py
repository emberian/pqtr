#!/usr/bin/env python3
"""Source-level mutation runs for linear release (src/linear.rs, route M; the aggregate lane in
src/lanes.rs; the aggregate leaf in src/master.rs). The runner is mutate_tickets.py; this file
is the list and the test targets.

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
SUBMIT = ("        if l.admitted.is_some() || height >= l.resolution.deadline {\n"
          "            return Err(Error::WrongLane);\n        }\n"
          "        let batch = policy.batch(ctx, orders)?;\n")
MSG = "        sha3_256(&[b\"pqtr/v2/linear-sum\", batch, &words])\n"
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
     "        self.puncture(tag);\n        Ok(SumRelease {\n",
     "        Ok(SumRelease {\n",
     "a member's release is its only one for the tag"),
    # One batch per tag, fixed by the lane (2026-12-22).
    ("release-any-batch", "linear.rs",
     "        if decision.batch() != Some(batch) {\n            return Err(Error::WrongBatch);\n        }\n",
     "",
     "a member sums only the batch its lane's decision carries"),
    ("release-on-another-lanes-decision", "linear.rs",
     "        if decision.tag() != tag {\n            return Err(Error::WrongSlot);\n        }\n",
     "",
     "the decision is the one of the policy's own tag"),
    ("decision-without-batch", "lanes.rs",
     "            batch: l.batch,\n        })\n",
     "            batch: None,\n        })\n",
     "a decision of an aggregate lane carries the batch its block fixed"),
    ("second-batch-fixed", "lanes.rs",
     SUBMIT,
     SUBMIT.replace("l.admitted.is_some() || ", ""),
     "an aggregate lane fixes at most one batch"),
    ("batch-fixed-at-the-deadline", "lanes.rs",
     SUBMIT,
     SUBMIT.replace(" || height >= l.resolution.deadline", ""),
     "no batch is fixed at or after the lane's deadline"),
    ("batch-fixed-at-a-committed-height", "lanes.rs",
     "        self.open(height)?;\n        let key = self.aggregate(policy)?;\n",
     "        let key = self.aggregate(policy)?;\n",
     "no batch is fixed in a block at a committed height"),
    ("batch-of-another-policy", "lanes.rs",
     "        if l.resolution.verifier != policy.id() {\n            return Err(Error::WrongPolicy);\n        }\n",
     "        let _ = l;\n",
     "a lane's batch is a batch of the policy it was founded for"),
    ("aggregate-lane-with-two-outcomes", "lanes.rs",
     "            Kind::Clock | Kind::Aggregate | Kind::Sealed => self.outcomes == 1,\n",
     "            Kind::Clock | Kind::Sealed => self.outcomes == 1,\n            Kind::Aggregate => self.outcomes >= 1,\n",
     "an aggregate lane has one outcome, which no evidence admits"),
    # Signed sum releases and their evidence.
    ("aggregate-leaf-holds-a-seed-hash", "master.rs",
     "                Kind::Aggregate => sum_key_from(&values[BITS], member, t).holder(),\n",
     "                Kind::Aggregate => keccak(&[seed.as_ref()]),\n",
     "an aggregate leaf commits the release key and no hash of the seed"),
    ("release-key-unchecked", "master.rs",
     "        if signer.holder() != *holder {\n            return Err(Error::WrongRoot);\n        }\n",
     "        let _ = holder;\n",
     "a master of another schedule is refused before it signs"),
    ("sum-unverified", "linear.rs",
     "        if !s.signature.verify(&self.signers[j], &msg) {\n            return Err(Error::BadSignature);\n        }\n",
     "        let _ = msg;\n",
     "a sum release is checked against its member's release key"),
    ("signature-omits-batch", "linear.rs",
     MSG, MSG.replace("batch, &words", "&[0; 32], &words"),
     "the signature covers the batch digest"),
    ("signature-omits-sum", "linear.rs",
     MSG, MSG.replace("batch, &words", "batch, &words[..0]"),
     "the signature covers the sum"),
    ("signature-omits-last-tick", "linear.rs",
     MSG, MSG.replace("batch, &words", "batch, &words[..words.len() - 4]"),
     "the signature covers every tick of the sum"),
    ("equivocation-of-equal-releases", "linear.rs",
     "        if a.member != b.member || (a.batch == b.batch && a.sum == b.sum) {\n",
     "        if a.member != b.member {\n",
     "two copies of one release are no equivocation"),
    ("equivocation-across-members", "linear.rs",
     "        if a.member != b.member || (a.batch == b.batch && a.sum == b.sum) {\n",
     "        if a.batch == b.batch && a.sum == b.sum {\n",
     "an equivocation is two releases of one member"),
    ("equivocation-first-unverified", "linear.rs",
     "        self.verify_sum(a)?;\n        self.verify_sum(b)?;\n",
     "        self.verify_sum(b)?;\n",
     "both releases of an equivocation are signed"),
    ("equivocation-second-unverified", "linear.rs",
     "        self.verify_sum(a)?;\n        self.verify_sum(b)?;\n",
     "        self.verify_sum(a)?;\n",
     "both releases of an equivocation are signed"),
    ("wrong-batch-convicts-the-decided-batch", "lanes.rs",
     "        if d.batch == Some(release.batch) {\n            return Err(Error::NotEquivocation);\n        }\n",
     "",
     "a release for the decided batch is no evidence"),
    ("wrong-batch-unverified", "lanes.rs",
     "        policy.verify_sum(release)?;\n        if d.batch == Some(release.batch) {\n",
     "        if d.batch == Some(release.batch) {\n",
     "wrong-batch evidence is a signed release"),
    ("combine-takes-a-release-of-another-batch", "linear.rs",
     "            if s.batch != batch {\n                return Err(Error::WrongPolicy);\n            }\n",
     "",
     "sums combine only with the batch they were released for"),
]

if __name__ == "__main__":
    runner.main()
