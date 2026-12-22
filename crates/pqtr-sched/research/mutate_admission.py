#!/usr/bin/env python3
"""Source-level mutation runs for ticket rows (src/rows.rs) and unlinkable admission
(src/mint.rs). The runner is mutate_tickets.py; this file is the list and the test targets.

Usage, in a private copy of the tree with a build directory of its own (see the runner):
    python3 crates/pqtr-sched/research/mutate_admission.py [--only NAME[,NAME...]] [--out FILE]
"""
import mutate_tickets as runner

runner.TEST = ["cargo", "test", "--release", "-p", "pqtr-sched", "--lib", "--test", "rows",
               "--test", "anon", "--no-fail-fast"]
runner.TARGETS = 3

# (name, file, old text, new text, what the mutation removes)
runner.MUTATIONS = [
    ("row-open-any-root", "rows.rs",
     "        if row_root(record, expected, &entries, &self.inner, &self.path)? != record.root {\n"
     "            return Err(Error::WrongRoot);\n        }\n",
     "        row_root(record, expected, &entries, &self.inner, &self.path)?;\n",
     "a row opening is checked against the pinned record"),
    ("row-entry-unbound-member", "rows.rs",
     "    keccak(&[b\"pqtr/v2/ticket-row-key\", &member.to_le_bytes(), key_hash])\n",
     "    let _ = member;\n    keccak(&[b\"pqtr/v2/ticket-row-key\", key_hash])\n",
     "a row entry names its member"),
    ("row-roster-any-member", "rows.rs",
     "            if record.members[usize::from(*p)] != c.member {\n"
     "                return Err(Error::WrongMember);\n            }\n",
     "",
     "a row roster takes each key with the registry record of the row's member"),
    ("row-roster-any-epoch", "rows.rs",
     "            if c.chain_id != slot.chain_id || c.epoch != slot.epoch {\n"
     "                return Err(Error::WrongSlot);\n            }\n",
     "            let _ = slot;\n",
     "a row roster takes registry records of the ticket's chain and epoch only"),
    ("row-open-unvalidated-key", "rows.rs",
     "        if self\n            .keys\n            .iter()\n"
     "            .any(|(_, key)| !kem::validate_public_key(&(*key).into()))\n"
     "        {\n            return Err(Error::InvalidKey);\n        }\n",
     "",
     "a key from a row is validated as an ML-KEM key"),
    ("column-unchecked", "rows.rs",
     "        for (c, column) in columns {\n            column.verify(c, tag, bits)?;\n        }\n",
     "",
     "the registry derives rows from columns it checked against the members' records"),
    ("column-any-order", "rows.rs",
     "            && self.members.windows(2).all(|p| p[0] < p[1])\n",
     "",
     "a row record's members are ascending and distinct"),
    ("row-fraud-same-hash", "rows.rs",
     "        if self.key_hash == self.entry.key_hash {\n            return Err(Error::NotFraud);\n        }\n",
     "",
     "a row is refuted only by a key hash that differs from its entry"),
    ("row-fraud-any-member", "rows.rs",
     "        if self.entry.verify(record)? != c.member {\n            return Err(Error::WrongMember);\n        }\n",
     "        self.entry.verify(record)?;\n",
     "a row entry is refuted only by the key path of the member it names"),
    ("row-fraud-any-entry", "rows.rs",
     "        if row_root(record, self.ticket, &[entry], &self.inner, &self.path)? != record.root {\n"
     "            return Err(Error::WrongRoot);\n        }\n",
     "        row_root(record, self.ticket, &[entry], &self.inner, &self.path)?;\n",
     "the refuted entry is in the record"),
    ("mint-unsorted", "mint.rs",
     "        let mut keys = mint.open(&hidden)?;\n        keys.sort_unstable();\n",
     "        let mut keys = mint.open(&hidden)?;\n",
     "the key list is in ascending order, not in the order of the purchases"),
    ("mint-keeps-duplicates", "mint.rs",
     "        keys.sort_unstable();\n        keys.dedup();\n",
     "        keys.sort_unstable();\n",
     "a commitment that opens twice is one key"),
    ("pad-identity", "mint.rs",
     "        let hidden: Hash = std::array::from_fn(|i| commitment[i] ^ coins[i]);\n"
     "        self.pads.insert(hidden, *coins);\n",
     "        let hidden: Hash = *commitment;\n        self.pads.insert(hidden, [0; 32]);\n"
     "        let _ = coins;\n",
     "a purchase posts its keys under a pad"),
    ("pad-reusable", "mint.rs",
     "            if let Some(pad) = self.pads.remove(&h) {\n",
     "            if let Some(pad) = self.pads.get(&h).copied() {\n",
     "a hidden value opens once"),
    ("mixer-keeps-key", "mint.rs",
     "        let Some(pair) = self.pair.take() else {\n",
     "        let Some(pair) = self.pair.as_ref() else {\n",
     "a mixer erases its key after one batch"),
    ("mixer-unsorted", "mint.rs",
     "            .collect();\n        out.sort_unstable();\n        out.dedup();\n        out\n",
     "            .collect();\n        out.dedup();\n        out\n",
     "a mixer hands on its batch sorted"),
    ("class-no-pad", "mint.rs",
     "        access.encrypt(ctx, &self.pad(payload)?)\n",
     "        self.pad(payload)?;\n        access.encrypt(ctx, payload)\n",
     "a cell's payload is padded to its class"),
    ("class-any-length", "mint.rs",
     "        if ciphertext.len() != self.sealed_len(access) {\n"
     "            return Err(Error::InvalidEncoding);\n        }\n        Ok(())\n",
     "        let _ = (ciphertext, access);\n        Ok(())\n",
     "a ciphertext of another length is not a cell of the class"),
    ("unpad-any-fill", "mint.rs",
     "        if len > rest.len() || rest[len..].iter().any(|&b| b != 0) {\n",
     "        if len > rest.len() {\n",
     "the fill of a padded payload is zero"),
    ("spend-any-holder", "mint.rs",
     "        if spend.tag != reservation.ticket.tag || spend.holder != reservation.holder {\n",
     "        if spend.tag != reservation.ticket.tag {\n",
     "a spend pays for the holder it names"),
    ("spend-any-tag", "mint.rs",
     "        if spend.tag != reservation.ticket.tag || spend.holder != reservation.holder {\n",
     "        if spend.holder != reservation.holder {\n",
     "a spend pays for the tag it names"),
    ("spend-twice", "mint.rs",
     "        let (at, spend) = self.posted.get(reference).ok_or(Error::Unfunded)?;\n"
     "        if self.spent[*at] {\n            return Err(Error::KeySpent);\n        }\n",
     "        let (at, spend) = self.posted.get(reference).ok_or(Error::Unfunded)?;\n",
     "a key with two posted spends pays for one"),
    ("post-spent-key", "mint.rs",
     "            .map_err(|_| Error::NotListed)?;\n"
     "        if self.spent[at] {\n            return Err(Error::KeySpent);\n        }\n",
     "            .map_err(|_| Error::NotListed)?;\n",
     "a spent key posts no further spend"),
    ("post-unlisted", "mint.rs",
     "            .binary_search(&listed)\n            .map_err(|_| Error::NotListed)?;\n",
     "            .binary_search(&listed)\n            .unwrap_or(0);\n",
     "a spend is signed by a key of the list"),
    ("post-any-list", "mint.rs",
     "        if spend.class != self.class || spend.epoch != self.epoch {\n"
     "            return Err(Error::NotListed);\n        }\n",
     "",
     "a spend names the list's class and epoch"),
    ("spend-digest-omits-holder", "mint.rs",
     "            &tag.encode(),\n            holder,\n        ])\n",
     "            &tag.encode(),\n        ])\n",
     "the listed key signs the holder it pays for"),
    ("spend-digest-omits-tag", "mint.rs",
     "            &tag.encode(),\n            holder,\n        ])\n",
     "            holder,\n        ])\n",
     "the listed key signs the tag it pays for"),
]

if __name__ == "__main__":
    runner.main()
