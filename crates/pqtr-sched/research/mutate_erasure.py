#!/usr/bin/env python3
"""Source-level mutation runs for erasure in the puncturable master (src/master.rs,
Master::puncture_prefix). The runner is mutate_tickets.py; this file is the list and the test
target, tests/erasure.rs, whose allocator searches every freed block for the node values the
master held before a puncture.

Usage, in a private copy of the tree with a build directory of its own (see the runner):
    python3 crates/pqtr-sched/research/mutate_erasure.py [--only NAME[,NAME...]] [--out FILE]
"""
import mutate_tickets as runner

runner.TEST = ["cargo", "test", "--release", "-p", "pqtr-sched", "--test", "erasure", "--no-fail-fast"]
runner.TARGETS = 1

LOOP = "        for node in self.nodes.iter() {\n            if ancestor(node) {\n"
ROOM = "        let mut out = Vec::with_capacity(self.nodes.len() + ancestors * bits);\n"

# (name, file, old text, new text, what the mutation removes)
runner.MUTATIONS = [
    ("puncture-takes-nodes-out", "master.rs",
     LOOP,
     "        for node in self.nodes.drain(..) {\n            if ancestor(&node) {\n",
     "stored nodes are wiped where they lie (here: moved out of the list first, as first built)"),
    ("new-state-grows", "master.rs",
     ROOM, "        let _ = ancestors;\n        let mut out = Vec::new();\n",
     "the new node list never reallocates"),
    ("no-room-for-the-siblings", "master.rs",
     ROOM, "        let _ = ancestors;\n        let mut out = Vec::with_capacity(self.nodes.len());\n",
     "the new node list has room for the siblings an ancestor leaves"),
]

if __name__ == "__main__":
    runner.main()
