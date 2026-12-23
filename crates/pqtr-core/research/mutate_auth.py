"""Mutation run for src/auth.rs. Run from the crate directory.

Copies the crate into a scratch directory, plants every omission behind one
switch, builds the test binary once, and runs the `auth_` tests once per
omission with that omission switched on. The real sources are not touched.
Set CARGO_TARGET_DIR to keep the scratch build between runs.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

MANIFEST = '''[workspace]

[package]
name = "pqtr-core"
edition = "2024"
version = "0.0.0"
publish = false

[profile.test]
opt-level = 3
'''


def instrument(root):
    path = root / 'src' / 'auth.rs'
    code, tests = path.read_text().split('#[cfg(test)]')
    names = []

    def change(name, old, new, which=0, of=1):
        nonlocal code
        parts = code.split(old)
        assert len(parts) == of + 1, (name, len(parts) - 1)
        names.append(name)
        new = new.replace('@', f'omit({len(names)})')
        code = old.join(parts[:which + 1]) + new + old.join(parts[which + 1:])

    def disable(name, expr, which=0, of=1):
        change(name, expr, f'(!@ && ({expr}))', which, of)

    def waive(name, expr, which=0, of=1):
        change(name, expr, f'(@ || ({expr}))', which, of)

    # What a leaf, a group, a half and a statement bind.
    change('leaf: sender', '&sender.to_le_bytes(),', '&(if @ {0} else {sender}).to_le_bytes(),')
    change('leaf: salt', 'b"pqtr/auth/v1/leaf",\n        salt,',
           'b"pqtr/auth/v1/leaf",\n        if @ {&ZERO} else {salt},')
    change('leaf: body', '&address.bytes(),\n        body,', '&address.bytes(),\n        if @ {&[]} else {body},')
    for field, span in [('session);', '..32'), ('kind.to_le_bytes());', '32..36'),
                        ('to.to_le_bytes());', '36..40'), ('index.to_le_bytes());', '40..')]:
        line = f'out[{span}].copy_from_slice(&self.{field}'
        change('address: ' + field.split(')')[0].split('.')[0], line, 'if !@ { ' + line + ' }')
    change('salt: recipient', '&to.to_le_bytes()])', '&(if @ {0} else {to}).to_le_bytes()])')
    change('salt: seed', 'b"pqtr/auth/v1/salt/group", seed,', 'b"pqtr/auth/v1/salt/group", if @ {&ZERO} else {seed},')
    change('salt: position', 'group, &at.to_le_bytes()])', 'group, &(if @ {0} else {at}).to_le_bytes()])')
    change('group: recipient', 'b"pqtr/auth/v2/group",\n        &to.to_le_bytes(),',
           'b"pqtr/auth/v2/group",\n        &(if @ {0} else {to}).to_le_bytes(),')
    change('group: count', '&count.to_le_bytes(),\n        root,', '&(if @ {0} else {count}).to_le_bytes(),\n        root,', 0, 2)
    change('half: side', '&[private as u8],', '&[(!@ && private) as u8],')
    change('half: count', '&count.to_le_bytes(),\n        root,', '&(if @ {0} else {count}).to_le_bytes(),\n        root,')

    # The top tree: recipients ascend, and every bound a node names is hashed.
    waive('top: order', 'left.max < right.min')
    waive('top: left bounds', 'left.min <= left.max')
    waive('top: right bounds', 'right.min <= right.max')
    change('top: bounds hashed', '&left.max.to_le_bytes(),\n                &right.min.to_le_bytes(),',
           '&(if @ {0} else {left.max}).to_le_bytes(),\n                &(if @ {0} else {right.min}).to_le_bytes(),')
    disable('group branch: shape', 'self.siblings.len() != branch_len(self.count, self.index)')
    change('statement: validator', '&self.validator.to_le_bytes(),', '&(if @ {0} else {self.validator}).to_le_bytes(),')
    change('statement: round', '&self.round.to_le_bytes(),', '&(if @ {0} else {self.round}).to_le_bytes(),')
    change('statement: root', '&self.root,', 'if @ {&ZERO} else {&self.root},')
    change('statement: context', '&self.context,', 'if @ {&ZERO} else {&self.context},')

    # The form of an opening.
    disable('opening: salt form', 'private != self.salt.is_some()')
    disable('opening: group form', 'private != self.group.is_some()')
    disable('opening: empty half spelled out', 'self.other == Some(empty(!private))')
    disable('delivery: recipient', 'messages.iter().any(|m| m.0.to != to)')

    # The wire form.
    disable('decode: unknown flags', 'flags > 7')
    waive('decode: index inside the tree', 'index < count')
    change('decode: cursor moves on success only', '*input = b;\n        Some(Self {',
           '*input = b;\n        if @ { *input = &[]; }\n        Some(Self {')

    # Admission and reading.
    disable('admit: signature', '!signed.verify(key)')
    disable('admit: known statement',
            'known.is_some_and(|k| k.statement == signed.statement && !k.signature.is_empty())')
    disable('admit: a later signature is kept', 'known.signature.is_empty()', 0, 2)
    disable('admit: certificate record', 'known.signature.is_empty()', 1, 2)
    disable('admit checked: roster', '(signed.statement.validator as usize) >= self.keys.len()')
    change('admit: first root stands',
           'Some(known) => Admission::Conflict(Box::new(Evidence::double_root(known, &signed))),',
           'Some(known) => { let e = Box::new(Evidence::double_root(known, &signed));'
           ' if @ { self.rounds.insert(at, signed); } Admission::Conflict(e) }')
    disable('attested: roster', '(at.0 as usize) >= self.keys.len()')
    waive('attested: first root stands', 'signed.statement == statement')
    waive('readable: opening', 'opening.root(sender, address, body) == Some(s.statement.root)')
    disable('proof: signature on record', '!signed.signature.is_empty()')
    waive('proof: readable', 'self.readable(sender, round, address, body, opening)')
    change('register: one message per address', 'self.taken.insert(address).then(',
           '(self.taken.insert(address) || @).then(')

    # Evidence.
    waive('proof: opening', 'self.opening.root(self.sender(), &self.address, &self.body)\n'
          '            == Some(self.signed.statement.root)')
    waive('proof: signature', 'self.signed.verify(key)')
    waive('evidence: one validator', 'a.validator == b.validator')
    waive('double root: one round', 'a.round == b.round')
    waive('double root: two statements', 'a != b')
    waive('double message: one address', 'x.address == y.address')
    waive('double message: two bodies', 'x.body != y.body')
    for which, kind in enumerate(['double root', 'double message']):
        waive(kind + ': first signed', 'x.verify(key)', which, 2)
        waive(kind + ': second signed', 'y.verify(key)', which, 2)

    # Tags.
    change('tag: checked', 'self.tag(from, address, body).ct_eq(tag).into()',
           '@ || bool::from(self.tag(from, address, body).ct_eq(tag))')
    change('tag: key', '&*self.key,', 'if @ {&ZERO} else {&*self.key},')
    change('tag: direction', '&from.to_le_bytes(),', '&(if @ {0} else {from}).to_le_bytes(),')
    change('tag: address', '&address.bytes(),\n            body,',
           '&(if @ {[0; 44]} else {address.bytes()}),\n            body,')
    change('tag: body', 'address.bytes()}),\n            body,', 'address.bytes()}),\n            if @ {&[]} else {body},')

    code += '''
fn omit(i: usize) -> bool {
    static ID: std::sync::LazyLock<usize> =
        std::sync::LazyLock::new(|| std::env::var("MUTATION").unwrap().parse().unwrap());
    *ID == i
}

'''
    path.write_text(code + '#[cfg(test)]' + tests)
    return names


def run(root):
    shutil.copytree('src', root / 'src')
    shutil.copy('../../Cargo.lock', root)
    # The scratch crate is a workspace of its own: the lint table the crate takes from the
    # repository's workspace stays behind.
    deps = Path('Cargo.toml').read_text().split('[dependencies]')[1].replace('[lints]\nworkspace = true', '')
    (root / 'Cargo.toml').write_text(MANIFEST + '\n[dependencies]' + deps)
    names = instrument(root)
    build = subprocess.check_output(
        ['cargo', 'test', '--offline', '--lib', 'auth_', '--no-run', '--message-format=json'],
        cwd=root, text=True)
    binary, = [m['executable'] for m in map(json.loads, build.splitlines()) if m.get('executable')]

    def trial(i):
        r = subprocess.run([binary, 'auth_'], env=dict(os.environ, MUTATION=str(i)),
                           capture_output=True, text=True, timeout=300)
        failed = [line.split()[1] for line in r.stdout.splitlines()
                  if line.startswith('test ') and line.endswith('FAILED')]
        if r.returncode == 0 and ' 0 failed' in r.stdout:
            return []
        if r.returncode == 101 and failed:
            return failed
        raise RuntimeError((i, r.returncode, r.stdout, r.stderr))

    assert trial(0) == [], 'the unchanged tests fail'
    survivors = []
    for i, name in enumerate(names, 1):
        failed = trial(i)
        print(i, name, '|', ', '.join(t.split('::')[-1] for t in failed) or 'SURVIVED', flush=True)
        if not failed:
            survivors.append(name)
    print(len(names) - len(survivors), 'of', len(names), 'killed')
    if survivors:
        raise SystemExit(str(survivors))


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as scratch:
        run(Path(scratch))
