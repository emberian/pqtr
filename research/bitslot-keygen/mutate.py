"""Compile one instrumented scratch crate and exercise one omission per process.
Run from this directory. No edits to the real sources or Cargo configuration.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def instrument(root):
    cases = []

    def change(module, test, name, old, new):
        path = root / 'src' / (module + '.rs')
        source = path.read_text()
        assert source.count(old) == 1, (module, old, source.count(old))
        cases.append(('bitslot_' + test, name))
        path.write_text(source.replace(old, new.replace('@', f'crate::omit({len(cases)})')))

    def disable(module, test, name, expr):
        change(module, test, name, expr, f'(!@ && ({expr}))')

    disable('coin', 'refuses_early_coin', 'finality', 'coin.known_at <= finalized')
    disable('coin', 'coin_order', 'freshness', 'self.seen.contains(&coin.value)')
    change('proof', 'combined_proof', 'exclude nodes', 'r.0[1..].iter()', '@ || r.0[1..].iter()')
    for name, expr in [
        ('identity', '!ch.identity(&rho, &a)'),
        ('constant', 'poly[0] != dot_ext(&beta, &a)'),
        ('receiver', 'mismatch(b, h)'),
    ]:
        disable('dealing', 'dealings', name, expr)
    change('dealing', 'dealings', 'repair opening', 'read(self.p, kind, d, v, self.board, packet)',
           'read(self.p, kind, d, v, self.board, if @ { &deals[&d].packets[v] } else {packet})')
    disable('dealing', 'quorum', 'quorum', 'qualified.len() < p.n - p.f')
    disable('dealing', 'complaint_evidence', 'complaint signature', '!board.readable(Kind::Complaint, v, PUBLIC, msg)')
    change('dealing', 'complaint_evidence', 'complaint target', 'msg.body.strip_prefix(&(d as u16).to_le_bytes())',
           'msg.body.strip_prefix(&(d as u16).to_le_bytes()).or_else(|| if @ {msg.body.get(2..)} else {None})')
    for name, expr in [('bits', 'read(p, Kind::Bits, d, v, board, b)'),
                       ('quotient', 'read(p, Kind::Quotient, d, v, board, h)')]:
        change('dealing', 'complaint_evidence', name + ' evidence', expr,
               expr + '.or_else(|| @.then(|| Row{bits:vec![],aux:vec![]}))')
    change('dealing', 'dealings', 'complaint merits', 'mismatch(&b, &h)', '@ || mismatch(&b, &h)')

    change('wire', 'missing_round_signature', 'signature', '!vk.verify(', '!@ && !vk.verify(')
    change('wire', 'wire', 'session', 'CTX,\n            &self.session,', 'CTX, if @ { &[0;32] } else { &self.session },')
    change('wire', 'wire', 'round', '&[kind as u8],\n            &id(sender),\n            &count',
           '&[if @ {0} else {kind as u8}], &id(sender), &count')
    change('wire', 'wire', 'sender', '&id(sender), &count', '&id(if @ {0} else {sender}), &count')
    change('wire', 'wire', 'dealer', '&id(sender),\n            &id(to)', '&id(if @ {0} else {sender}), &id(to)')
    change('wire', 'wire', 'path', 'msg.path.verify(', '@ || msg.path.verify(')
    change('wire', 'wire', 'receiver', '&id(to),', '&id(if @ {0} else {to}),')
    change('wire', 'wire', 'count', '&count.to_le_bytes()', '&(if @ {0} else {count}).to_le_bytes()')
    disable('wire', 'wire', 'root replacement', 'self.roots.contains_key(&(kind, sender))')
    disable('wire', 'wire', 'packet length', 'packet.len() != size(p, kind, dealer, v)')
    disable('wire', 'wire', 'limbs', '!ring::decode_canonical(base, &mut bits)')
    disable('wire', 'wire', 'degree by format', 'bytes.len() != count * EXT_BYTES')
    change('wire', 'wire', 'extension encoding', 'K::decode(b.try_into().unwrap())',
           'K::decode(b.try_into().unwrap()).or_else(|| @.then_some(K::ZERO))')

    for name, expr in [
        ('open signature', '!authentic'),
        ('commit signature', '!board.readable(Kind::Commit, v, PUBLIC, commit)'),
        ('commitment', 'digest(b).as_slice() != commit.body'),
        ('opening length', 'b.len() != 32 + EXT_BYTES + r.len() * 3 / 2'),
        ('t encoding', '!ring::decode_canonical(&b[32 + EXT_BYTES..], &mut t)'),
        ('fingerprint', 'blind + dot_base_ext(&t, r) != expected'),
    ]:
        disable('opening', 'judgment', name, expr)
    change('opening', 'judgment', 'blind encoding', 'K::decode(b[32..32 + EXT_BYTES].try_into().unwrap())',
           'K::decode(b[32..32 + EXT_BYTES].try_into().unwrap()).or_else(|| @.then_some(K::ZERO))')
    disable('opening', 'projection_complaint', 'dealer tag', 'mismatch(row)')
    disable('opening', 'projection_complaint', 'tag complaint', 'evidence.as_ref().is_some_and(mismatch)')
    change('stripes','stripe_replay','stripe path','!board.readable(Kind::Slice, v, i, msg)','!@ && !board.readable(Kind::Slice, v, i, msg)')
    change('stripes','stripe_replay','claim','confirms(p, &values, dot_base_ext(&candidate, weights))',
           '(@ || confirms(p, &values, dot_base_ext(&candidate, weights)))')
    change('stripes','stripe_replay','surplus confirmations','&values[k..]', 'if @ { &[] } else {&values[k..]}')
    disable('stripes','stripe_replay','false claim attribution','msg.body != expected[start(p, i)..start(p, i + 1)]')
    disable('stripes','stripe_replay','false confirmation attribution','msg.body != encode(&[dot_base_ext(row, &self.weights)])')
    for name, expr in [
        ('threshold', 'points.len() < k'),
        ('degree', 'row != points[k + i - 1].1'),
        ('ek encoding', '!ring::decode_canonical(&ek[..1152], &mut e)'),
        ('S=8 bounds', 'small.iter().any(|x| (*x + F(4)).0 > 8)'),
    ]:
        disable('key', 'release_checks', name, expr)
    for name, expr in [
        ('index', 'v >= p.n'), ('distinct', '|| seen[v]'), ('width', 'self.shares[v].len() != 768'),
        ('sender', '!kem::validate_public_key(&pk)'),
    ]:
        if expr.startswith('||'):
            change('lib', 'release_checks', name, expr, '|| (!@ && seen[v])')
        else:
            disable('lib', 'release_checks', name, expr)
    with (root / 'src/lib.rs').open('a') as lib:
        lib.write("""
fn omit(i:usize) -> bool {
    static ID:std::sync::LazyLock<usize> = std::sync::LazyLock::new(||
        std::env::var("MUTATION").unwrap().parse().unwrap());
    *ID==i
}
""")
    return cases


def run(root):
    shutil.copytree('src', root / 'src')
    shutil.copy('Cargo.lock', root)
    (root / 'Cargo.toml').write_text(Path('Cargo.toml').read_text().replace('../../crates/', '../../../crates/'))
    cases = instrument(root)
    build = subprocess.check_output(['cargo', 'test', '--release', '--locked', '--lib',
                                     'bitslot_', '--no-run', '--message-format=json'], cwd=root, text=True)
    binary, = [m['executable'] for m in map(json.loads, build.splitlines()) if m.get('executable')]

    def trial(test, i):
        r = subprocess.run([binary, test], env=dict(os.environ, MUTATION=str(i)),
                           capture_output=True, text=True, timeout=90)
        if r.returncode == 0 and '1 passed; 0 failed' in r.stdout:
            return False
        if r.returncode == 101 and '0 passed; 1 failed' in r.stdout:
            return True
        raise RuntimeError((test, r.returncode, r.stdout, r.stderr))

    for test in sorted(set(test for test, _ in cases)):
        assert not trial(test, 0), test
    survivors = []
    for i, (test, name) in enumerate(cases, 1):
        killed = trial(test, i)
        print(i, test, name, 'killed' if killed else 'SURVIVED', flush=True)
        if not killed:
            survivors.append(name)
    print(len(cases)-len(survivors), 'of', len(cases), 'killed')
    if survivors:
        raise SystemExit(str(survivors))


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir='.') as scratch:
        run(Path(scratch))
