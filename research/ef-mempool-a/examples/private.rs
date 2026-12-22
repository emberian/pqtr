//! Encoded sizes and times of the private-delivery variant. Every member
//! really commits, takes its delivery and signs its holding; t members
//! check all N holdings and sign a response; the numbers are lengths of
//! encoded messages.
//! Run: cargo run --release --example private [-- N ...]
//! Without arguments N is 16, 128, 256 and 512. 2048 takes about t·N
//! signature checks, because each of the t members that answer checks
//! every holding itself.
use ef_mempool_a::chain::{Block, Chain, KeyPart, Seen, TicketTx, context};
use ef_mempool_a::private::{
    Action, Delivery, Etx, Holding, Keeper, Outcome, Panel, Warrant, check, depth, open, seal,
};
use ef_mempool_a::slot::{Committee, Member, View};
use pqtr_sched::OneTimeKey;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;
use zeroize::Zeroizing;

const BITS: u8 = 2;
const SLOT: u64 = 10;
const PTC: usize = 10;

fn ms(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1e3
}

fn main() {
    println!(
        "| N | t | public etx, 32 B payload | delivery | of it: header and signature | ML-KEM part | path | member state per ticket | holding, 64 tickets | response, 1 key | response, 64 keys | proved key | key in the block |"
    );
    println!("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    let mut sizes: Vec<usize> = std::env::args()
        .skip(1)
        .map(|a| a.parse().expect("a committee size"))
        .collect();
    if sizes.is_empty() {
        sizes = vec![16, 128, 256, 512];
    }
    let mut times = Vec::new();
    for n in sizes {
        let t = (2 * n).div_ceil(3);
        let members: Vec<Member> = (0..n as u32)
            .map(|id| Member::sealed(id, SLOT..SLOT + 1, BITS).unwrap())
            .collect();
        let committee = Committee::of(&members, BITS, t);
        let keys: Vec<[u8; 1184]> = members
            .iter()
            .map(|m| m.key(SLOT, 0).unwrap().key)
            .collect();
        let mut keepers: Vec<Keeper> = members
            .into_iter()
            .enumerate()
            .map(|(i, m)| Keeper::new(m, i))
            .collect();
        let panel = Panel { committee, hold: t };

        let spend = || OneTimeKey::from_seed(Zeroizing::new([5; 32]));
        let ticket = TicketTx {
            commitment: [1; 32],
            holder: spend().holder(),
            nonce: 1,
        };
        let mut chain = Chain::new();
        let b = chain
            .add(Block {
                slot: SLOT,
                parent: chain.genesis,
                proposer: 9,
                tickets: vec![ticket.clone()],
                seen: None,
                key: KeyPart::None,
            })
            .unwrap();
        let label = context(&b, 0, &ticket.id());

        // The post's key encapsulation: the threshold layer carries a
        // 32-byte key; the transaction travels ahead under that key.
        let at = Instant::now();
        let sealed = seal(&label, t, &keys, &[7; 32]).unwrap();
        let seal_ms = ms(at);
        let etx = Etx::new(b, 0, spend(), sealed.public).unwrap();
        let warrant = etx.warrant().unwrap();
        let deliveries: Vec<Delivery> = sealed
            .parts
            .into_iter()
            .map(|part| Delivery {
                warrant: warrant.clone(),
                part,
            })
            .collect();
        let at = Instant::now();
        for (k, d) in keepers.iter_mut().zip(&deliveries) {
            k.accept(&chain, &panel, d).unwrap();
        }
        let accept_ms = ms(at) / n as f64;
        let state = keepers[0].state();
        let holdings: Vec<Holding> = keepers
            .iter()
            .map(|k| k.holding(&chain, b).unwrap())
            .collect();
        let child = chain
            .add(Block {
                slot: SLOT + 1,
                parent: b,
                proposer: 9,
                tickets: vec![],
                seen: Some(Seen {
                    block: b,
                    bits: vec![true],
                }),
                key: KeyPart::None,
            })
            .unwrap();
        let confirmed: BTreeSet<_> = [child].into();
        let votes = vec![vec![true]; PTC];
        let cells = BTreeMap::new();
        let view = View {
            chain: &chain,
            head: child,
            confirmed: &confirmed,
            ptc_size: PTC,
            votes: &votes,
            cells: &cells,
        };
        let at = Instant::now();
        let holders = panel.holders(&b, 1, &holdings);
        let count_ms = ms(at);
        assert_eq!(holders, vec![n]);
        let mut responses = Vec::new();
        // t members answer.
        let at = Instant::now();
        for k in &mut keepers[..t] {
            match k.act(&view, &panel, &holdings, b).unwrap() {
                Action::Respond { response, .. } => responses.push(response),
                other => panic!("{other:?}"),
            }
        }
        let act_ms = ms(at) / t as f64;
        let response_len = responses[0].bytes();
        let at = Instant::now();
        let collected = panel.keys(&b, 0, &responses);
        let collect_ms = ms(at);
        let at = Instant::now();
        let opened = open(&etx.ciphertext, &label, t, n, &collected).unwrap();
        let open_ms = ms(at);
        assert_eq!(opened.plaintext, [7; 32]);
        let at = Instant::now();
        check(&etx.ciphertext, &label, t, n, &opened.key).unwrap();
        let check_ms = ms(at);
        assert_eq!(
            panel.settle(&chain, &etx, &Outcome::Key(opened.key)),
            Ok(Some(vec![7; 32]))
        );

        let delivery = deliveries[0].encode().len();
        let path = 32 * depth(n);
        assert_eq!(delivery, Warrant::LEN + 4 + 1088 + 32 + path);
        println!(
            "| {n} | {t} | {} | {delivery} | {} | {} | {path} | {state} | {} | {response_len} | {} | {} | 32 |",
            etx.ciphertext.len(),
            Warrant::LEN,
            4 + 1088 + 32,
            Holding::len(64),
            // 63 more keys and 7 more bytes of bitfield.
            response_len + 63 * 32 + 7,
            32 + path,
        );
        let line = format!(
            "N = {n}: seal {seal_ms:.1} ms (N encapsulations); a member takes one delivery in {accept_ms:.2} ms; \
             counting {n} signed holdings {count_ms:.0} ms; a member's answer, that count included, {act_ms:.0} ms; \
             checking {t} signed responses {collect_ms:.0} ms; \
             open with {t} keys {open_ms:.1} ms; check against K {check_ms:.2} ms"
        );
        eprintln!("{line}");
        times.push(line);
    }
    println!();
    for line in times {
        println!("{line}");
    }
}
