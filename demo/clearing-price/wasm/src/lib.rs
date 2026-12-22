//! The browser's door to `function_release`: JSON in, JSON and one array of
//! posted values out. No protocol logic lives here.
use function_release::prep::Failure;
use function_release::{Adversary, Config, Deviation, Error, Faults, Field, Mode, Order, Stock, Trial};
use pqtr_core::{Slot, sha3_256};
use pqtr_sched::{Kind, Tag};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn log_error(s: &str);
}

#[wasm_bindgen(start)]
fn start() {
    std::panic::set_hook(Box::new(|p| log_error(&p.to_string())));
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Bad {
    TwoLimits,
    ExtraSupply,
    TwoFaced,
    Garbled,
}

#[derive(Deserialize, Clone)]
struct OrderIn {
    limit: usize,
    sell: bool,
    q: u32,
    bad: Option<Bad>,
}

#[derive(Deserialize)]
struct Input {
    /// 16 hex digits.
    seed: String,
    f: usize,
    levels: usize,
    /// 0 for unit orders, else quantities are 0..2^bits - 1.
    bits: usize,
    certificate: bool,
    fan: u32,
    delta: u64,
    orders: Vec<OrderIn>,
    #[serde(default)]
    wrong: Vec<usize>,
    #[serde(default)]
    silent: Vec<usize>,
    #[serde(default)]
    late: Vec<(usize, usize, u64)>,
    /// Validators that deal a bad share in preprocessing.
    #[serde(default)]
    cheats: Vec<usize>,
    watch: usize,
}

#[derive(Serialize)]
struct PostOut {
    round: usize,
    label: &'static str,
    index: usize,
    value: Option<u32>,
}

#[derive(Serialize)]
struct SealedOut {
    ticket: u32,
    bytes: usize,
    sha3: String,
    tail: String,
}

#[derive(Serialize)]
struct Offline {
    private: usize,
    broadcasts: usize,
    rounds: usize,
    path_bytes: usize,
}

#[derive(Serialize)]
struct Output {
    stopped: Option<String>,
    price: Option<usize>,
    certificate: Option<u32>,
    rejected: Vec<(usize, String)>,
    exposed: Vec<(usize, usize)>,
    faulty: Vec<usize>,
    absent: Vec<usize>,
    padded: Vec<Option<u32>>,
    pads: Vec<u32>,
    fills: Vec<Option<u32>>,
    posts: Vec<PostOut>,
    column: Vec<(usize, Vec<u32>)>,
    sealed: Vec<Option<SealedOut>>,
    comparisons: usize,
    products: usize,
    waited: u64,
    order_bytes: usize,
    cell_bytes: usize,
    acknowledgments: usize,
    signatures: usize,
    elements: usize,
    roots: usize,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One batch, stepped so the page can say where it is.
#[wasm_bindgen]
pub struct Batch {
    cfg: Config,
    seed: u64,
    orders: Vec<Order>,
    faults: Faults,
    cheats: Vec<usize>,
    watch: usize,
    stock: Option<Stock>,
    posted: Vec<i32>,
}

fn orders(input: &[OrderIn], levels: usize, bits: usize) -> Result<Vec<Order>, String> {
    input
        .iter()
        .map(|o| {
            if o.limit >= levels || o.q >= 1 << bits.max(1) || (bits == 0 && o.q != 1) {
                return Err("an order has a limit or a quantity out of range".to_string());
            }
            let mut x = Order::new(levels, bits, o.limit, o.sell, o.q);
            match o.bad {
                Some(Bad::TwoLimits) => x.w[(o.limit + levels / 2) % levels] = o.q,
                Some(Bad::ExtraSupply) => x.supply = o.q + 1,
                Some(Bad::TwoFaced) => x = x.two_faced(vec![2]),
                Some(Bad::Garbled) | None => (),
            }
            Ok(x)
        })
        .collect()
}

#[wasm_bindgen]
impl Batch {
    #[wasm_bindgen(constructor)]
    pub fn new(json: &str) -> Result<Batch, String> {
        let i: Input = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let seed = u64::from_str_radix(&i.seed, 16).map_err(|_| "the seed is 1 to 16 hex digits")?;
        let n = 3 * i.f + 1;
        let ids = i.wrong.iter().chain(&i.silent).chain(&i.cheats).chain(i.late.iter().map(|l| &l.0));
        if i.f == 0 || i.watch >= n || ids.into_iter().any(|&j| j >= n) || !i.levels.is_power_of_two() || i.levels < 4 {
            return Err("parameters out of range".into());
        }
        // The validators' keys follow from the tag, so the tag follows from
        // the seed: another seed, other keys.
        let h = sha3_256(&[b"pqtr/clearing-price-demo/slot", &seed.to_le_bytes()]);
        let word = |k: usize| u64::from_le_bytes(h[k..k + 8].try_into().unwrap());
        let tag = Tag::new(
            Kind::Clock,
            Slot { chain_id: 1, epoch: word(0) >> 1, round: word(8) >> 1, outcome: 0 },
        );
        let cfg = Config {
            tag,
            field: if i.bits == 0 { Field::new(8191, 3) } else { Field::new(524287, 2) },
            f: i.f,
            levels: i.levels,
            bits: i.bits,
            mode: if i.certificate { Mode::Bit } else { Mode::Value },
            tickets: (i.orders.len().max(2) - 1).ilog2() as u8 + 1,
            fan: i.fan,
            delta: i.delta,
        };
        if i.orders.is_empty() || !cfg.accepts(i.orders.len()) {
            return Err("the protocol does not accept these parameters".into());
        }
        let garbled = i.orders.iter().enumerate().filter(|(_, o)| o.bad == Some(Bad::Garbled));
        let faults = Faults {
            wrong: i.wrong,
            silent: i.silent,
            late: i.late,
            garbled: garbled.map(|(k, _)| (k, 1)).collect(),
        };
        Ok(Batch {
            cfg,
            seed,
            orders: orders(&i.orders, i.levels, i.bits)?,
            faults,
            cheats: i.cheats,
            watch: i.watch,
            stock: None,
            posted: vec![],
        })
    }
    /// Step 1: every validator's keys.
    pub fn commit(&self) {
        self.cfg.commit()
    }
    /// Step 2: preprocessing. Returns its traffic and its attempts.
    pub fn prepare(&mut self) -> Result<String, String> {
        let adv = Adversary { acts: self.cheats.iter().map(|&j| (j, Deviation::Deal)).collect() };
        let stock = self
            .cfg
            .prepare(self.orders.len(), self.seed, &adv)
            .ok_or("preprocessing stopped: too few validators left")?;
        let t = stock.traffic;
        let attempts: Vec<_> = stock
            .attempts
            .iter()
            .map(|a| {
                let why = match &a.failure {
                    None => "completed".to_string(),
                    Some(Failure::Missing(r)) => format!("missing post in round {r}"),
                    Some(Failure::Dispute(r)) => format!("failed check in round {r}"),
                    Some(Failure::Short) => "short stock by chance".to_string(),
                };
                (a.active.len(), why, a.blamed.clone())
            })
            .collect();
        let out = serde_json::json!({
            "traffic": Offline { private: t.private, broadcasts: t.broadcasts, rounds: t.rounds, path_bytes: t.path_bytes },
            "attempts": attempts,
            "absent": stock.absent,
        });
        self.stock = Some(stock);
        Ok(out.to_string())
    }
    /// Step 3: sealing, admission and the clearing.
    pub fn clear(&mut self) -> Result<String, String> {
        let stock = self.stock.take().ok_or("prepare first")?;
        let t = self
            .cfg
            .trial(&self.orders, self.seed, stock, &self.faults, self.watch)
            .map_err(|e| format!("{e:?}"))?;
        self.posted = flat(&t);
        Ok(self.output(&self.orders, &t))
    }
    /// Every posted value: validators within openings, -1 for no readable
    /// post.
    pub fn posted(&mut self) -> Vec<i32> {
        std::mem::take(&mut self.posted)
    }
    /// This book and another one of the same length with the same posts (see
    /// `Config::same_view`). Returns both outputs, or the word "none" if no
    /// private coins make the second book produce the first one's posts.
    pub fn same_view(&mut self, other: &str) -> Result<String, String> {
        let o: Vec<OrderIn> = serde_json::from_str(other).map_err(|e| e.to_string())?;
        let other = orders(&o, self.cfg.levels, self.cfg.bits)?;
        match self.cfg.same_view(&self.orders, &other, self.seed, self.watch) {
            Ok([a, b]) => {
                self.posted = flat(&a);
                self.posted.extend(flat(&b));
                Ok(format!("[{},{}]", self.output(&self.orders, &a), self.output(&other, &b)))
            }
            Err(Error::Forcing) => Ok("\"none\"".into()),
            Err(e) => Err(format!("{e:?}")),
        }
    }
}

fn flat(t: &Trial) -> Vec<i32> {
    t.public.posts.iter().flat_map(|p| p.sent.iter().map(|v| v.map_or(-1, |v| v as i32))).collect()
}

impl Batch {
    fn output(&self, orders: &[Order], t: &Trial) -> String {
        let (c, p) = (&self.cfg, &t.public);
        // The search can finish and the batch still stop at the fills.
        let price = (t.stopped.is_none()).then_some(p.price);
        let fills = orders
            .iter()
            .enumerate()
            .map(|(i, o)| {
                let z = p.padded.get(i).copied().flatten()?;
                Some(o.read(c.field, c.mode, price?, z, t.pads[i]))
            })
            .collect();
        let out = Output {
            stopped: t.stopped.map(|e| format!("{e:?}")),
            price,
            certificate: p.certificate,
            rejected: p.rejected.iter().map(|(i, e)| (*i, format!("{e:?}"))).collect(),
            exposed: p.exposed.iter().map(|&(i, m)| (i, m as usize)).collect(),
            faulty: p.faulty.iter().map(|&m| m as usize).collect(),
            absent: t.absent.iter().map(|&j| j + 1).collect(),
            padded: p.padded.clone(),
            pads: t.pads.clone(),
            fills,
            posts: p
                .posts
                .iter()
                .map(|p| PostOut { round: p.round, label: p.label, index: p.index, value: p.value })
                .collect(),
            column: t.column.clone(),
            sealed: t
                .sealed
                .iter()
                .map(|s| {
                    s.as_ref().map(|(ticket, b)| SealedOut {
                        ticket: *ticket,
                        bytes: b.len(),
                        sha3: hex(&sha3_256(&[b])),
                        tail: hex(&b[b.len() - 64..]),
                    })
                })
                .collect(),
            comparisons: p.comparisons,
            products: p.products,
            waited: t.online.waited,
            order_bytes: t.online.order_bytes,
            cell_bytes: t.online.cell_bytes,
            acknowledgments: t.online.acknowledgments,
            signatures: t.online.signatures,
            elements: t.online.elements,
            roots: t.online.roots,
        };
        serde_json::to_string(&out).unwrap()
    }
}
