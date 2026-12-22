"use strict";
// The page around the protocol. The protocol itself is in engine.js, compiled
// from Rust. Code here builds the input, runs the engine in a worker, draws
// what comes back, and recomputes the price and fills from the open book so
// that the two can be compared.

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
const int = (x) => x.toLocaleString("en-US");
const kB = (b) => (b / 1000).toLocaleString("en-US", { minimumFractionDigits: 1, maximumFractionDigits: 1 }) + " kB";
const size = (b) => (b >= 1e6 ? (b / 1e6).toLocaleString("en-US", { maximumFractionDigits: 2 }) + " MB" : b >= 1000 ? kB(b) : int(b) + " B");
const units = (q) => int(q) + (q === 1 ? " unit" : " units");
const plural = (n, w) => int(n) + " " + w + (n === 1 ? "" : "s");
const secs = (ms) => (ms < 1000 ? Math.round(ms) + " ms" : (ms / 1000).toFixed(1) + " s");
const members = (xs) => (xs.length ? xs.map((j) => "V" + j).join(", ") : "none");

const SIG = 3309; // ML-DSA-65 signature
const ROOT = 76; // the signed statement: validator, round, root, context
const DIGIT = 4; // bits of a price digit, as in wasm/src/lib.rs
const REASONS = {
  Invalid: "its bytes are not an order",
  Blank: "its owner could not learn its mask and posted nothing",
};
const STOPS = {
  Undecodable: "An opening had fewer than 2f + 1 posts that agree, so the batch stopped.",
  Certificate: "The certificate did not open to zero, so the batch stopped.",
  Sign: "The search opened signs that no price explains, so the batch stopped.",
  Admission: "The chain refused a reservation or an order.",
  Offline: "The preprocessed material ran out.",
};

// ---- Books ----

let book = [];

function generator(seed) {
  // splitmix32: only for making example books.
  let s = seed >>> 0;
  return (n) => {
    s = (s + 0x9e3779b9) >>> 0;
    let z = s;
    z = Math.imul(z ^ (z >>> 16), 0x21f0aaad);
    z = Math.imul(z ^ (z >>> 15), 0x735a2d97);
    return Math.floor((((z ^ (z >>> 15)) >>> 0) / 4294967296) * n);
  };
}
const maxQ = () => ($("mode").value === "blocks" ? (1 << +$("maxq").value) - 1 : 1);
const levels = () => +$("levels").value;
const randomOrder = (r) => ({ limit: r(levels()), sell: r(2) === 1, q: 1 + r(maxQ()), malformed: false });
function randomBook() {
  const r = generator(+$("bookseed").value);
  book = Array.from({ length: clampCount() }, () => randomOrder(r));
}
function clampCount() {
  const c = Math.min(256, Math.max(1, Math.floor(+$("count").value) || 1));
  $("count").value = c;
  return c;
}

/// The least price at which units bid above it are no more than units
/// offered, then fills in ticket order. `skip` holds rejected orders.
function reference(b, skip = new Set(), n = levels()) {
  const live = b.map((o, i) => (skip.has(i) ? null : o));
  const at = new Array(n + 1).fill(0);
  let supply = 0;
  for (const o of live) if (o) { at[o.limit] += o.q; if (o.sell) supply += o.q; }
  let above = at.reduce((a, x) => a + x, 0);
  let price = 0;
  for (; ; price++) { above -= at[price]; if (above <= supply) break; }
  let left = supply - above;
  let volume = 0;
  const fills = live.map((o) => {
    if (!o) return null;
    let f = o.limit > price ? o.q : 0;
    if (o.limit === price) { f = Math.min(left, o.q); left -= f; }
    if (!o.sell) volume += f;
    return f;
  });
  return { price, fills, volume };
}
/// A fill in the trader's terms. A seller's fill counts the units it keeps.
const outcome = (o, f) =>
  f === null || f === undefined ? "rejected"
    : o.sell ? (f === o.q ? "sells nothing" : "sells " + units(o.q - f))
      : f === 0 ? "buys nothing" : "buys " + units(f);

/// Walk from `b` to another random book. `same`: with the same price.
function neighbour(b, same) {
  const r = generator(crypto.getRandomValues(new Uint32Array(1))[0]);
  const want = reference(b).price;
  let cur = b.map((o) => ({ ...o, malformed: false }));
  const start = JSON.stringify(cur);
  let found = null;
  for (let k = 0; k < 60 * b.length + 400; k++) {
    const next = cur.slice();
    next[r(b.length)] = randomOrder(r);
    const equal = reference(next).price === want;
    if (!same) { cur = next; if (!equal) found = next; } else if (equal) { cur = next; if (JSON.stringify(cur) !== start) found = cur; }
  }
  return found;
}

function drawEditor() {
  $("editor").classList.toggle("units", maxQ() === 1);
  $("editor").tBodies[0].innerHTML = book.map((o, i) => `<tr data-i="${i}"><td>${i + 1}</td>
    <td><select data-k="sell" aria-label="Side of order ${i + 1}"><option value="">buy</option><option value="1"${o.sell ? " selected" : ""}>sell</option></select></td>
    <td><input data-k="limit" type="number" min="0" max="${levels() - 1}" value="${o.limit}" aria-label="Limit of order ${i + 1}"></td>
    <td><input data-k="q" type="number" min="1" max="${maxQ()}" value="${o.q}" aria-label="Units of order ${i + 1}"></td>
    <td><input data-k="malformed" type="checkbox"${o.malformed ? " checked" : ""} aria-label="Order ${i + 1} is posted with one byte too many"></td>
    <td><button type="button" data-del aria-label="Remove order ${i + 1}">×</button></td></tr>`).join("");
  $("count").value = book.length;
}

// ---- Settings ----

function faults() {
  const f = ($("n").value - 1) / 3;
  const count = (id) => Math.max(0, Math.floor(+$(id).value) || 0);
  let next = 3 * f; // the last validators are the faulty ones
  const take = (k) => Array.from({ length: k }, () => next--);
  const blocks = Math.max(1, count("blocks"));
  const cheats = take(count("cheats")), wrong = take(count("wrong")), silent = take(count("silent"));
  const slow = take(count("late"));
  const late = slow.flatMap((j) => Array.from({ length: 60 }, (_, r) => [j, r + 1, blocks]));
  return { f, slow, used: cheats.length + wrong.length + silent.length, cheats, wrong, silent, late };
}
function settings() {
  const { f, cheats, wrong, silent, late } = faults();
  const mode = $("mode").value;
  return {
    seed: $("seed").value, f, levels: levels(), bits: mode === "blocks" ? +$("maxq").value : 0,
    certificate: mode === "certificate", fan: +$("fan").value,
    orders: book.map((o) => ({ ...o })), cheats, wrong, silent, late, watch: 0,
  };
}
const HINTS = {
  clamp: "One unit per order. An owner whose limit is the price also learns how many units were left at its turn.",
  certificate: "One unit per order. Each owner learns its fill and nothing else. The validators open a zero that certifies the fills.",
  blocks: "Orders for several units, which may be filled in part. An owner whose limit is the price also learns how many units were left at its turn.",
};
function refresh() {
  $("mode-hint").textContent = HINTS[$("mode").value];
  $("maxq").disabled = $("mode").value !== "blocks";
  const { f, used } = faults();
  const h = $("budget");
  h.classList.toggle("warn", used > f);
  h.textContent = used > f + 1
    ? `${used} faulty validators. Use at most f + 1 = ${f + 1}.`
    : used > f ? `${used} faulty validators, more than the f = ${f} the protocol tolerates. The batch is likely to stop.`
      : `${used} of at most f = ${f} faulty validators. A late one is honest and does not count.`;
  if (last && !worker) $("status").textContent = "The settings have changed since the last run.";
}

// ---- The engine ----

let module, worker = null, last = null;

function workerMain() {
  self.onmessage = async ({ data: { module, input, other } }) => {
    try {
      await wasm_bindgen({ module_or_path: module });
      const times = {};
      const timed = (name, f) => { postMessage({ step: name }); const t = performance.now(); const r = f(); times[name] = performance.now() - t; return r; };
      const batch = new wasm_bindgen.Batch(JSON.stringify(input));
      timed("keys", () => batch.commit());
      let prep = null, out;
      if (other) out = JSON.parse(timed("pair", () => batch.same_view(JSON.stringify(other))));
      else {
        prep = JSON.parse(timed("preprocessing", () => batch.prepare()));
        out = JSON.parse(timed("clearing", () => batch.clear()));
      }
      const posted = batch.posted();
      postMessage({ done: { prep, out, times, posted } }, [posted.buffer]);
    } catch (e) { postMessage({ error: String(e && e.message || e) }); }
  };
}
const STEPS = {
  keys: "Making every validator's keys…",
  preprocessing: "Preprocessing among the validators…",
  clearing: "Handing out tickets, posting orders and clearing…",
  pair: "Clearing book A, then looking for coins that make book B look the same…",
};
function engine(input, other) {
  return new Promise((resolve, reject) => {
    // A new worker for every run: its memory goes away with it.
    const url = URL.createObjectURL(new Blob([ENGINE.glue, `\n(${workerMain})();`], { type: "text/javascript" }));
    worker = new Worker(url);
    worker.reject = reject;
    const end = () => { worker?.terminate(); worker = null; URL.revokeObjectURL(url); };
    worker.onmessage = ({ data }) => {
      if (data.step) { $("status").textContent = STEPS[data.step]; return; }
      end();
      if (data.done) resolve(data.done); else reject(new Error(data.error));
    };
    worker.onerror = (e) => { end(); reject(new Error(e.message || "the worker failed")); };
    worker.postMessage({ module, input, other });
  });
}
const buttons = ["run", "same", "other", "paper"];
async function busy(work) {
  if (worker) return;
  for (const b of buttons) $(b).disabled = true;
  $("cancel").hidden = false;
  $("status").classList.remove("error");
  try { $("status").textContent = await work(); } catch (e) {
    $("status").classList.add("error");
    $("status").textContent = e.message;
  }
  for (const b of buttons) $(b).disabled = false;
  $("cancel").hidden = true;
}
function newSeed() {
  $("seed").value = Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function clear() {
  if (faults().used > faults().f + 1) throw new Error("Too many faulty validators.");
  if ($("fresh").checked || !$("seed").value) newSeed();
  await show(settings());
  return `Cleared in ${secs(total(last.times))} for all parties together, on one thread.`;
}
const total = (t) => Object.values(t).reduce((a, x) => a + x, 0);
async function show(input) {
  const r = await engine(input);
  last = { input, book: input.orders, n: 3 * input.f + 1, ...r, rows: rows(r.posted, 3 * input.f + 1) };
  last.p = input.bits ? 524287 : 8191;
  last.width = input.bits ? 19 : 13;
  last.off = last.out.posts.map((p, q) => offPolynomial(last, p, last.rows[q]));
  drawPublic(); drawBook(); drawPosts(); drawValidator(); drawOwner(); drawTraffic();
}
function rows(flat, n) {
  const out = [];
  for (let k = 0; k < flat.length; k += n) out.push(flat.subarray(k, k + n));
  return out;
}

// ---- Arithmetic for display ----

const mod = (x, p) => ((x % p) + p) % p;
function power(x, e, p) { let r = 1; for (; e; e = Math.floor(e / 2)) { if (e % 2) r = (r * x) % p; x = (x * x) % p; } return r; }
const weights = new Map();
/// Lagrange weights at every validator's point from the points `xs`.
function lagrange(xs, n, p) {
  const key = p + ":" + n + ":" + xs.join();
  if (!weights.has(key)) weights.set(key, Array.from({ length: n }, (_, j) => xs.map((a) => {
    let num = 1, den = 1;
    for (const b of xs) if (b !== a) { num = (num * mod(j + 1 - b, p)) % p; den = (den * mod(a - b, p)) % p; }
    return (num * power(den, p - 2, p)) % p;
  })));
  return weights.get(key);
}
/// Validators whose post is off the polynomial the opening decodes to.
function offPolynomial(run, post, row) {
  const { f } = run.input, { n, p } = run;
  if (post.value === null) return new Set();
  const present = [...row.keys()].filter((j) => row[j] >= 0);
  // Fast path: a decoded opening needs f + 1 posts it agrees with.
  for (let s = 0; s + f <= present.length; s++) {
    const nodes = present.slice(s, s + f);
    const w = lagrange([0, ...nodes.map((j) => j + 1)], n, p);
    const ys = [post.value, ...nodes.map((j) => row[j])];
    const off = present.filter((j) => { let a = 0; for (let k = 0; k <= f; k++) a = (a + w[j][k] * ys[k]) % p; return a !== row[j]; });
    if (present.length - off.length >= 2 * f + 1) return new Set(off);
  }
  return new Set();
}

// ---- Views ----

function drawPublic() {
  const { out, book: b, prep, input } = last;
  const s = out.stopped;
  const cheats = prep.absent.map((j) => j + 1);
  const offs = out.faulty.filter((j) => !cheats.includes(j));
  const rejected = out.rejected.map(([i, e]) => `order ${i + 1}: ${REASONS[e] || e}`);
  $("public").querySelector(".body").innerHTML =
    (s ? `<p class="stop">${esc(STOPS[s] || s)}</p>` : `<div class="price" id="price">${out.price}</div><p class="sub">clearing price, one of the levels 0 to ${input.levels - 1}</p>`) +
    `<dl><dt>Orders</dt><dd>${b.length}</dd>
     <dt>Rejected</dt><dd id="rejected">${rejected.length ? rejected.map(esc).join("<br>") : "none"}</dd>
     <dt>Validators at fault</dt><dd id="faulty">${members(offs)}</dd>
     ${cheats.length ? `<dt>Excluded in preprocessing</dt><dd>${members(cheats)}</dd>` : ""}
     <dt>Rounds</dt><dd>${out.posts.length ? out.posts[out.posts.length - 1].round : 0}, with ${int(out.posts.length)} values opened</dd></dl>
     <h3>Not revealed</h3><p class="sub" style="margin:0">The volume, the buyers and sellers, the limits and quantities, the depth at any price, and whether anything traded. The price does say one thing: if it is above 0, it is the limit of some order.</p>`;
}

function chart(b, price, skip = new Set(), n = levels()) {
  const bid = new Array(n).fill(0), ask = new Array(n).fill(0);
  b.forEach((o, i) => {
    if (skip.has(i)) return;
    if (o.sell) for (let p = o.limit; p < n; p++) ask[p] += o.q;
    else for (let p = 0; p < o.limit; p++) bid[p] += o.q;
  });
  const W = 640, H = 210, L = 40, R = 10, T = 22, B = 34;
  const top = Math.max(1, ...bid, ...ask);
  const step = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 20000, 50000].find((s) => top / s <= 4) || 100000;
  const max = Math.ceil(top / step) * step;
  const x = (p) => L + ((W - L - R) * p) / n, y = (v) => T + (H - T - B) * (1 - v / max);
  const line = (v) => v.map((a, p) => `${p ? "L" : "M"}${x(p)} ${y(a)}H${x(p + 1)}`).join("");
  let g = "";
  for (let v = 0; v <= max; v += step) g += `<line x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}" stroke="var(--line)"/><text x="${L - 8}" y="${y(v) + 4}" text-anchor="end">${int(v)}</text>`;
  const every = Math.ceil(n / 16);
  for (let p = 0; p < n; p += every) g += `<text x="${x(p + 0.5)}" y="${H - 18}" text-anchor="middle">${p}</text>`;
  const px = x(price + 0.5), flip = price > n * 0.75;
  return `<div class="key"><span><i style="border-color:var(--bid)"></i>units bid above this level</span><span><i style="border-color:var(--ask)"></i>units offered at this level or below</span></div>
  <svg viewBox="0 0 ${W} ${H}" class="chart" role="img" aria-label="Units bid above and offered at or below each price level. The price is ${price}." data-n="${n}" data-bid="${bid}" data-ask="${ask}">
  ${g}<text x="${(L + W - R) / 2}" y="${H - 1}" text-anchor="middle">price level</text>
  <line x1="${px}" x2="${px}" y1="${T - 6}" y2="${H - B}" stroke="var(--ink2)" stroke-width="1.5" stroke-dasharray="6 4"/>
  <text class="strong" x="${px + (flip ? -6 : 6)}" y="${T - 8}" text-anchor="${flip ? "end" : "start"}">price ${price}</text>
  <path d="${line(ask)}" fill="none" stroke="var(--ask)" stroke-width="2" stroke-linejoin="round"/>
  <path d="${line(bid)}" fill="none" stroke="var(--bid)" stroke-width="2" stroke-linejoin="round"/>
  <rect class="hit" x="${L}" y="${T}" width="${W - L - R}" height="${H - T - B}" fill="transparent"/></svg>`;
}
function bookTable(b, ref, skip = new Set()) {
  return `<div class="scroll booktable" tabindex="0" role="region" aria-label="Orders and fills"><table><thead><tr><th>Order</th><th>Side</th><th class="num">Limit</th><th class="num">Units</th><th>Result</th></tr></thead><tbody>
  ${b.map((o, i) => `<tr><td>${i + 1}</td><td>${o.sell ? "sell" : "buy"}</td><td class="num">${o.limit}</td><td class="num">${o.q}</td><td>${outcome(o, skip.has(i) ? null : ref.fills[i])}</td></tr>`).join("")}
  <tr class="total"><td colspan="4">Units traded</td><td>${int(ref.volume)}</td></tr></tbody></table></div>`;
}
function drawBook() {
  const { out, book: b } = last;
  const skip = new Set(out.rejected.map((r) => r[0]));
  const n = last.input.levels;
  const ref = reference(b, skip, n);
  last.ref = ref;
  const agree = !out.stopped && ref.price === out.price && b.every((_, i) => skip.has(i) || ref.fills[i] === out.fills[i]);
  $("book").querySelector(".body").innerHTML = chart(b, ref.price, skip, n) + bookTable(b, ref, skip) +
    `<p class="sub" id="agree" style="margin:10px 0 0">${out.stopped ? "The batch stopped, so there is nothing to compare. The price above is computed from the open book."
      : agree ? `<span class="ok">✓ Agrees.</span> The price and every owner's fill, computed here from the open book, match what the protocol gave.`
        : `<span class="no">✗ Differs.</span> The open book gives price ${ref.price}. This is a bug.`}</p>`;
}

const KINDS = {
  coin: ["Shared coin", "random, made in preprocessing"],
  quantity: ["Quantity", "masked by preprocessing"],
  digit: ["Units whose limit starts like the price", "masked by preprocessing"],
  masked: ["Compared number", "masked by preprocessing"],
  high: ["Comparison product, high digit", "masked by preprocessing"],
  low: ["Comparison product, low digit", "masked by preprocessing"],
  sign: ["Sign", "fixed by the price"],
  take: ["Fill product", "masked by preprocessing"],
  argmax: ["Certificate product", "masked by preprocessing"],
  certificate: ["Certificate", "zero for a correct clearing"],
  fill: ["Fill", "masked by the ticket's pad"],
};
const DETERMINED = new Set(["sign", "certificate"]);
const PER_ORDER = new Set(["quantity", "digit", "take", "argmax", "fill"]);
const ROUND = {
  quantity: "ties each order's quantity to its limit",
  digit: "carries each order's units to the next digit of the price",
  masked: "compares demand with supply",
  high: "finishes the comparisons", low: "finishes the comparisons",
  sign: "opens the outcome",
  take: "multiplies each order's units at the price by the units left at its turn",
  argmax: "prepares the certificate",
  certificate: "opens the certificate",
  fill: "opens every fill under its owner's pad",
};
/// Price level each opened sign tested: 1 means the price is above it.
function tested(input, posts) {
  const at = [];
  let lo = 0, len = input.levels, k = 0, used = 0;
  const signs = posts.filter((p) => p.label === "sign").map((p) => p.value);
  for (let left = Math.log2(input.levels); left > 0;) {
    // A step never crosses from one price digit into the next.
    const s = Math.min(left, input.fan, DIGIT - (used % DIGIT));
    used += s; left -= s; len /= 2 ** s;
    let above = 0;
    for (let b = 1; b < 2 ** s; b++, k++) { at.push(lo + b * len - 1); if (signs[k] === 1) above++; }
    lo += above * len;
  }
  return at;
}
function drawPosts() {
  const { out, n, off, input } = last;
  const byRound = new Map();
  out.posts.forEach((p, q) => { if (!byRound.has(p.round)) byRound.set(p.round, []); byRound.get(p.round).push(q); });
  last.byRound = byRound;
  last.tested = tested(input, out.posts);
  const bad = off.some((s) => s.size) || last.posted.includes(-1);
  $("posts").innerHTML = `<p>This is the public board. In each round every validator posts one share per row, and anyone can decode the
    row to one number, shown in bold. Each decoded number is either masked by fresh randomness or already fixed by the public result.</p>
    ${bad ? `<p class="sub">An underlined red value is off the polynomial the row decodes to. A dash means there was no readable post in time.</p>` : ""}` +
    [...byRound].map(([r, qs]) => {
      const label = out.posts[qs[0]].label;
      const extra = label === "sign" ? ": " + between(qs.map((q) => out.posts[q])) : "";
      return `<details data-r="${r}"${label === "sign" && byRound.size < 40 && qs[0] === out.posts.findIndex((p) => p.label === "sign") ? " open" : ""}><summary>Round ${r}<span class="what">${ROUND[label]}${extra} · ${plural(qs.length, "value")}</span></summary><div class="in"></div></details>`;
    }).join("");
  $("posts").querySelectorAll("details").forEach((d) => {
    const fill = () => { if (d.open && !d.dataset.full) { d.dataset.full = 1; roundTable(d, 40); } };
    d.addEventListener("toggle", fill);
    fill();
  });
}
/// The two signs that bound the price, of all those opened in a round.
const between = (ps) => [ps.filter((p) => p.value === 1).pop(), ps.find((p) => p.value === 0)].filter(Boolean).map(signText).join(", ");
const signText = (p) => `price ${p.value === 1 ? ">" : "≤"} ${last.tested[p.index]}`;
function roundTable(d, limit) {
  const { out, n, rows: rs, off } = last;
  const qs = last.byRound.get(+d.dataset.r);
  const body = qs.slice(0, limit).map((q) => {
    const p = out.posts[q];
    const name = KINDS[p.label][0] + (PER_ORDER.has(p.label) ? `, order ${p.index + 1}` : p.label === "sign" ? `: ${signText(p)}` : p.label === "certificate" ? "" : ` ${p.index + 1}`);
    let cells = "";
    for (let j = 0; j < n; j++) {
      const v = rs[q][j];
      cells += v < 0 ? `<td class="gone">–</td>` : off[q].has(j) ? `<td class="off" title="off the polynomial">${v}</td>` : `<td>${v}</td>`;
    }
    return `<tr><td class="l">${name}</td><td class="l">${KINDS[p.label][1]}</td><td class="dec">${p.value === null ? "none" : p.value}</td>${cells}</tr>`;
  }).join("");
  d.querySelector(".in").innerHTML = `<div class="scroll" tabindex="0" role="region" aria-label="Round ${d.dataset.r}"><table class="posts"><thead><tr><th class="l">Opening</th><th class="l">What it is</th><th class="dec">Decoded</th>
    ${Array.from({ length: n }, (_, j) => `<th>V${j + 1}</th>`).join("")}</tr></thead><tbody>${body}</tbody></table></div>
    ${qs.length > limit ? `<div class="buttons"><button type="button" class="more">Show all ${int(qs.length)} rows</button></div>` : ""}`;
  d.querySelector(".more")?.addEventListener("click", () => roundTable(d, Infinity));
}

function drawValidator() {
  const { out, n, input, book: b, p } = last;
  const { f, watch } = input;
  const col = new Map(out.column);
  const kinds = Math.max(0, ...out.column.map((c) => c[1].length - 1));
  const head = Array.from({ length: kinds }, (_, l) => `<th>random order${kinds > 1 ? `, part ${l + 1}` : ""}</th>`).join("");
  const line = b.map((_, i) => {
    const c = col.get(i);
    return c ? `<tr><td class="l">${i + 1}</td>${c.map((v) => `<td>${v}</td>`).join("")}</tr>` : "";
  }).join("");
  const posts = last.rows.reduce((a, r) => a + (r[watch] >= 0), 0);
  const roots = new Set(out.posts.filter((_, q) => last.rows[q][watch] >= 0).map((x) => x.round)).size;
  $("validator").innerHTML = `<div class="inline"><label for="watch">Validator</label><select id="watch">
    ${Array.from({ length: n }, (_, j) => `<option value="${j}"${j === watch ? " selected" : ""}>V${j + 1}</option>`).join("")}</select>
    <span class="sub" style="margin:0">Choosing another one repeats the run with the same seed.</span></div>
    ${out.column.length ? `<p>These are the shares V${watch + 1} sent to each ticket's owner, one row per ticket. The validators made a random order and a random pad for every ticket before
    any real order existed. Each number is one point of a random polynomial of degree ${f} over the integers modulo ${int(p)}, and ${2 * f + 1} good points tell the owner its random order.
    Any ${f} validators together hold numbers that are uniformly random. Any ${f + 1} together know the random orders, and with them can read every order.</p>
    <div class="scroll" tabindex="0" role="region" aria-label="Shares of V${watch + 1}"><table class="posts"><thead><tr><th class="l">Ticket</th>${head}<th>pad</th></tr></thead><tbody>${line}</tbody></table></div>
    <p class="sub">It also holds shares of the same random orders written out level by level, which it uses for the clearing.</p>`
    : `<p>V${watch + 1} was excluded in preprocessing, so it received no shares it could use.</p>`}
    <p>In this batch V${watch + 1} posted ${int(posts)} readable values under ${plural(roots, "signature")}.
    It also saw the public board. It learned the price and no order.${(() => { const k = out.provable.filter((x) => x[1] === watch + 1).length; return k ? ` It answered ${plural(k, "owner")} wrongly, and each of them can prove it.` : ""; })()}</p>`;
  $("watch").addEventListener("change", (e) => busy(async () => { await show({ ...last.input, watch: +e.target.value }); $("watch").focus(); return `Repeated in ${secs(total(last.times))}.`; }));
}

let ownerIndex = 0;
function drawOwner() {
  const { out, book: b, p, input } = last;
  ownerIndex = Math.min(ownerIndex, b.length - 1);
  const i = ownerIndex, o = b[i], s = out.posted[i], z = out.padded[i], pad = out.pads[i];
  const rejected = out.rejected.find((r) => r[0] === i);
  const payload = Math.ceil((Math.log2(input.levels) + 1 + input.bits) / 8) + (o.malformed ? 1 : 0);
  let result;
  if (out.stopped) result = `<p class="stop">The batch stopped, so there is no fill.</p>`;
  else if (rejected) result = `<p class="stop">This order was rejected: ${esc(REASONS[rejected[1]] || rejected[1])}.</p>`;
  else {
    const v = mod(z - pad, p);
    let how;
    if (input.certificate) how = `The difference is the fill: ${v}.`;
    else if (o.limit !== out.price) how = `The difference is ${v}, because the limit ${o.limit} is not the price. The owner knows its fill from the price alone: ${o.sell ? "a seller" : "a buyer"} whose limit is ${o.limit > out.price ? "above" : "below"} the price ${o.sell ? (o.limit > out.price ? "keeps its units" : "sells all its units") : (o.limit > out.price ? "buys all its units" : "buys none")}.`;
    else {
      let t = (v * power(o.q, p - 2, p)) % p;
      if (t > p / 2) t -= p;
      how = `The limit is the price, so the difference${o.q > 1 ? `, divided by the order's ${o.q} units modulo ${int(p)},` : ""} is the number of units left when this order's turn came: ${t}${t < 0 ? ", so none were left" : ""}. The owner takes as many as it can.`;
    }
    result = `<h3>Reading the fill</h3><dl><dt>Posted for this order</dt><dd>${int(z)}</dd><dt>The owner's pad</dt><dd>${int(pad)}</dd><dt>Difference modulo ${int(p)}</dt><dd>${int(v)}</dd></dl>
      <p>${how}</p><p><strong id="owner-result">This owner ${outcome(o, out.fills[i])}.</strong>${o.sell ? ` For a seller, a filled unit is one it keeps, because a sell order also bids for its own units at its reserve.` : ""}</p>`;
  }
  $("owner").innerHTML = `<div class="inline"><label for="who">Owner of order</label><select id="who">${b.map((_, k) => `<option value="${k}"${k === i ? " selected" : ""}>${k + 1}</option>`).join("")}</select></div>
    <h3>What the owner put in</h3>
    <dl><dt>Order</dt><dd>${o.sell ? "sell" : "buy"} ${units(o.q)}, limit ${o.limit}${o.malformed ? " (posted with one byte too many)" : ""}</dd>
    ${s ? `<dt>Ticket</dt><dd>${s.ticket + 1}</dd><dt>Got from the validators</dt><dd>${size(out.owner_gets)} over private channels: shares of a random order and of a pad</dd>
    <dt>Posted order</dt><dd>${size(s.order.length / 2)}: the ticket, a hash that names the validators and the rules, and in bold the difference between this order and the random one</dd>
    <dt>Its bytes</dt><dd class="hex">${s.order.slice(0, -2 * payload)}<strong>${s.order.slice(-2 * payload)}</strong></dd>` : ""}</dl>${result}
    ${out.stopped || rejected ? "" : `<p class="sub">The owner needs the price, the posted number and its pad. It can be offline during the clearing.</p>`}`;
  $("who").addEventListener("change", (e) => { ownerIndex = +e.target.value; drawOwner(); $("who").focus(); });
}

function drawTraffic() {
  const { out, n, prep, width, book: b, rows: rs, byRound, times } = last;
  // One validator: the first that posted in every round.
  let who = 0;
  while (who < n - 1 && ![...byRound.values()].every((qs) => qs.some((q) => rs[q][who] >= 0))) who++;
  const pack = (c) => Math.ceil((c * width) / 8);
  let vals = 0, sigs = 0, all = 0, count = 0;
  const body = [...byRound].map(([r, qs]) => {
    let one = 0, bytes = 0, signed = 0;
    for (let j = 0; j < n; j++) {
      let c = 0;
      for (const q of qs) c += rs[q][j] >= 0;
      if (j === who) one = c;
      if (c) { signed++; bytes += pack(c) + ROOT + SIG; }
    }
    vals += one; sigs += signed; all += bytes; count += one ? 1 : 0;
    return `<tr><td class="num">${r}</td><td>${ROUND[out.posts[qs[0]].label]}</td><td class="num">${int(one)}</td><td class="num">${int(pack(one))}</td><td class="num">${int(one ? ROOT + SIG : 0)}</td><td class="num">${signed}</td><td class="num">${kB(bytes)}</td></tr>`;
  }).join("");
  const t = prep.traffic;
  const offv = pack(t.private + t.broadcasts), offs = t.rounds * (ROOT + SIG);
  const good = out.posted.filter(Boolean).length || 1;
  $("traffic").innerHTML = `<p>One kB is 1,000 bytes. A field element takes ${width} bits. Each validator signs once per round: a ${ROOT}-byte statement with the root of all it sent, and a ${int(SIG)}-byte ML-DSA-65 signature.
    Only posts that were readable in time are counted.</p>
    <h3>Online, by round</h3><div class="scroll" tabindex="0" role="region" aria-label="Traffic by round"><table id="rounds"><thead><tr><th class="num">Round</th><th>Purpose</th><th class="num">V${who + 1}: values</th><th class="num">V${who + 1}: value bytes</th><th class="num">V${who + 1}: root and signature bytes</th><th class="num">All: signed messages</th><th class="num">All: size</th></tr></thead>
    <tbody>${body}<tr class="total"><td></td><td>Total</td><td class="num">${int(vals)}</td><td class="num">${int(pack(vals))}</td><td class="num">${int(count * (ROOT + SIG))}</td><td class="num">${int(sigs)}</td><td class="num">${kB(all)}</td></tr></tbody></table></div>
    <p class="sub">Value bytes are rounded up in each round, and once in the total.</p>
    <div class="cols"><div><h3>Preprocessing, one validator</h3><dl>
      <dt>Rounds</dt><dd>${t.rounds}</dd><dt>Private values sent</dt><dd>${int(t.private)}</dd><dt>Values posted</dt><dd>${int(t.broadcasts)}</dd>
      <dt>Value bytes</dt><dd>${size(offv)}</dd><dt>Roots and signatures</dt><dd>${size(offs)}</dd><dt>Salts and Merkle paths</dt><dd>${size(t.path_bytes)}</dd>
      <dt>Attempts</dt><dd id="attempts">${prep.attempts.map(([a, why, blamed]) => `${a} validators: ${why}${blamed.length ? `, blamed ${members(blamed.map((j) => j + 1))}` : ""}`).join("<br>")}</dd></dl>
      <p class="sub">The traffic is that of the attempt that completed. It runs before any order exists.</p></div>
    <div><h3>On chain</h3><dl>
      <dt>Posted order</dt><dd>${size(out.order_bytes / good)}</dd><dt>With its reservation and one-time signature</dt><dd>${size(out.cell_bytes / good)}</dd>
      <dt>All orders</dt><dd>${size(out.cell_bytes)}</dd><dt>All reservation requests</dt><dd>${size(out.request_bytes)}</dd>
      <dt>One receipt for all of them</dt><dd>${size(out.receipt_bytes)}, with ${int(out.acknowledgments)} signatures</dd></dl>
      <h3 style="margin-top:16px">Private, one owner</h3><dl>
      <dt>Sends to all validators</dt><dd>${size(out.owner_sends)}</dd><dt>Gets from all validators</dt><dd>${size(out.owner_gets)}</dd></dl>
      <p class="sub">Each validator signs its answers to all owners once, before the first round.</p>
      <h3 style="margin-top:16px">Time on this machine, all parties on one thread</h3><dl>
      <dt>Validators' keys</dt><dd>${secs(times.keys)}</dd><dt>Preprocessing</dt><dd>${secs(times.preprocessing)}</dd><dt>Orders and clearing</dt><dd>${secs(times.clearing)}</dd>
      <dt>Blocks waited for late posts</dt><dd>${out.waited}</dd></dl></div></div>`;
}

// ---- Two books ----

const plain = (b) => b.map((o) => ({ ...o, malformed: false }));
async function compare(a, b) {
  if ($("fresh").checked || !$("seed").value) newSeed();
  const input = { ...settings(), orders: plain(a), cheats: [], wrong: [], silent: [], late: [] };
  const n = 3 * input.f + 1;
  input.watch = n - 1;
  const ra = reference(a), rb = reference(b);
  const r = await engine(input, plain(b));
  const side = (name, o, ref) => `<section class="panel secret"><h2>Book ${name} <span class="tag">visible only in this demo</span></h2>${chart(o, ref.price)}${bookTable(o, ref)}</section>`;
  const books = `<div class="two">${side("A", a, ra)}${side("B", b, rb)}</div>`;
  if (r.out === "none") {
    $("pair-out").innerHTML = `<h3 id="verdict">The public views differ, as they should</h3><p>Book A clears at ${ra.price} and book B at ${rb.price}. The search opens different signs for different prices,
      so no choice of private randomness for book B gives book A's posts.</p>${books}`;
    return `Compared in ${secs(total(r.times))}.`;
  }
  const [A, B] = r.out;
  const half = r.posted.length / 2;
  let equal = 0;
  for (let k = 0; k < half; k++) equal += r.posted[k] === r.posted[half + k];
  const flat = (o) => o.column.flatMap((c) => c[1]);
  const ca = flat(A), cb = flat(B);
  const held = ca.filter((v, k) => v === cb[k]).length;
  // The full protocol on both books, each with its own seed.
  const fresh = [];
  for (const orders of [a, b]) { newSeed(); fresh.push(await engine({ ...input, seed: $("seed").value, orders: plain(orders) })); }
  const fixed = fresh.map((x) => x.out.posts.filter((p) => DETERMINED.has(p.label)).map((p) => p.label + p.index + "=" + p.value));
  const same = fixed[0].filter((v, k) => v === fixed[1][k]).length;
  const masked = fresh.map((x) => x.out.posts.filter((p) => !DETERMINED.has(p.label)));
  const differ = masked[0].filter((p, k) => p.value !== masked[1][k]?.value).length;
  const all = equal === half && A.posted.every((x, k) => x.order === B.posted[k].order) && held === ca.length && ca.length === cb.length && A.price === B.price;
  const fills = (o) => [...o].map((x) => x ?? "–").join(" ");
  $("pair-out").innerHTML = `<h3 id="verdict">${all ? "The public views are identical" : "The public views differ. This is a bug."}</h3>
    <p>The program cleared book A. It then found private randomness for the honest parties with which book B leads to the very same posts, and cleared book B with it.
    The board can therefore be explained by either book, equally well, and does not say which one was cleared. V${n} held the same shares both times, so it cannot tell either.</p>
    <table id="pair-table"><thead><tr><th></th><th class="num">Book A</th><th class="num">Book B</th><th>Comparison</th></tr></thead><tbody>
    <tr><td>Clearing price</td><td class="num">${A.price}</td><td class="num">${B.price}</td><td>${A.price === B.price ? "equal" : "different"}</td></tr>
    <tr><td>Orders</td><td class="num">${a.length}</td><td class="num">${b.length}</td><td>equal</td></tr>
    <tr><td>Values posted by all validators</td><td class="num">${int(half)}</td><td class="num">${int(half)}</td><td>${int(equal)} of ${int(half)} equal</td></tr>
    <tr><td>Shares of the random orders held by V${n}</td><td class="num">${int(ca.length)}</td><td class="num">${int(cb.length)}</td><td>${int(held)} of ${int(ca.length)} equal</td></tr>
    <tr><td>Units traded (demo only)</td><td class="num">${int(ra.volume)}</td><td class="num">${int(rb.volume)}</td><td>${ra.volume === rb.volume ? "equal by chance" : "different"}</td></tr>
    <tr><td>Owners' decoded fills (demo only)</td><td class="num">${b.length <= 16 ? fills(A.fills) : ""}</td><td class="num">${b.length <= 16 ? fills(B.fills) : ""}</td><td>${fills(A.fills) === fills(B.fills) ? "equal by chance" : "different"}</td></tr>
    </tbody></table>
    <p class="sub">The posted orders are equal too: ${A.posted.filter((x, k) => x.order === B.posted[k].order).length} of ${a.length}. Preprocessing ran as the validators' protocol for both books, and the last ${plural(input.f, "validator")} saw the same values in it. The owners' encrypted requests to the validators are not compared.</p>
    <h3>With fresh randomness</h3><p>The full protocol, run once on each book with its own seed: ${int(same)} of ${int(fixed[0].length)} values that the outcome fixes are equal,
    and ${int(differ)} of ${int(masked[0].length)} masked values differ, as fresh random numbers would.</p>${books}`;
  return `Compared in ${secs(total(r.times) + fresh.reduce((s, x) => s + total(x.times), 0))}, including two full runs.`;
}

// ---- Events ----

const tabs = [...document.querySelectorAll("[role=tab]")];
function select(tab) {
  for (const t of tabs) {
    const on = t === tab;
    t.setAttribute("aria-selected", on);
    t.tabIndex = on ? 0 : -1;
    $(t.getAttribute("aria-controls")).hidden = !on;
  }
}
tabs.forEach((t, i) => {
  t.addEventListener("click", () => select(t));
  t.addEventListener("keydown", (e) => {
    const d = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (d) { const u = tabs[(i + d + tabs.length) % tabs.length]; select(u); u.focus(); }
  });
});
$("editor").addEventListener("change", (e) => {
  const i = +e.target.closest("tr").dataset.i, k = e.target.dataset.k;
  if (k === "sell") book[i].sell = !!e.target.value;
  else if (k === "malformed") book[i].malformed = e.target.checked;
  else {
    const lo = k === "q" ? 1 : 0, hi = k === "q" ? maxQ() : levels() - 1;
    book[i][k] = Math.min(hi, Math.max(lo, Math.floor(+e.target.value) || lo));
    e.target.value = book[i][k];
  }
  edited = true;
  refresh();
});
$("editor").addEventListener("click", (e) => {
  if (!("del" in e.target.dataset) || book.length === 1) return;
  edited = true;
  book.splice(+e.target.closest("tr").dataset.i, 1);
  drawEditor(); refresh();
});
$("add").addEventListener("click", () => {
  if (book.length >= 256) return;
  edited = true;
  book.push(randomOrder(generator(crypto.getRandomValues(new Uint32Array(1))[0])));
  drawEditor(); refresh();
  $("editor-box").scrollTop = 1e6;
});
let edited = false;
const remake = () => { edited = false; randomBook(); drawEditor(); refresh(); };
/// Another shape: a random book is drawn again, an edited one is kept in range.
const reshape = () => {
  if (!edited) return remake();
  for (const o of book) { o.limit = Math.min(o.limit, levels() - 1); o.q = Math.min(o.q, maxQ()); }
  drawEditor(); refresh();
};
$("another").addEventListener("click", () => { $("bookseed").value = (+$("bookseed").value + 1) % 4294967296; remake(); });
for (const id of ["count", "bookseed"]) $(id).addEventListener("change", remake);
for (const id of ["levels", "maxq", "mode"]) $(id).addEventListener("change", reshape);
for (const id of ["n", "fan", "wrong", "silent", "late", "blocks", "cheats"]) $(id).addEventListener("change", refresh);
const ALICE = { limit: 4, sell: false, q: 1, malformed: false };
const bobs = (limit) => [{ ...ALICE }, { limit, sell: true, q: 1, malformed: false }];
const example = (limit) => { if (levels() < 8) $("levels").value = 8; edited = true; book = bobs(limit); drawEditor(); refresh(); };
$("ex5").addEventListener("click", () => example(5));
$("ex4").addEventListener("click", () => example(4));
$("controls").addEventListener("submit", (e) => { e.preventDefault(); busy(clear); });
$("cancel").addEventListener("click", () => { if (worker) { const { reject } = worker; worker.terminate(); worker = null; reject(new Error("Stopped.")); } });
const pairWith = (same) => busy(() => {
  const b = neighbour(book, same);
  if (!b) throw new Error("No such book was found. Add orders or price levels.");
  return compare(book, b);
});
$("same").addEventListener("click", () => pairWith(true));
$("other").addEventListener("click", () => pairWith(false));
$("paper").addEventListener("click", () => busy(() => { example(5); return compare(bobs(5), bobs(4)); }));

document.addEventListener("pointermove", (e) => {
  const tip = $("tip");
  if (!e.target.classList?.contains("hit")) { tip.hidden = true; return; }
  const svg = e.target.closest("svg"), box = e.target.getBoundingClientRect();
  const n = +svg.dataset.n, p = Math.min(n - 1, Math.max(0, Math.floor(((e.clientX - box.left) / box.width) * n)));
  tip.textContent = `level ${p}\nbid above: ${units(+svg.dataset.bid.split(",")[p])}\noffered at or below: ${units(+svg.dataset.ask.split(",")[p])}`;
  tip.hidden = false;
  tip.style.left = Math.min(innerWidth - 190, e.clientX + 14) + "px";
  tip.style.top = e.clientY + 14 + "px";
});

(async () => {
  randomBook(); drawEditor(); newSeed(); refresh();
  const t = performance.now();
  const raw = atob(ENGINE.wasm);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  module = await WebAssembly.compile(bytes);
  ENGINE.wasm = null;
  window.loadedIn = performance.now();
  for (const b of buttons) $(b).disabled = false;
  $("status").textContent = `Ready. The protocol compiled in ${secs(performance.now() - t)}.`;
})().catch((e) => { $("status").classList.add("error"); $("status").textContent = "The protocol did not load: " + e.message; });
