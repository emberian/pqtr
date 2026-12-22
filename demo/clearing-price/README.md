# A clearing price without a book, in a browser

Open `index.html`. It needs no server, no network and no build, because the
compiled protocol (`engine.js`) is checked in. Any current browser works; it
was checked in Chromium.

The page runs the protocol of `research/function-release-rs` (paper:
`papers/clearing-price`) with every party in one tab. Choose the validators,
orders, price levels and mode, edit the book, add faults, and clear the batch.

## What it shows

- **What the public learns**: the price, the number of orders, the rejected
  orders and the validators at fault. Next to it, marked as visible only in the
  demo, is the whole book. The page computes the price and fills from that book
  on its own and says whether the protocol agrees.
- **Every posted value**, by round, with wrong and missing posts marked.
- **One validator**: its shares of the random order behind each ticket.
- **One owner**: the few bits it posted, and how it reads its fill.
- **Messages and bytes** per round, for preprocessing and on chain.
- **Two books, one price**: the program clears one book, finds private
  randomness of the honest validators with which another book gives the same
  posts, in preprocessing too, and clears that one.
  It also runs the full protocol on both with independent seeds.

## What it does not show

- Independent trust: one tab plays every party and knows every secret.
- A network, consensus or latency. Times are for all parties' work on one
  thread. A late post is late in counted blocks.
- Independent randomness: everything expands from one 64-bit seed, drawn from
  the browser's CSPRNG unless you enter one, so that a run can be repeated.
- Settlement. Ticket payments are a counter.
- A full proof. The privacy proof is on paper and assumes ideal preprocessing
  and private channels. "Two books, one price" runs the validators' own
  preprocessing for both books, and leaves out the owners' encrypted requests
  and the hashes that commit to deals between honest validators.

The report in `research/function-release-rs` lists the assumptions in full.

## Build

    ./build.sh

This needs Rust with the `wasm32-unknown-unknown` target, `wasm-bindgen`
0.2.127, `wasm-opt` and Python 3. It rewrites `engine.js` from `wasm/`, which
calls the protocol crate's `Config::prepare`, `Config::trial` and
`Config::same_view`. Rebuild after the crate changes.

ML-KEM-768 (libcrux), ML-DSA-65 (fips204) and SHA-3 are the crate's own
dependencies and compile to WebAssembly unchanged. `getrandom` needs its
`wasm_js` feature to link; the demo does not call it.

## Check

    PLAYWRIGHT=/path/to/playwright/index.mjs node check.mjs

This drives the page in Chromium, tries every fault, mode and search, checks
that there is no console output and no outside request, and retakes the
screenshots in `docs/`. `LARGE=1` adds 100 validators with 256 orders.

On an Apple laptop the page is ready in about 0.1 s. A clearing takes about
0.2 s with 7 validators, 8 orders and 16 levels, 2.3 s with 100 validators, and
11 to 16 s with 100 validators, 256 orders and 256 levels, the largest setting.
