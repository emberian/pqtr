// Drives the page in a real browser, checks each control and retakes the
// screenshots in docs/. PLAYWRIGHT is the path of Playwright's index.mjs:
//   PLAYWRIGHT=/path/to/playwright/index.mjs node check.mjs [url]
// The default url is index.html as a local file.
import assert from "node:assert/strict";
const { chromium } = await import(process.env.PLAYWRIGHT ?? "playwright");
const url = process.argv[2] ?? new URL("index.html", import.meta.url).href;
const docs = new URL("docs/", import.meta.url).pathname;

const browser = await chromium.launch();
const p = await browser.newPage({ viewport: { width: 1440, height: 900 } });
const noise = [], requests = new Set();
p.on("console", (m) => noise.push(m.text()));
p.on("pageerror", (e) => noise.push(String(e)));
p.on("request", (r) => requests.add(r.url()));

const idle = () => p.waitForFunction(() => !document.getElementById("run").disabled, null, { timeout: 300000 });
const set = async (values) => {
  for (const [id, v] of Object.entries(values)) await p.locator("#" + id).evaluate((e, v) => { e.value = v; e.dispatchEvent(new Event("change", { bubbles: true })); }, String(v));
};
const agrees = async () => (await p.textContent("#agree")).includes("Agrees");
const run = async (name, expect = {}) => {
  await p.click("#run");
  await idle();
  const got = await p.evaluate(() => ({
    ...last.out, posts: null, posted: null, column: null, ms: Object.values(last.times).map(Math.round).join(" + "),
    blamed: last.prep.attempts[0][2], off: last.off.reduce((a, s) => a + s.size, 0),
    counted: [...last.rows].filter((r) => r[0] >= 0).length,
  }));
  assert.equal(await agrees(), !got.stopped, name);
  assert.equal(got.counted, got.elements, name + ": the traffic table and the protocol count the same posts");
  for (const [k, v] of Object.entries(expect)) assert.deepEqual(got[k], v, `${name}: ${k}`);
  console.log(`${name}: ${got.ms} ms (keys + preprocessing + clearing)`);
};
const shot = async (name, tabs = false) => {
  await p.evaluate((t) => (t ? document.querySelector(".tabs").scrollIntoView() : scrollTo(0, 0)), tabs);
  await p.screenshot({ path: docs + name + ".png" });
};
const malformed = (i, on) => p.locator(`#editor tr[data-i="${i}"] [data-k=malformed]`).setChecked(on);

await p.goto(url);
await idle();
console.log(`ready ${Math.round(await p.evaluate(() => loadedIn))} ms after navigation`);

await run("default", { faulty: [], rejected: [], absent: [], off: 0 });
await shot("default");
const board = () => p.evaluate(() => last.posted.join());
const before = await board();
await p.uncheck("#fresh");
await run("same seed");
assert.equal(await board(), before);
await p.check("#fresh");
await run("new seed");
assert.notEqual(await board(), before);

// Faulty validators.
await set({ wrong: 1 }); await run("one wrong", { faulty: [7], absent: [] });
await set({ wrong: 0, silent: 1 }); await run("one silent", { faulty: [], absent: [], waited: 0 });
await set({ silent: 0, cheats: 1 }); await run("preprocessing cheat", { blamed: [6], absent: [7] });
await set({ cheats: 0, late: 1, blocks: 2 }); await run("one late, nobody waits", { waited: 0, absent: [], faulty: [] });
await set({ late: 0, wrong: 1, silent: 1 }); await run("f faulty", { faulty: [7], absent: [] });
await set({ late: 1, blocks: 5 }); await run("f faulty and one late", { faulty: [7], absent: [], rejected: [] });
assert((await p.evaluate(() => last.out.waited)) > 0, "an honest post is waited for when it is needed");
await set({ late: 0, blocks: 2 });
await p.locator("#posts details summary").nth(1).click();
await shot("faults-board", true);
await set({ silent: 2 }); await run("f + 1 faulty", { stopped: "Undecodable" });
await shot("stopped");
await set({ wrong: 0, silent: 0 });

// An order that is not one.
await malformed(2, true);
await run("order 3: bad bytes", { rejected: [[2, "Invalid"]], faulty: [] });
await shot("rejected-order");
await malformed(2, false);

// Modes, searches, views.
await set({ bookseed: 5 }); await set({ bookseed: 4 });
for (const mode of ["certificate", "blocks", "clamp"]) for (const fan of [4, 2, 1]) { await set({ mode, fan }); await run(`${mode}, search ${2 ** fan}-way`); }
await p.click("#tab-owner");
const at = await p.evaluate(() => last.book.findIndex((o) => o.limit === last.out.price));
await p.locator("#who").selectOption({ value: String(at) });
// Every value of every list is on the page, in its own column.
const lists = () => p.evaluate(() => [...document.querySelectorAll("dl")].filter((d) => d.offsetParent).every((d) => {
  const kinds = [...d.children].map((c) => c.tagName).join(""), box = d.closest(".panel").getBoundingClientRect();
  return /^(DTDD)*$/.test(kinds) && [...d.children].every((c) => c.getBoundingClientRect().right <= box.right + 1);
}));
assert(await lists(), "owner view");
await shot("owner", true);
await p.click("#tab-validator");
const same = await board();
await p.locator("#watch").selectOption({ value: "3" });
await idle();
assert.equal(await board(), same);
await shot("validator", true);
await p.click("#tab-traffic");
assert(await lists(), "traffic view");
await shot("traffic", true);
await p.click("#tab-pair");
for (const mode of ["blocks", "certificate", "clamp"]) {
  await set({ mode, bookseed: 4 });
  for (const [id, want] of [["paper", "identical"], ["other", "differ, as they should"], ["same", "identical"]]) {
    if (id !== "paper") await set({ count: 8 });
    await p.click("#" + id);
    await idle();
    assert.match(await p.textContent("#verdict"), new RegExp(want), `${mode} ${id}`);
  }
}
await shot("two-books", true);
console.log("two books: ok");

// Many small books.
for (let s = 0; s < 24; s++) {
  await set({ mode: ["clamp", "certificate", "blocks"][s % 3], n: [4, 7, 13][(s >> 1) % 3], levels: [4, 8, 16, 32][s % 4], maxq: s % 2 ? 4 : 8, count: 1 + (s * 3) % 14, bookseed: 100 + s });
  await p.click("#run");
  await idle();
  assert(await agrees(), "random book " + s);
}
console.log("24 random books: ok");

// Sizes, on request.
if (process.env.LARGE) {
  await set({ mode: "clamp", n: 100, levels: 16, count: 8, bookseed: 4 }); await run("100 validators, 8 orders");
  await set({ wrong: 17, silent: 16 }); await run("100 validators, 33 faulty"); await set({ wrong: 0, silent: 0 });
  await set({ levels: 256, count: 256, maxq: 8 });
  for (const mode of ["clamp", "certificate", "blocks"]) { await set({ mode }); await run(`100 validators, 256 orders, 256 levels, ${mode}`); }
  await p.click("#tab-posts");
  await shot("largest");
}

await set({ mode: "clamp", n: 7, levels: 16, count: 8, bookseed: 4 });
await p.emulateMedia({ colorScheme: "dark" });
await run("dark");
await p.click("#tab-posts");
await shot("dark");
for (const width of [1280, 420]) {
  await p.setViewportSize({ width, height: 800 });
  assert.equal(await p.evaluate(() => document.documentElement.scrollWidth - innerWidth), 0, "no sideways scrolling at " + width);
}
const origin = new URL(".", url).href;
assert.deepEqual([...requests].filter((r) => !r.startsWith(origin) && !r.startsWith("blob:") && !r.startsWith("data:")), []);
assert.deepEqual(noise, []);
console.log("no console output, no outside requests");
await browser.close();
