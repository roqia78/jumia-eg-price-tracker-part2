// Jumia Egypt price checker — FREE ONLY, no paid service.
// Usage:
//   node src/check.js                  (dry-run by default; live only with DRY_RUN=0)
//   DRY_RUN=0 node src/check.js       (live full check, all products)
//   node src/check.js --hour 0         (Muse hourly rotating check: batch = hour % 6)
//   node src/check.js --batch 2 --batches 6   (batch 2 of 6 only)
//   node src/check.js --limit 6        (check only the first 6 products — testing)
//   node src/check.js --dry-run        (no Jumia requests; reports the slice only)
// Rotation: products are taken in stable id-sorted order; with 6 batches
// the full list is covered over 6 hourly runs. Baseline is set ONLY on
// the first pull and never overwritten. A >=30% drop below baseline
// emits a WhatsApp alert into data/alerts-outbox.json (deduped).
// Prices come from src/jumia-scraper.js (JSON-LD Offer price = actual
// selling price; never the advertised was/list price).
//
// WHY CHECKS GOT CUT OFF (2026-11-26 fix): Jumia is behind Cloudflare.
// The old checker ran 12 concurrent workers with a 500 ms delay —
// roughly 550 requests/min at peak, far above the 200 req/min that
// Jumia's robots.txt allows — so Cloudflare answered HTTP 403 and the
// run ABORTED on the spot. Worse, every hourly run restarted from the
// first product (id order), so the tail of the list never got a reading.
// The fix, three parts:
//   1) SLOWER: 4 workers + 1,000 ms delay ≈ 130 req/min, under the limit.
//      A full check of ~3,258 products still finishes in ~25 min.
//   2) COOLDOWN, NOT ABORT: on a 403/429 the whole pool pauses 60 s and
//      retries the blocked product (max 3 blocks per run, then the run
//      ends gracefully with progress saved — never mid-list with nothing).
//   3) OLDEST FIRST: a full check starts with the products whose last
//      reading is oldest (never-checked first), so even a cut-short run
//      is picked up by the next hour from where it stopped.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fetchSellingPrice } from './jumia-scraper.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const PRODUCTS_FILE = join(ROOT, 'config', 'products.json');
const STORE_FILE = join(ROOT, 'data', 'store.json');
const OUTBOX_FILE = join(ROOT, 'data', 'alerts-outbox.json');

// Origin of this run — stamped on every outbox alert so the offers channel
// can say where the deal was found (Amr 2026-12-01: «المصدر: GitHub /
// البحث الداخلي»). GitHub Actions sets GITHUB_ACTIONS=true on runners;
// the VM never has it.
const CHECK_SOURCE = process.env.GITHUB_ACTIONS === 'true' ? 'github' : 'local';

const ALERT_THRESHOLD_PCT = 30;
const BATCHES = 6;
// 1,000 ms polite delay + 4 workers: each worker does ~1 request per
// (fetch ~0.8 s + 1 s delay) ≈ 1.8 s, so the pool sends ~2.2 req/s ≈
// 130 req/min — under Jumia's 200 req/min robots.txt limit. The old
// 12 workers / 500 ms sent ~550 req/min and got Cloudflare 403s.
const DELAY_MS = 1000;
// Concurrency: a bounded pool of 4 workers. A full check of ~3,258
// products takes ~25 min at this rate — well inside one hour.
const WORKERS = 4;
// Save progress every 100 products processed, so a killed run keeps
// everything checked so far. The final save at the end is unchanged.
const SAVE_EVERY = 100;
// Cloudflare block handling: pause the whole pool for 60 s and retry
// the blocked product. A burst of simultaneous 403s counts as ONE
// block (the check-then-set below runs in a single tick). After 3
// blocks the run ends gracefully with progress saved.
const MAX_BLOCKS = 3;
const COOLDOWN_MS = 60_000;

const args = process.argv.slice(2);
const dryRun = args.includes('--dry-run') || process.env.DRY_RUN !== '0';
const hourIdx = args.indexOf('--hour');
const batchIdx = args.indexOf('--batch');
const batchesIdx = args.indexOf('--batches');
const limitIdx = args.indexOf('--limit');
const batches = batchesIdx >= 0 ? parseInt(args[batchesIdx + 1], 10) : BATCHES;
let batch = null;
if (hourIdx >= 0) batch = parseInt(args[hourIdx + 1], 10) % batches;
if (batchIdx >= 0) batch = parseInt(args[batchIdx + 1], 10);
const limit = limitIdx >= 0 ? parseInt(args[limitIdx + 1], 10) : null;

function loadJson(path, fallback) {
  if (!existsSync(path)) return fallback;
  return JSON.parse(readFileSync(path, 'utf8'));
}
function saveJson(path, obj) {
  // Compact JSON (2026-12-19 size fix, B.Tech-proven): pretty-printing
  // bloated store.json toward GitHub's 100MB file limit.
  writeFileSync(path, JSON.stringify(obj) + '\n', 'utf8');
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Store is loaded BEFORE the product order is decided: a full check
// sorts by lastCheckedAt so the least-recently-checked products go first.
const store = loadJson(STORE_FILE, { createdAt: new Date().toISOString(), products: {}, alerts: [] });
if (!store.products) store.products = {};
if (!store.alerts) store.alerts = [];

// 2026-12-19 size fix: collapse consecutive same-price history entries
// already in the store (keep first entry/time of each price segment and
// every actual change). Baselines/current/alerts are untouched. This
// shrinks the existing bloated store on the next save, local and GitHub.
for (const rec of Object.values(store.products)) {
  if (!Array.isArray(rec.history) || rec.history.length < 2) continue;
  const deduped = [];
  for (const h of rec.history) {
    if (!deduped.length || deduped[deduped.length - 1].priceEgp !== h.priceEgp) deduped.push(h);
  }
  rec.history = deduped;
}
const outbox = loadJson(OUTBOX_FILE, []);

const all = (loadJson(PRODUCTS_FILE, { products: [] }).products || [])
  .slice()
  .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
let products;
if (batch === null) {
  // Full check: oldest reading first (never-checked first). A cut-short
  // run is therefore resumed by the next hour from the unchecked tail.
  const lastChecked = (p) => store.products[p.id]?.lastCheckedAt || '';
  products = all.slice().sort((a, b) => (lastChecked(a) < lastChecked(b) ? -1 : lastChecked(a) > lastChecked(b) ? 1 : 0));
} else {
  // Rotating batch check (GitHub 6h workflow): stable id-sorted slicing.
  products = all.filter((_, i) => i % batches === batch);
}
if (limit != null && Number.isFinite(limit)) products = products.slice(0, limit);
console.log(
  batch === null
    ? `Full check: ${products.length} products (oldest reading first).`
    : `Rotating check: batch ${batch}/${batches} — ${products.length} of ${all.length} products.`,
);
if (dryRun) {
  console.log(`DRY-RUN — no Jumia requests. Slice ids (first 10): ${products.slice(0, 10).map((p) => p.id).join(', ')}`);
  process.exit(0);
}

let checked = 0, baselinesSet = 0, alerts = 0, errors = 0, processed = 0, blocks = 0;
let stopped = false; // set when MAX_BLOCKS is exceeded: end gracefully
let pauseUntil = 0; // timestamp: the whole pool waits until then on a block
let nextIndex = 0;
const retryQueue = []; // products that hit a 403/429, retried after the cooldown

async function processProduct(product) {
  const { priceEgp, availability, error } = await fetchSellingPrice(product);
  if (priceEgp == null) {
    if (error === 'http-403-blocked' || error === 'http-429-rate-limited') return 'blocked';
    if (error === 'redirected-out-of-stock') {
      // Remember the product went out of stock, so a later return at the
      // same low price re-alerts instead of being swallowed by the
      // already-alerted dedup below (2026-11-27: 7 alerts went OOS).
      const rec0 = store.products[product.id] ?? (store.products[product.id] = { history: [] });
      if (!rec0.outOfStockSince) rec0.outOfStockSince = new Date().toISOString();
    }
    errors++;
    console.log(`ERROR ${product.id}: ${error || 'no price'}`);
    return 'error';
  }
  // 2026-12-05: the scraper returns availability from the page JSON-LD.
  // A price on an out-of-stock page must NEVER be recorded or alerted
  // (same rule the sweeper's live verification already enforces): mark
  // the product OOS and stop — no price, no history, no baseline, no alert.
  // Only an explicit 'out_of_stock' blocks; 'unknown' still records.
  if (availability === 'out_of_stock') {
    const rec0 = store.products[product.id] ?? (store.products[product.id] = { history: [] });
    if (!rec0.outOfStockSince) rec0.outOfStockSince = new Date().toISOString();
    console.log(`OOS ${product.id}: price ${priceEgp} ignored (JSON-LD OutOfStock)`);
    return 'oos';
  }
  checked++;
  const now = new Date().toISOString();
  const rec = store.products[product.id] ?? (store.products[product.id] = { history: [] });
  const hadBaseline = rec.baselineEgp != null;
  if (!hadBaseline) {
    rec.baselineEgp = priceEgp;
    rec.baselineSetAt = now;
    rec.baselineSetFrom = 'first-pull-actual-selling-price';
    baselinesSet++;
  }
  rec.currentEgp = priceEgp;
  rec.lastCheckedAt = now;
  // Record history ONLY on an actual price change (2026-12-19 size fix):
  // pushing every reading made history ~99% same-price duplicates and
  // store.json >130MB, threatening GitHub's 100MB save limit.
  if (!Array.isArray(rec.history)) rec.history = [];
  const lastHist = rec.history[rec.history.length - 1];
  if (!lastHist || lastHist.priceEgp !== priceEgp) {
    rec.history.push({ at: now, priceEgp, source: 'direct-free' });
  }
  Object.assign(rec, { id: product.id, name: product.name, categoryId: product.categoryId, productUrl: product.productUrl });
  const drop = rec.baselineEgp > 0 ? ((rec.baselineEgp - priceEgp) / rec.baselineEgp) * 100 : 0;
  console.log(`${product.id}: baseline ${rec.baselineEgp} → current ${priceEgp} EGP, drop ${drop.toFixed(1)}%`);
  // A product that vanished (out of stock) and later returns at the same
  // low price must alert again — the first alert is stale, the deal is new.
  const wasOutOfStock = rec.outOfStockSince != null;
  if (wasOutOfStock) delete rec.outOfStockSince;
  const alreadyAlerted = store.alerts.some((a) => a.productId === product.id && a.currentEgp === priceEgp);
  if (drop >= ALERT_THRESHOLD_PCT && (!alreadyAlerted || wasOutOfStock)) {
    const alert = {
      productId: product.id, name: product.name, productUrl: product.productUrl,
      baselineEgp: rec.baselineEgp, currentEgp: priceEgp,
      dropPct: Math.round(drop * 10) / 10, at: now, channel: 'whatsapp',
      source: CHECK_SOURCE,
    };
    store.alerts.push(alert);
    outbox.push(alert);
    alerts++;
    console.log(`  ALERT (WhatsApp outbox): drop ${alert.dropPct}%`);
  }
  return 'ok';
}

function saveProgress() {
  saveJson(STORE_FILE, store);
  saveJson(OUTBOX_FILE, outbox);
}

async function waitIfPaused() {
  while (Date.now() < pauseUntil) await sleep(1000);
}

async function worker() {
  while (!stopped) {
    await waitIfPaused();
    if (stopped) return;
    let product = retryQueue.shift();
    if (!product) {
      const i = nextIndex++;
      if (i >= products.length) return;
      product = products[i];
    }
    const res = await processProduct(product);
    if (res === 'blocked') {
      if (Date.now() < pauseUntil) {
        // Another worker already started this cooldown — re-queue silently.
        retryQueue.push(product);
        continue;
      }
      blocks++;
      if (blocks > MAX_BLOCKS) {
        console.log(`STOPPED: ${blocks} Cloudflare blocks — ending gracefully, progress saved.`);
        stopped = true;
        saveProgress();
        return;
      }
      pauseUntil = Date.now() + COOLDOWN_MS;
      retryQueue.push(product);
      console.log(`… Cloudflare block ${blocks}/${MAX_BLOCKS}: pausing ${COOLDOWN_MS / 1000}s, then retrying ${product.id}.`);
      continue;
    }
    processed++;
    if (processed % SAVE_EVERY === 0) {
      saveProgress();
      console.log(`… progress saved: ${processed}/${products.length} products processed.`);
    }
    if (stopped) return;
    await sleep(DELAY_MS);
  }
}

const startedAt = Date.now();
await Promise.all(Array.from({ length: Math.min(WORKERS, products.length) }, () => worker()));
const elapsedSec = (Date.now() - startedAt) / 1000;

saveJson(STORE_FILE, store);
saveJson(OUTBOX_FILE, outbox);
console.log(`\nCycle done. Checked ${checked}, baselines set ${baselinesSet}, alerts ${alerts}, errors ${errors}, Cloudflare blocks ${blocks}${stopped ? ' (stopped early on blocks)' : ''}. Threshold: ${ALERT_THRESHOLD_PCT}%. Time: ${elapsedSec.toFixed(1)}s total, ${checked > 0 ? (elapsedSec / checked).toFixed(2) : '—'}s/product.`);
