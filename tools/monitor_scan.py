#!/usr/bin/env python3
"""Monitoring-layer worker for Jumia Part 2 — runs inside GitHub Actions.
Scans the full 3,265-product list on jumia.com.eg and compares each live
selling price against its recorded baseline (the first-pull price).

Extraction is the SAME rule as the local checker (src/jumia-scraper.js):
price from the page JSON-LD Product -> offers -> price (EGP only); the
advertised was/list price is NEVER used. A product whose page redirects
away from its own slug (Jumia sends dead listings to a category page)
yields out_of_stock, never a price from the category page.

Differences from the local checker (deliberate, stricter):
- If the JSON-LD offer says availability OutOfStock, the item is
  out_of_stock even when a price is present (the local checker ignores
  availability). An OOS reading never becomes a candidate.
- A drop candidate requires availability == 'in_stock' (JSON-LD path
  only). A price read via the regex fallback (availability unknown)
  counts as priced but NEVER a candidate.

Fetch route: DIRECT only, with the honest bot UA (MuseBot/1.0) — fake
browser UAs get Cloudflare-blocked on Jumia. Rate: 2 workers per shard
x 4 shards with a 1.5 s delay ~= 155 req/min, under Jumia's 200 req/min
robots.txt limit. No proxy/tunnel: direct fetch from GitHub runners
works today (check.yml does exactly this) and a 20-page fetch test
(2026-12-05) priced 20/20 direct.

Modes:
  --gate            fetch the 6 golden pages and check for false prices
  (default)         full scan; writes meta/monitor-status.json (summary +
                    >=30% drop candidates) and a full results JSON whose
                    path is given by --results (uploaded as an artifact).

Baselines come from data/store.json — decrypted in the workflow from
data/store.json.enc with the PRODUCTS_ENCRYPTION_KEY secret (the same
OpenSSL command check.yml already uses).
"""
import argparse
import glob
import json
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from curl_cffi import requests as creq  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DROP_THRESHOLD = 0.30
WORKERS = 2            # per shard process; 4 shards x 2 workers, 1.5 s delay ~= 155 req/min
DELAY_SECS = 1.5
TIMEOUT = 25
PRICE_TOLERANCE = 0.02  # golden priced expectation tolerance

JUMIA_UA = "MuseBot/1.0 (+https://muse.example; contact: amr78323@gmail.com)"
HEADERS = {
    "User-Agent": JUMIA_UA,
    "Accept": "text/html,application/xhtml+xml",
    "Accept-Language": "en-EG,en;q=0.9",
}

BLOCK_MARKERS = (
    "Just a moment",
    "Attention Required",
    "cf-challenge",
)

# Golden set — live-verified 2026-12-05 via the local checker
# (src/jumia-scraper.js, same extraction as this monitor). One entry per
# line: id -> (product URL, expected status, expected price or None).
# Priced entries: price must match within PRICE_TOLERANCE.
# out_of_stock entry: page must redirect off its slug (dead listing).
GOLDEN = {
    "jumia-generic-tower-building-blocks-for-kids-103257469": ("https://www.jumia.com.eg/generic-tower-building-blocks-for-kids-103257469.html", "out_of_stock", None),  # AUTO-FLIP 2026-12-07: two consecutive reads (runs 47929638796, 47941321946)
    "jumia-135127340": ("https://www.jumia.com.eg/defacto-100-cotton-basic-t-shirt-135127340.html", "priced", 646.0),
    "jumia-cogo-station-building-blocks-playset-city-series-464-pcs-4105-53096444": ("https://www.jumia.com.eg/cogo-station-building-blocks-playset-city-series-464-pcs-4105-53096444.html", "priced", 1346.0),
    "jumia-135093417": ("https://www.jumia.com.eg/lc-waikiki-loose-fit-shirt-collar-mens-suede-coat-135093417.html", "priced", 2769.0),
    "jumia-135111808": ("https://www.jumia.com.eg/kinderkraft-trig-3-stroller-135111808.html", "priced", 14499.9),
    "jumia-131356379": ("https://www.jumia.com.eg/lc-waikiki-baby-collar-basic-short-sleeve-girls-blouse-131356379.html", "out_of_stock", None),
}

# Gate auto-flip (same rule as the Amazon monitor): an expectation that
# returns the opposite status on TWO CONSECUTIVE runs is a genuine
# stock change, not an extraction error — the gate flips its expectation
# (recorded in this file with price + date) instead of failing. A price
# change between the two reads resets the streak; a return to the old
# status clears it. The two reads must come from two different run ids.
# Pin rule: a product that would flip a SECOND time within 7 days is
# pinned for manual review instead of auto-flipping.
GATE_WATCH_PATH = os.path.join(ROOT, "meta", "gate-watch.json")
GATE_FLIP_TOLERANCE = 0.02
GATE_PIN_WINDOW_DAYS = 7

_LDJSON_RE = re.compile(r'<script type="application/ld\+json">(.*?)</script>', re.S)
_OFFER_PRICE_RE = re.compile(r'"@type"\s*:\s*"Offer"[^}]{0,400}?"price"\s*:\s*"([\d.,]+)"')


def extract_price(html):
    """Port of jumia-scraper.js extractSellingPrice. Returns
    (price or None, error or None, availability, has_ldjson_product)."""
    if not html or not isinstance(html, str):
        return None, "empty-page", None, False
    if re.search(r"Just a moment|Attention Required|cf-challenge", html, re.I):
        return None, "cloudflare-block", None, False
    blocks = _LDJSON_RE.findall(html)
    has_product = False
    for b in blocks:
        try:
            data = json.loads(b)
        except Exception:
            continue
        nodes = data if isinstance(data, list) else (data.get("@graph") or [data])
        for node in nodes:
            if not node or node.get("@type") != "Product":
                continue
            has_product = True
            offers = node.get("offers")
            lst = offers if isinstance(offers, list) else ([offers] if offers else [])
            for offer in lst:
                if not offer or offer.get("price") is None:
                    continue
                if offer.get("priceCurrency") and offer["priceCurrency"] != "EGP":
                    continue
                try:
                    price = float(str(offer["price"]).replace(",", ""))
                except ValueError:
                    continue
                if price <= 0:
                    continue
                av = offer.get("availability") or ""
                return (price, None,
                        "out_of_stock" if re.search(r"OutOfStock", av, re.I) else "in_stock",
                        True)
    m = _OFFER_PRICE_RE.search(html)
    if m:
        try:
            price = float(m.group(1).replace(",", ""))
            if price > 0:
                return price, None, "unknown", has_product
        except ValueError:
            pass
    return None, "price-not-found", None, has_product


def classify(html, status_code, final_url, product_url):
    if status_code != 200 or any(mk in html for mk in BLOCK_MARKERS):
        return {"status": "blocked", "price": None, "availability": None}
    # Jumia redirects a dead listing to its category page — a price read
    # there would belong to a different product. The slug guard is the
    # key safety: the final URL must still contain the product slug.
    slug = [s for s in product_url.split("/") if s][-1] or ""
    if slug and slug not in (final_url or ""):
        return {"status": "out_of_stock", "price": None, "availability": None,
                "detail": "redirect"}
    price, err, availability, has_product = extract_price(html)
    if price is not None:
        # A JSON-LD offer that says OutOfStock is NOT a selling price,
        # even when a price is present (stricter than the local checker,
        # which ignores availability).
        if availability == "out_of_stock":
            return {"status": "out_of_stock", "price": None, "availability": "out_of_stock"}
        return {"status": "priced", "price": price, "availability": availability}
    return {"status": "no_price", "price": None, "availability": None,
            "light": not has_product}


_tls = threading.local()


def _session():
    """One warm curl_cffi session per worker thread."""
    s = getattr(_tls, "session", None)
    if s is None:
        s = creq.Session()
        _tls.session = s
    return s


def _fetch(url):
    r = _session().get(url, headers=HEADERS, timeout=TIMEOUT)
    return r.text, r.status_code, str(r.url)


def fetch_one(item):
    """item = (id, product_url). Direct only, honest bot UA.
    Retries once after 1.5 s on a block; a block is recorded, never a
    guessed price."""
    pid, url = item
    last = {"status": "blocked", "price": None, "availability": None}
    for _ in range(2):
        try:
            html, code, final = _fetch(url)
            last = classify(html, code, final, url)
        except Exception:
            last = {"status": "blocked", "price": None, "availability": None}
        if last["status"] != "blocked":
            break
        time.sleep(1.5)
    last["route"] = "direct"
    if last["status"] == "priced":
        time.sleep(DELAY_SECS)
    return pid, last


def load_baselines():
    """Our list: data/store.json (decrypted in the workflow from
    data/store.json.enc). Records carry id, productUrl, baselineEgp and
    name. Items without a baseline or URL are skipped."""
    store_path = os.path.join(ROOT, "data", "store.json")
    with open(store_path, encoding="utf-8") as f:
        store = json.load(f)
    products_path = os.path.join(ROOT, "config", "products.json")
    urls = {}
    try:
        with open(products_path, encoding="utf-8") as f:
            for p in json.load(f).get("products", []):
                urls[p.get("id")] = p.get("productUrl")
    except (OSError, ValueError):
        pass
    items = {}
    for pid, prod in store.get("products", {}).items():
        baseline = prod.get("baselineEgp")
        url = prod.get("productUrl") or urls.get(pid)
        if baseline is None or not url:
            continue
        try:
            baseline = float(baseline)
        except (TypeError, ValueError):
            continue
        items[pid] = {"name": prod.get("name") or pid,
                      "baseline": baseline, "url": url}
    return items


def _load_gate_watch():
    try:
        with open(GATE_WATCH_PATH) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_gate_watch(d):
    os.makedirs(os.path.dirname(GATE_WATCH_PATH), exist_ok=True)
    with open(GATE_WATCH_PATH, "w") as f:
        json.dump(d, f, indent=1)


def _gate_run_id():
    return os.environ.get("GITHUB_RUN_ID") or datetime.now(timezone.utc).strftime("local-%Y%m%d%H%M%S")


def _flip_within_days(flip, days, today):
    try:
        d = datetime.strptime(flip.get("date", ""), "%Y-%m-%d").date()
    except ValueError:
        return False
    return 0 <= (today - d).days <= days


def _flips_in_window(watch, pid, days, today):
    return [f for f in watch.get("flips", [])
            if f.get("id") == pid and _flip_within_days(f, days, today)]

def _pins_in_window(watch, pid, days, today):
    return [p for p in watch.get("pins", [])
            if p.get("id") == pid and _flip_within_days(p, days, today)]


def _pin_confirms(pin, got):
    """True if this live read matches the state the pin recorded
    (same status; for a priced read, price within tolerance of the
    pinned price). Pins written before the 'status' field existed
    match any still-unpriced read."""
    if got["status"] == "priced":
        pin_price = pin.get("price")
        return bool(pin_price is not None and got.get("price") is not None
                    and abs(got["price"] - pin_price) / pin_price <= GATE_FLIP_TOLERANCE)
    pin_status = pin.get("status")
    if pin_status is None:
        return got["status"] in ("out_of_stock", "no_price")
    return got["status"] == pin_status


def _retire_golden(pid, reason):
    """Remove this file's GOLDEN entry (flapping control: second pin
    in 7 days), leaving a '# RETIRED <date>' note in its place.
    Mirrors _flip_golden_expectation's in-file rewrite. Returns True
    if the edit applied."""
    path = os.path.abspath(__file__)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    src = open(path).read()
    pat = re.compile(r'^[ \t]*"' + re.escape(pid) + r'": \(.*\),[^\n]*\n?', re.M)

    def _repl(m):
        return f'    # RETIRED {today}: {pid} - {reason}\n'

    src2, n = pat.subn(_repl, src, count=1)
    if n != 1:
        return False
    open(path, "w").write(src2)
    return True


def _flip_golden_expectation(pid, new_expected, price, run1, run2):
    """Rewrite this file's GOLDEN entry (expected status + price),
    recording the flip (new expectation + date) so a later review knows
    it changed because the product's stock changed, not because of an
    extraction error. Returns True if the edit applied."""
    path = os.path.abspath(__file__)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    src = open(path).read()
    url, _old_expected, _old_price = GOLDEN[pid]
    price_txt = "None" if price is None else f"{price:.1f}"
    pat = re.compile(r'^(\s*"' + re.escape(pid) + r'": \().*\),.*$', re.M)

    def _repl(m):
        return (f'{m.group(1)}"{url}", "{new_expected}", {price_txt}),'
                f'  # AUTO-FLIP {today}: two consecutive reads (runs {run1}, {run2})')

    src2, n = pat.subn(_repl, src, count=1)
    if n != 1:
        return False
    open(path, "w").write(src2)
    return True


def run_gate():
    print("golden gate: fetching 6 pages")
    failures = 0
    run_id = _gate_run_id()
    watch = _load_gate_watch()
    pending = watch.setdefault("pending", {})  # id -> {status, price, run_id, at}
    flips = watch.setdefault("flips", [])      # [{id, expected, price, date, runs}]
    pinned = watch.setdefault("pinned", {})    # id -> {since, status, price, flips_7d}
    pins = watch.setdefault("pins", [])        # [{id, date, price}]
    retired = watch.setdefault("retired", [])  # [{id, date, price, reason}]
    watch_dirty = False
    today = datetime.now(timezone.utc).date()
    # Backfill: pins created before the pins list existed count
    # toward the second-pin rule.
    for _pid, _pin in pinned.items():
        if not any(p.get("id") == _pid and p.get("date") == _pin.get("since")
                   for p in pins):
            pins.append({"id": _pid,
                         "date": _pin.get("since") or today.strftime("%Y-%m-%d"),
                         "price": _pin.get("price")})
            watch_dirty = True
    with ThreadPoolExecutor(max_workers=3) as ex:
        results = dict(ex.map(fetch_one, [(pid, v[0]) for pid, v in GOLDEN.items()]))
    for pid, (url, expected, exp_price) in GOLDEN.items():
        got = results[pid]
        line = f"  {pid}: {got['status']}"
        if got.get("price"):
            line += f" @ {got['price']}"
        if got.get("availability"):
            line += f" ({got['availability']})"
        if expected == "priced":
            if got["status"] == "priced" and exp_price is not None:
                if abs(got["price"] - exp_price) / exp_price <= PRICE_TOLERANCE:
                    pass  # exact match — gate pass
                else:
                    line += (f"  <-- WRONG PRICE (expected {exp_price}) — GATE FAIL")
                    failures += 1
            elif got["status"] == "blocked":
                line += "  (control blocked — not evaluated)"
            else:
                # priced golden came back out_of_stock / no_price:
                # genuine stock change or extraction error — needs two
                # consecutive reads before any flip.
                if pid in pinned:
                    # PIN SELF-HEAL: a pinned item whose live read still
                    # matches the pinned state on TWO consecutive runs is
                    # stable, not toggling -- flip the expectation and
                    # unpin. Any other read resets the streak.
                    if _pin_confirms(pinned[pid], got):
                        prev = pending.get(pid)
                        second = bool(
                            prev and prev.get("run_id") != run_id
                            and prev.get("status") == got["status"]
                            and (prev.get("price") is None
                                 or got.get("price") is None
                                 or abs(got["price"] - prev["price"]) / prev["price"]
                                 <= GATE_FLIP_TOLERANCE))
                        if second and _flip_golden_expectation(
                                pid, got["status"], got.get("price"),
                                prev["run_id"], run_id):
                            flips.append({"id": pid, "expected": got["status"],
                                          "price": got.get("price"),
                                          "date": today.strftime("%Y-%m-%d"),
                                          "runs": [prev["run_id"], run_id]})
                            pending.pop(pid, None)
                            pinned.pop(pid)
                            watch_dirty = True
                            line += (f"  <-- PIN CONFIRMED twice -- AUTO-FLIP to "
                                     f"{got['status']} -- GATE PASS")
                            print(line)
                            continue
                        pending[pid] = {"status": got["status"],
                                        "price": got.get("price"),
                                        "run_id": run_id,
                                        "at": datetime.now(timezone.utc).isoformat()}
                        watch_dirty = True
                        line += ("  <-- PINNED -- read confirms pin "
                                 "(first confirming read) -- GATE FAIL")
                        failures += 1
                        print(line)
                        continue
                    if pending.pop(pid, None) is not None:
                        watch_dirty = True
                    line += ("  <-- PINNED FOR MANUAL REVIEW -- GATE FAIL")
                    failures += 1
                    print(line)
                    continue
                prev = pending.get(pid)
                same_status = bool(prev and prev.get("status") == got["status"])
                if same_status and prev.get("run_id") != run_id:
                    recent = _flips_in_window(watch, pid, GATE_PIN_WINDOW_DAYS, today)
                    if recent:
                        if _pins_in_window(watch, pid, GATE_PIN_WINDOW_DAYS, today):
                            # Second pin within 7 days: this golden is
                            # flapping -- retire it instead of pinning again.
                            if _retire_golden(pid, "second pin in 7d"):
                                retired.append({"id": pid,
                                                "date": today.strftime("%Y-%m-%d"),
                                                "price": got.get("price"),
                                                "reason": "second pin in 7d"})
                                pending.pop(pid, None)
                                pinned.pop(pid, None)
                                watch_dirty = True
                                line += ("  <-- GOLDEN RETIRED "
                                         "(second pin in 7d) -- GATE PASS")
                                print(line)
                                continue
                            line += "  <-- RETIRE FAILED to edit GOLDEN -- GATE FAIL"
                            failures += 1
                        else:
                            pins.append({"id": pid,
                                         "date": today.strftime("%Y-%m-%d"),
                                         "price": got.get("price")})
                            pinned[pid] = {"since": today.strftime("%Y-%m-%d"),
                                           "status": got["status"],
                                           "price": got.get("price"),
                                           "flips_7d": len(recent) + 1}
                            pending.pop(pid, None)
                            watch_dirty = True
                            line += (f"  <-- PINNED FOR MANUAL REVIEW "
                                     f"(would be flip #{len(recent) + 1} in 7d) -- GATE FAIL")
                            failures += 1
                    elif _flip_golden_expectation(pid, got["status"], got.get("price"),
                                                 prev["run_id"], run_id):
                        flips.append({"id": pid, "expected": got["status"],
                                      "price": got.get("price"),
                                      "date": today.strftime("%Y-%m-%d"),
                                      "runs": [prev["run_id"], run_id]})
                        pending.pop(pid, None)
                        watch_dirty = True
                        line += (f"  <-- AUTO-FLIP to {got['status']} "
                                 f"(two consecutive runs) — GATE PASS")
                        print(line)
                        continue
                    else:
                        line += "  <-- AUTO-FLIP FAILED to edit GOLDEN — GATE FAIL"
                        failures += 1
                else:
                    pending[pid] = {"status": got["status"], "price": got.get("price"),
                                    "run_id": run_id,
                                    "at": datetime.now(timezone.utc).isoformat()}
                    watch_dirty = True
                    line += "  <-- STATUS CHANGED — GATE FAIL (first read recorded)"
                    failures += 1
        elif expected == "out_of_stock":
            if got["status"] == "out_of_stock":
                pass  # still dead — gate pass
            elif got["status"] == "blocked":
                line += "  (control blocked — not evaluated)"
            elif got["status"] == "priced":
                # restock: needs two consecutive priced reads at the same
                # price before flipping.
                if pid in pinned:
                    # PIN SELF-HEAL: a pinned item whose live read still
                    # matches the pinned state on TWO consecutive runs is
                    # stable, not toggling -- flip the expectation and
                    # unpin. Any other read resets the streak.
                    if _pin_confirms(pinned[pid], got):
                        prev = pending.get(pid)
                        second = bool(
                            prev and prev.get("run_id") != run_id
                            and prev.get("status") == got["status"]
                            and (prev.get("price") is None
                                 or got.get("price") is None
                                 or abs(got["price"] - prev["price"]) / prev["price"]
                                 <= GATE_FLIP_TOLERANCE))
                        if second and _flip_golden_expectation(
                                pid, got["status"], got.get("price"),
                                prev["run_id"], run_id):
                            flips.append({"id": pid, "expected": got["status"],
                                          "price": got.get("price"),
                                          "date": today.strftime("%Y-%m-%d"),
                                          "runs": [prev["run_id"], run_id]})
                            pending.pop(pid, None)
                            pinned.pop(pid)
                            watch_dirty = True
                            line += (f"  <-- PIN CONFIRMED twice -- AUTO-FLIP to "
                                     f"{got['status']} -- GATE PASS")
                            print(line)
                            continue
                        pending[pid] = {"status": got["status"],
                                        "price": got.get("price"),
                                        "run_id": run_id,
                                        "at": datetime.now(timezone.utc).isoformat()}
                        watch_dirty = True
                        line += ("  <-- PINNED -- read confirms pin "
                                 "(first confirming read) -- GATE FAIL")
                        failures += 1
                        print(line)
                        continue
                    if pending.pop(pid, None) is not None:
                        watch_dirty = True
                    line += ("  <-- PINNED FOR MANUAL REVIEW -- GATE FAIL")
                    failures += 1
                    print(line)
                    continue
                prev = pending.get(pid)
                same_price = bool(prev and prev.get("price")
                                  and abs(got["price"] - prev["price"]) / prev["price"] <= GATE_FLIP_TOLERANCE)
                if same_price and prev.get("run_id") != run_id:
                    recent = _flips_in_window(watch, pid, GATE_PIN_WINDOW_DAYS, today)
                    if recent:
                        if _pins_in_window(watch, pid, GATE_PIN_WINDOW_DAYS, today):
                            # Second pin within 7 days: this golden is
                            # flapping -- retire it instead of pinning again.
                            if _retire_golden(pid, "second pin in 7d"):
                                retired.append({"id": pid,
                                                "date": today.strftime("%Y-%m-%d"),
                                                "price": got.get("price"),
                                                "reason": "second pin in 7d"})
                                pending.pop(pid, None)
                                pinned.pop(pid, None)
                                watch_dirty = True
                                line += ("  <-- GOLDEN RETIRED "
                                         "(second pin in 7d) -- GATE PASS")
                                print(line)
                                continue
                            line += "  <-- RETIRE FAILED to edit GOLDEN -- GATE FAIL"
                            failures += 1
                        else:
                            pins.append({"id": pid,
                                         "date": today.strftime("%Y-%m-%d"),
                                         "price": got.get("price")})
                            pinned[pid] = {"since": today.strftime("%Y-%m-%d"),
                                           "status": got["status"],
                                           "price": got.get("price"),
                                           "flips_7d": len(recent) + 1}
                            pending.pop(pid, None)
                            watch_dirty = True
                            line += (f"  <-- PINNED FOR MANUAL REVIEW "
                                     f"(would be flip #{len(recent) + 1} in 7d) -- GATE FAIL")
                            failures += 1
                    elif _flip_golden_expectation(pid, "priced", got["price"],
                                                 prev["run_id"], run_id):
                        flips.append({"id": pid, "expected": "priced",
                                      "price": got["price"],
                                      "date": today.strftime("%Y-%m-%d"),
                                      "runs": [prev["run_id"], run_id]})
                        pending.pop(pid, None)
                        watch_dirty = True
                        line += (f"  <-- AUTO-FLIP to priced @ {got['price']} "
                                 f"(two consecutive runs) — GATE PASS")
                        print(line)
                        continue
                    else:
                        line += "  <-- AUTO-FLIP FAILED to edit GOLDEN — GATE FAIL"
                        failures += 1
                else:
                    if prev and not same_price:
                        line += (f"  <-- price changed since last read "
                                 f"({prev.get('price')} -> {got['price']}) — streak reset")
                    pending[pid] = {"status": "priced", "price": got["price"],
                                    "run_id": run_id,
                                    "at": datetime.now(timezone.utc).isoformat()}
                    watch_dirty = True
                    line += "  <-- RESTOCK? — GATE FAIL (first priced read recorded)"
                    failures += 1
            else:  # no_price on a dead listing: extraction changed?
                line += "  <-- NO_PRICE on dead listing — GATE FAIL"
                failures += 1
        print(line)
    if watch_dirty:
        _save_gate_watch(watch)
    if failures:
        print(f"gate: FAIL ({failures})")
        return 1
    print("gate: PASS — zero false prices")
    return 0


def _summarize(baselines, results, run_at, duration):
    counts = {"priced": 0, "blocked": 0, "no_price": 0, "out_of_stock": 0}
    light = 0
    candidates = []
    full = {}
    for pid, res in results.items():
        counts[res["status"]] = counts.get(res["status"], 0) + 1
        if res.get("light"):
            light += 1
        base = baselines[pid]["baseline"]
        entry = {"status": res["status"], "price": res["price"],
                 "baseline": base, "route": res.get("route", "direct"),
                 "availability": res.get("availability")}
        if (res["status"] == "priced"
                and res.get("availability") == "in_stock"
                and res["price"] <= base * (1 - DROP_THRESHOLD)):
            drop = (base - res["price"]) / base
            entry["drop_pct"] = round(drop * 100, 1)
            candidates.append({"id": pid, "name": baselines[pid]["name"],
                               "baseline": base, "price": res["price"],
                               "drop_pct": entry["drop_pct"],
                               "url": baselines[pid]["url"]})
        full[pid] = entry
    candidates.sort(key=lambda c: -c["drop_pct"])
    _watch = _load_gate_watch()
    _today = datetime.now(timezone.utc).date()
    _recent = [f for f in _watch.get("flips", [])
               if _flip_within_days(f, GATE_PIN_WINDOW_DAYS, _today)]
    status = {
        "run_at": run_at,
        "total": len(baselines),
        "priced": counts["priced"],
        "blocked": counts["blocked"],
        "no_price": counts["no_price"],
        "out_of_stock": counts["out_of_stock"],
        "priced_rate": round(counts["priced"] / max(len(baselines), 1) * 100, 1),
        "light_pages": light,
        "light_rate": round(light / max(len(baselines), 1) * 100, 1),
        "duration_secs": duration,
        "candidates": candidates,
        "gate_flips_7d": len(_recent),
        "gate_flips": _recent,
        "gate_pinned": sorted(_watch.get("pinned", {}).keys()),
    }
    return status, full


def _write_outputs(status, full, results_path):
    os.makedirs(os.path.join(ROOT, "meta"), exist_ok=True)
    if "rescue" not in status:
        old_path = os.path.join(ROOT, "meta", "monitor-status.json")
        try:
            old = json.load(open(old_path))
            if old.get("rescue"):
                status["rescue"] = old["rescue"]
        except Exception:
            pass
    with open(os.path.join(ROOT, "meta", "monitor-status.json"), "w") as f:
        json.dump(status, f, indent=2, ensure_ascii=False)
    if results_path:
        with open(results_path, "w") as f:
            json.dump({"run_at": status["run_at"], "results": full}, f)
    print(f"monitor scan done: priced {status['priced']}/{status['total']} "
          f"({status['priced_rate']}%), blocked {status['blocked']}, "
          f"out_of_stock {status['out_of_stock']}, "
          f"candidates {len(status['candidates'])}")


def run_scan(results_path, shard=None, of=None, partial_out=None):
    baselines = load_baselines()
    items = sorted(baselines.items())
    if shard is not None and of:
        items = [it for i, it in enumerate(items) if i % of == shard]
        baselines = dict(items)
    print(f"monitor scan: {len(items)} items"
          + (f" (shard {shard}/{of})" if shard is not None else ""))
    t0 = time.time()
    results = {}
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        for pid, res in ex.map(fetch_one, [(pid, b["url"]) for pid, b in items]):
            results[pid] = res
    if partial_out:
        with open(partial_out, "w") as f:
            json.dump({"baselines": baselines, "results": results}, f)
        print(f"shard done: {len(results)} results -> {partial_out}")
        return 0
    run_at = datetime.now(timezone.utc).isoformat()
    status, full = _summarize(baselines, results, run_at,
                              round(time.time() - t0))
    _write_outputs(status, full, results_path)
    return 0


def run_merge(partials_dir, results_path):
    baselines, results = {}, {}
    light_by_shard = {}
    for path in sorted(glob.glob(os.path.join(partials_dir, "*.json"))):
        part = json.load(open(path))
        baselines.update(part["baselines"])
        results.update(part["results"])
        shard = os.path.basename(path).replace("partial-", "").replace(".json", "")
        n = len(part["results"])
        l = sum(1 for r in part["results"].values() if r.get("light"))
        light_by_shard[shard] = {"light": l, "total": n,
                                 "rate": round(l / max(n, 1) * 100, 1)}
    if not results:
        print("merge: no partials found")
        return 1
    run_at = datetime.now(timezone.utc).isoformat()
    status, full = _summarize(baselines, results, run_at, None)
    status["light_by_shard"] = light_by_shard
    _write_outputs(status, full, results_path)
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gate", action="store_true")
    ap.add_argument("--results", default=None)
    ap.add_argument("--shard", type=int, default=None)
    ap.add_argument("--of", type=int, default=None)
    ap.add_argument("--partial-out", default=None)
    ap.add_argument("--merge", default=None,
                    help="directory of shard partials to merge")
    args = ap.parse_args()
    if args.gate:
        return run_gate()
    if args.merge:
        return run_merge(args.merge, args.results)
    return run_scan(args.results, args.shard, args.of, args.partial_out)


if __name__ == "__main__":
    sys.exit(main())
