// Jumia Egypt price scraper — FREE ONLY, no paid service.
//
// Jumia's robots.txt permits bots that identify themselves honestly
// (owner contact) and stay under 200 req/min. Fake browser UAs get
// Cloudflare-blocked (HTTP 403); the honest bot UA below works for
// both the sitemap and product pages.
//   UA: MuseBot/1.0 (+https://muse.example; contact: amr78323@gmail.com)
//
// Price source: the JSON-LD structured data on the product page
// (<script type="application/ld+json">, @graph -> Product -> offers).
// The Offer "price" is the ACTUAL SELLING price (discounted price when
// a promotion applies); the advertised was/list price lives in a
// separate "oldPrice" field and is NEVER used as the price.

export const JUMIA_UA =
  'MuseBot/1.0 (+https://muse.example; contact: amr78323@gmail.com)';

const FETCH_TIMEOUT_MS = 25_000;
const MAX_RETRIES = 2; // retries on network/5xx/429 only, with backoff

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

/** Parse the selling price out of a Jumia product page's HTML. */
export function extractSellingPrice(html) {
  if (!html || typeof html !== 'string') return { priceEgp: null, error: 'empty-page' };
  // Cloudflare challenge / block page has no product JSON-LD.
  if (/Just a moment|Attention Required|cf-challenge/i.test(html)) {
    return { priceEgp: null, error: 'cloudflare-block' };
  }

  // 1) JSON-LD: <script type="application/ld+json"> ... @graph -> Product -> offers
  const blocks = html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g) || [];
  for (const block of blocks) {
    const jsonText = block
      .replace(/^<script type="application\/ld\+json">/, '')
      .replace(/<\/script>$/, '');
    let data;
    try {
      data = JSON.parse(jsonText);
    } catch {
      continue;
    }
    const nodes = Array.isArray(data) ? data : data['@graph'] ? data['@graph'] : [data];
    for (const node of nodes) {
      if (!node || node['@type'] !== 'Product') continue;
      const offers = node.offers;
      const list = Array.isArray(offers) ? offers : offers ? [offers] : [];
      for (const offer of list) {
        if (!offer || offer.price == null) continue;
        if (offer.priceCurrency && offer.priceCurrency !== 'EGP') continue;
        const price = parseFloat(String(offer.price).replace(/,/g, ''));
        if (!Number.isFinite(price) || price <= 0) continue;
        const availability = typeof offer.availability === 'string' ? offer.availability : '';
        return {
          priceEgp: price,
          availability: /OutOfStock/i.test(availability) ? 'out_of_stock' : 'in_stock',
        };
      }
    }
  }

  // 2) Regex fallback: first Offer price with EGP currency.
  const m = html.match(/"@type"\s*:\s*"Offer"[^}]{0,400}?"price"\s*:\s*"([\d.,]+)"/);
  if (m) {
    const price = parseFloat(m[1].replace(/,/g, ''));
    if (Number.isFinite(price) && price > 0) return { priceEgp: price, availability: 'unknown' };
  }

  return { priceEgp: null, error: 'price-not-found' };
}

/**
 * Fetch one product page and return the selling price.
 * Returns { priceEgp, availability } or { priceEgp: null, error, httpStatus }.
 * Retries transient failures; a 403 is NOT retried (caller should stop).
 */
export async function fetchSellingPrice(product, { signal } = {}) {
  const url = product.productUrl;
  let lastError = 'fetch-failed';
  let lastStatus = null;
  for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
    if (signal?.aborted) return { priceEgp: null, error: 'aborted' };
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
      const res = await fetch(url, {
        method: 'GET',
        headers: {
          'User-Agent': JUMIA_UA,
          Accept: 'text/html,application/xhtml+xml',
          'Accept-Language': 'en-EG,en;q=0.9',
        },
        signal: controller.signal,
      }).finally(() => clearTimeout(timer));
      lastStatus = res.status;
      if (res.status === 403 || res.status === 429) {
        // Block / rate-limit: do not hammer; report up.
        return { priceEgp: null, error: res.status === 403 ? 'http-403-blocked' : 'http-429-rate-limited', httpStatus: res.status };
      }
      if (res.status >= 500) {
        lastError = `http-${res.status}`;
        await sleep(2000 * (attempt + 1));
        continue;
      }
      if (!res.ok) {
        return { priceEgp: null, error: `http-${res.status}`, httpStatus: res.status };
      }
      // Jumia redirects an out-of-stock / removed product to its category
      // (e.g. /towel-sets/?oos=1). That page lists OTHER products, so a
      // price read there would belong to a different product — never trust it.
      const slug = String(url).split('/').filter(Boolean).pop() || '';
      if (slug && !(res.url || '').includes(slug)) {
        return { priceEgp: null, error: 'redirected-out-of-stock', httpStatus: res.status };
      }
      const html = await res.text();
      const found = extractSellingPrice(html);
      if (found.priceEgp != null) return { ...found, httpStatus: res.status };
      // Page loaded but no price (discontinued / redirected / changed layout).
      return { priceEgp: null, error: found.error || 'price-not-found', httpStatus: res.status };
    } catch (err) {
      lastError = err?.name === 'AbortError' ? 'timeout' : 'fetch-failed';
      await sleep(1500 * (attempt + 1));
    }
  }
  return { priceEgp: null, error: lastError, httpStatus: lastStatus };
}
