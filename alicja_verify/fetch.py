"""Download the public journal into a local "bundle" directory.

Public endpoints used (all of them are linked from https://alicjalab.com/en/audit):
  /ots/index.json?from=N  machine-readable list of all records in journal order (site 1.10.28+):
                        {"v":1,"from":N,"next":M|null,"items":[{"n","sig","kind","h","st","height"}]}
                        a record hidden from guests has only {"n","kind","h"}
  /<lang>/audit[?p=N]   HTML journal, 25 signals per page; every record's SHA-256 is in a data-au-h="..." attribute
                        (used only when the site has no /ots/index.json)
  /ots/<sha256>.json    exact bytes of the canonical record (404 while the record is hidden from guests)
  /ots/<sha256>.ots     OpenTimestamps proof (404 while the record is still queued for anchoring)
  /api/ots?h=<sha256>   {"found","n","sig","kind","st","height"} - used only for hidden records (number/kind)

Bundle layout:  <dir>/index.json  and  <dir>/journal/<sha256>.json|.ots
"""
import datetime
import hashlib
import json
import os
import re

HASH_RE = re.compile(r'data-au-h="([0-9a-f]{64})"')
PAGE_RE = re.compile(r'audit\?p=([0-9]{1,5})')
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_PAGES = 2000
INDEX_LIMIT = 500
MAX_INDEX_PAGES = 10000


def index_list(http, base, log=print, max_pages=MAX_INDEX_PAGES):
    """Read /ots/index.json page by page.
    -> (hashes in journal order, {hash: {"n","sig","kind","st","height"}}) or None when the site has no index (404)."""
    base = base.rstrip("/")
    hashes, info, seen = [], {}, set()
    frm, pages, last_n = 1, 0, 0
    while True:
        pages += 1
        if pages > max_pages:
            raise RuntimeError("/ots/index.json: more than %d pages" % max_pages)
        url = "%s/ots/index.json?from=%d&limit=%d" % (base, frm, INDEX_LIMIT)
        st, body = http.get(url, accept="application/json")
        if st == 404 and pages == 1:
            return None
        if st != 200:
            raise RuntimeError("HTTP %s for %s" % (st, url))
        try:
            d = json.loads(body.decode("utf-8"))
        except ValueError:
            raise RuntimeError("%s: not JSON" % url)
        if not isinstance(d, dict) or not _is_int(d.get("v")) or d["v"] != 1 or not isinstance(d.get("items"), list):
            raise RuntimeError("%s: unknown index format" % url)
        for it in d["items"]:
            h = it.get("h") if isinstance(it, dict) else None
            if not isinstance(h, str) or not SHA_RE.match(h):
                raise RuntimeError("%s: bad item %r" % (url, str(it)[:120]))
            if h in seen:
                raise RuntimeError("%s: fingerprint %s listed twice" % (url, h))
            n = it.get("n")
            if not _is_int(n) or n < frm or n <= last_n:  # journal numbers: integers, ascending, no repeats (also across pages)
                raise RuntimeError("%s: bad or repeated journal number %r" % (url, n))
            last_n = n
            seen.add(h)
            hashes.append(h)
            info[h] = {k: it.get(k) for k in ("n", "sig", "kind", "st", "height")}
        nxt = d.get("next")
        log("index from %d: %d records" % (frm, len(d["items"])))
        if nxt is None:
            break
        if not _is_int(nxt) or nxt <= frm or nxt <= last_n or not d["items"]:
            raise RuntimeError("%s: bad next=%r" % (url, nxt))
        frm = nxt
    return hashes, info


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def crawl(http, base, lang="en", log=print, max_pages=MAX_PAGES):
    """Return the list of record hashes in page order (newest signal first)."""
    base = base.rstrip("/")
    hashes, seen = [], set()
    page, last = 1, 1
    while page <= min(last, max_pages):
        url = "%s/%s/audit%s" % (base, lang, "" if page == 1 else "?p=%d" % page)
        st, body = http.get(url, accept="text/html")
        if st == 404 and page > 1:
            break
        if st != 200:
            raise RuntimeError("HTTP %s for %s" % (st, url))
        html = body.decode("utf-8", "replace")
        new = [h for h in HASH_RE.findall(html) if h not in seen]
        for h in new:
            seen.add(h)
            hashes.append(h)
        if page == 1 and not new:
            raise RuntimeError("no fingerprints found on %s (page layout changed?)" % url)
        last = max([last] + [int(x) for x in PAGE_RE.findall(html)])
        log("page %d/%d: %d records" % (page, last, len(new)))
        page += 1
    return hashes


def download(http, base, out, lang="en", log=print, hashes=None):
    base = base.rstrip("/")
    jdir = os.path.join(out, "journal")
    os.makedirs(jdir, exist_ok=True)
    info, source = {}, "list"
    if hashes is None:
        got = index_list(http, base, log)
        if got is not None:
            hashes, info = got
            source = "index"
        else:
            log("no /ots/index.json on this site: reading the /audit pages")
            hashes = crawl(http, base, lang, log)
            source = "audit"
    meta, problems = {}, []
    for i, h in enumerate(hashes, 1):
        if not SHA_RE.match(h):
            problems.append("bad hash %r" % h)
            continue
        st, body = http.get("%s/ots/%s.json" % (base, h), accept="application/json")
        if st == 200:
            if hashlib.sha256(body).hexdigest() != h:
                problems.append("%s.json: served bytes do not hash to the fingerprint" % h)
            _write(os.path.join(jdir, h + ".json"), body)
        elif st == 404 and h in info:  # hidden from guests until the trade closes: number and kind come from the index
            m = info[h]
            if _is_int(m.get("n")) and m.get("kind") in ("entry", "close"):
                meta[h] = m
            else:
                problems.append("%s: hidden record without number/kind in /ots/index.json" % h)
        elif st == 404:  # hidden from guests until the trade closes: only the fingerprint is public
            st2, b2 = http.get("%s/api/ots?h=%s" % (base, h), accept="application/json")
            try:
                m = json.loads(b2.decode("utf-8")) if st2 == 200 else {}
            except ValueError:
                m = {}
            if m.get("found"):
                meta[h] = {k: m.get(k) for k in ("n", "sig", "kind", "st", "height")}
            else:
                problems.append("%s: listed on /audit but unknown to /api/ots" % h)
        else:
            problems.append("%s.json: HTTP %s" % (h, st))
        st, body = http.get("%s/ots/%s.ots" % (base, h), accept="application/vnd.opentimestamps.v1")
        if st == 200:
            _write(os.path.join(jdir, h + ".ots"), body)
        elif st != 404:
            problems.append("%s.ots: HTTP %s" % (h, st))
        if i % 25 == 0:
            log("downloaded %d/%d" % (i, len(hashes)))
    idx = {"format": "alicja-verify-bundle/1", "source": base, "lang": lang,
           "fetched_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "list_source": source, "hashes": hashes, "hidden_meta": meta, "download_problems": problems}
    _write(os.path.join(out, "index.json"), json.dumps(idx, indent=1, sort_keys=True).encode())
    return idx


def _write(path, data):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
