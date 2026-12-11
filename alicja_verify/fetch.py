"""Download the public journal into a local "bundle" directory.

Public endpoints used (all of them are linked from https://alicjalab.com/en/audit):
  /<lang>/audit[?p=N]   HTML journal, 25 signals per page; every record's SHA-256 is in a data-au-h="..." attribute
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
    if hashes is None:
        hashes = crawl(http, base, lang, log)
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
           "hashes": hashes, "hidden_meta": meta, "download_problems": problems}
    _write(os.path.join(out, "index.json"), json.dumps(idx, indent=1, sort_keys=True).encode())
    return idx


def _write(path, data):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
