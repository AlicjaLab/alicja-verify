"""Re-implements the journal rules of alicjalab.com (app/lib/ots.php, site 1.6.0+) and checks a bundle.

Record = canonical JSON: keys sorted, no whitespace, "/" unescaped, ASCII only, only strings/ints/null.
Leaf   = SHA-256 of the exact record bytes (this is the fingerprint shown on /audit).
seq    = journal number 1, 2, 3 ... without gaps; part of the record itself.
close  = second record of a signal; field entry_sha256 links it to the entry record.
Anchor = leaves -> Merkle tree (left: append(sibling)+sha256, right: prepend(sibling)+sha256, odd node goes up)
         -> root -> OpenTimestamps calendars -> Bitcoin. The per-record .ots contains the leaf's Merkle path
         followed by the calendar proof, so a single .ots proves a single record.
"""
import hashlib
import json
import os
import re
from decimal import Decimal, InvalidOperation
from datetime import datetime, timezone

from .ots import parse_detached, OtsError

ENTRY_KEYS = {"v", "by", "kind", "seq", "signal_id", "signal", "pair", "side", "entry", "stop", "target", "time", "salt"}
CLOSE_KEYS = {"v", "by", "kind", "seq", "signal_id", "signal", "pair", "side", "exit", "result_r", "outcome", "time", "entry_sha256", "salt"}
OUTCOMES = {"profit", "loss", "breakeven", "cancelled", "closed"}
NUM_RE = re.compile(r"^-?[0-9]+(\.[0-9]+)?$")
RR_RE = re.compile(r"^[+-][0-9]+\.[0-9]{2}$")
TIME_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
PRINTABLE_RE = re.compile(r"^[\x20-\x7e]*$")
_SAFE_RE = re.compile(r"[^\x20-\x7e]")
CLOCK_SLACK = 2 * 3600  # Bitcoin block times may be up to ~2 h off


def canon(obj):
    """Byte-exact equivalent of ots_canon() for ASCII records."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def ts(s):
    return int(datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())


def _valid_time(s):
    """TIME_RE alone lets through impossible dates (2026-13-45T25:00:00Z) that would crash ts()."""
    if not (isinstance(s, str) and TIME_RE.match(s)):
        return False
    try:
        ts(s)
    except (ValueError, OverflowError):
        return False
    return True


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def dec(s):
    try:
        return Decimal(s)
    except (InvalidOperation, TypeError):
        return None


class Report:
    def __init__(self):
        self.fails, self.warns, self.notes = [], [], []
        self.stats = {}

    def fail(self, m):
        self.fails.append(m)

    def warn(self, m):
        self.warns.append(m)

    @property
    def ok(self):
        return not self.fails


def check_record(h, raw):
    """Structural checks of one record. Returns (record dict or None, list of failures)."""
    errs = []
    if hashlib.sha256(raw).hexdigest() != h:
        return None, ["%s: SHA-256 of the record bytes does not match its fingerprint (record was altered)" % h[:12]]
    try:
        rec = json.loads(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        return None, ["%s: record is not ASCII JSON" % h[:12]]
    if not isinstance(rec, dict):
        return None, ["%s: record is not a JSON object" % h[:12]]
    try:
        if canon(rec) != raw:
            errs.append("%s: record is not in canonical form" % h[:12])
    except (TypeError, ValueError):
        errs.append("%s: record contains non-canonical values" % h[:12])
    for k, v in rec.items():
        if isinstance(v, (float, bool, list, dict)):
            errs.append("%s: field %r has a forbidden type" % (h[:12], k))
        elif isinstance(v, str) and not PRINTABLE_RE.match(v):
            # the site writes printable ASCII only; also keeps control characters out of the terminal
            errs.append("%s: field %r contains non-printable characters" % (h[:12], k))
    if errs:
        return None, errs
    kind = rec.get("kind")
    want = ENTRY_KEYS if kind == "entry" else CLOSE_KEYS if kind == "close" else None
    if want is None:
        return None, errs + ["%s: unknown kind %r" % (h[:12], kind)]
    if set(rec) != want:
        errs.append("%s: unexpected field set (missing %s, extra %s)" % (h[:12], sorted(want - set(rec)), sorted(set(rec) - want)))
        return None, errs
    if rec["v"] != 1 or rec["by"] != "AlicjaLab":
        errs.append("%s: unsupported record version/issuer" % h[:12])
    if not isinstance(rec["seq"], int) or rec["seq"] < 1 or not isinstance(rec["signal_id"], int):
        errs.append("%s: bad seq/signal_id" % h[:12])
    if rec["side"] not in ("LONG", "SHORT") or not _valid_time(rec["time"]):
        errs.append("%s: bad side/time" % h[:12])
    if kind == "entry":
        for k in ("entry", "stop"):
            if rec[k] is not None and not (isinstance(rec[k], str) and NUM_RE.match(rec[k]) and Decimal(rec[k]) > 0):
                errs.append("%s: bad price %s" % (h[:12], k))
        if rec["entry"] is None:
            errs.append("%s: entry price missing" % h[:12])
    else:
        if not (isinstance(rec["entry_sha256"], str) and SHA_RE.match(rec["entry_sha256"])):
            errs.append("%s: bad entry_sha256" % h[:12])
        if rec["outcome"] not in OUTCOMES:
            errs.append("%s: bad outcome" % h[:12])
        if rec["result_r"] is not None and not (isinstance(rec["result_r"], str) and RR_RE.match(rec["result_r"])):
            errs.append("%s: bad result_r" % h[:12])
        if rec["exit"] is not None and not (isinstance(rec["exit"], str) and NUM_RE.match(rec["exit"])):
            errs.append("%s: bad exit" % h[:12])
    return rec, errs


def implied_r(entry, close):
    """R from published prices: side * (exit - entry) / |entry - stop|  (stop = initial stop in the entry record)."""
    e, s, x = dec(entry.get("entry")), dec(entry.get("stop")), dec(close.get("exit"))
    if e is None or s is None or x is None or e == s:
        return None
    side = 1 if entry["side"] == "LONG" else -1
    return float(side * (x - e) / abs(e - s))


def load_bundle(path):
    """-> (hashes, raw records {h: bytes}, proofs {h: bytes}, hidden_meta, index)."""
    jdir = os.path.join(path, "journal")
    if not os.path.isdir(jdir):
        jdir = path
    idx = {}
    ip = os.path.join(path, "index.json")
    if os.path.isfile(ip):
        with open(ip, encoding="utf-8") as f:
            idx = json.load(f)
    raws, proofs = {}, {}
    for fn in sorted(os.listdir(jdir)):
        m = re.match(r"^([0-9a-f]{64})\.(json|ots)$", fn)
        if not m:
            continue
        with open(os.path.join(jdir, fn), "rb") as f:
            (raws if m.group(2) == "json" else proofs)[m.group(1)] = f.read()
    if not isinstance(idx, dict):
        idx = {}
    hl = idx.get("hashes")
    hashes = [str(h) for h in hl] if isinstance(hl, list) and hl else sorted(set(raws) | set(proofs))
    # index.json is just a downloaded file: keep only well-formed metadata of listed fingerprints
    hm = idx.get("hidden_meta")
    listed = set(hashes)
    hidden = {}
    for h, m in (hm.items() if isinstance(hm, dict) else ()):
        if h in listed and isinstance(m, dict):
            hidden[h] = {k: m.get(k) if _is_int(m.get(k)) else None for k in ("n", "sig")}
            hidden[h]["kind"] = m.get("kind") if m.get("kind") in ("entry", "close") else None
    return hashes, raws, proofs, hidden, idx


def verify_bundle(path, oracle=None, r_tol=0.05, partial=False):
    hashes, raws, proofs, hidden, idx = load_bundle(path)
    rep = Report()
    rep.stats["source"] = idx.get("source", path)
    rep.stats["fetched_at"] = idx.get("fetched_at")
    dp = idx.get("download_problems")
    for p in dp if isinstance(dp, list) else []:
        rep.fail("download: %s" % p)
    if not hashes:
        rep.fail("the journal is empty: no fingerprints were found (page layout changed or download failed?)")
    if len(set(hashes)) != len(hashes):
        rep.fail("the journal lists the same fingerprint twice")
    recs = {}
    for h in hashes:
        if h in raws:
            rec, errs = check_record(h, raws[h])
            for e in errs:
                rep.fail(e)
            if rec is not None and not errs:
                recs[h] = rec
    # --- numbering: 1..N, unique, no gaps -------------------------------------------------------
    seqs = {}
    for h, r in recs.items():
        seqs.setdefault(r["seq"], []).append(h)
    for h, m in hidden.items():
        if isinstance(m.get("n"), int):
            seqs.setdefault(m["n"], []).append(h)
    for n, hs in seqs.items():
        if len(hs) > 1:
            rep.fail("seq %d is used by %d different records" % (n, len(hs)))
    nmax = max(seqs) if seqs else 0
    gaps = [n for n in range(1, nmax + 1) if n not in seqs]
    unknown = [h for h in hashes if h not in recs and h not in hidden]
    if gaps and not partial:
        rep.fail("missing journal numbers (deleted or not downloaded): %s" % _short(gaps))
    rep.stats.update(records=len(hashes), visible=len(recs), hidden=len(hidden), seq_max=nmax, gaps=len(gaps),
                     entries=sum(1 for r in recs.values() if r["kind"] == "entry") + sum(1 for m in hidden.values() if m.get("kind") == "entry"),
                     closes=sum(1 for r in recs.values() if r["kind"] == "close") + sum(1 for m in hidden.values() if m.get("kind") == "close"))
    if unknown:
        (rep.warn if partial else rep.fail)("%d fingerprints have neither a record nor metadata" % len(unknown))
    # --- entry <-> close links ----------------------------------------------------------------
    entries = {r["signal_id"]: (h, r) for h, r in recs.items() if r["kind"] == "entry"}
    # /ots/index.json does not reveal the signal number of a hidden entry: count those by fingerprint
    hidden_entry_sigs = {m["sig"] if m.get("sig") is not None else h for h, m in hidden.items() if m.get("kind") == "entry"}
    if len(entries) != sum(1 for r in recs.values() if r["kind"] == "entry"):
        rep.fail("a signal has more than one entry record")
    closes = {}
    for h, r in recs.items():
        if r["kind"] != "close":
            continue
        if r["signal_id"] in closes:
            rep.fail("signal %d has more than one close record" % r["signal_id"])
        closes[r["signal_id"]] = (h, r)
        e = entries.get(r["signal_id"])
        if not e:
            if not partial:
                rep.fail("close record #%d (signal %d) has no visible entry record" % (r["seq"], r["signal_id"]))
            continue
        eh, er = e
        if r["entry_sha256"] != eh:
            rep.fail("close #%d: entry_sha256 does not point to the entry record of signal %d" % (r["seq"], r["signal_id"]))
        for k in ("signal", "pair", "side"):
            if r[k] != er[k]:
                rep.fail("close #%d: %s differs from the entry record" % (r["seq"], k))
        if r["seq"] <= er["seq"]:
            rep.fail("close #%d is numbered before its entry #%d" % (r["seq"], er["seq"]))
        if ts(r["time"]) < ts(er["time"]):
            rep.fail("close #%d is dated before its entry" % r["seq"])
    # --- OpenTimestamps proofs and Bitcoin ----------------------------------------------------
    anchor = {}   # h -> (height, block time)
    pending, queued, unchecked = [], [], []
    warned = set()
    for h in hashes:
        if h not in proofs:
            queued.append(h)
            continue
        try:
            digest, atts = parse_detached(proofs[h])
        except OtsError as e:
            rep.fail("%s.ots: %s" % (h[:12], e))
            continue
        if digest.hex() != h:
            rep.fail("%s.ots proves a different fingerprint" % h[:12])
            continue
        best = None
        for msg, kind, val in atts:
            if kind != "bitcoin":
                continue
            if oracle is None:
                unchecked.append((h, val))
                continue
            b = oracle.block(val)
            if b.get("errors") and not b.get("missing") and val not in warned:
                warned.add(val)
                rep.warn("block %d: confirmed by %s only; other header sources failed (%s)" % (val, ", ".join(b.get("sources") or []), "; ".join(b["errors"])[:200]))
            if b.get("missing"):
                rep.warn("block %d: no header source answered (%s)" % (val, "; ".join(b["errors"])[:200]))
                unchecked.append((h, val))
            elif b.get("conflict"):
                rep.fail("block %d: header sources disagree about the block hash" % val)
            elif b["merkle"] != msg:
                rep.fail("%s.ots: Merkle root of block %d does NOT match the proof" % (h[:12], val))
            elif best is None or val < best[0]:
                best = (val, b["time"])
        if best:
            anchor[h] = best
        elif not any(k == "bitcoin" for _, k, _ in atts):
            pending.append(h)
    rep.stats.update(anchored=len(anchor), pending=len(pending), queued=len(queued),
                     unchecked=len({h for h, _ in unchecked}))
    if anchor:
        hs = sorted(v[0] for v in anchor.values())
        tt = sorted(v[1] for v in anchor.values())
        rep.stats.update(block_min=hs[0], block_max=hs[-1], btime_min=tt[0], btime_max=tt[-1])
    if oracle is not None:
        rep.stats["header_sources"] = sorted({s for b in oracle.cache.values() for s in b.get("sources", [])})
    # record time must not be later than the block that anchors it
    for h, (hgt, bt) in anchor.items():
        r = recs.get(h)
        if r and ts(r["time"]) > bt + CLOCK_SLACK:
            rep.fail("record #%d claims a time after the Bitcoin block %d that contains it" % (r["seq"], hgt))
    # numbering follows anchoring order (batches are formed in seq order)
    order = sorted((recs[h]["seq"], anchor[h][0]) for h in anchor if h in recs)
    for (s1, b1), (s2, b2) in zip(order, order[1:]):
        if b2 < b1:
            rep.warn("record #%d is anchored in an earlier block (%d) than #%d (%d)" % (s2, b2, s1, b1))
            break
    lags = [anchor[h][1] - ts(recs[h]["time"]) for h in anchor if h in recs]
    if lags:
        lags.sort()
        rep.stats["lag_median_h"] = round(lags[len(lags) // 2] / 3600, 1)
        rep.stats["lag_max_h"] = round(lags[-1] / 3600, 1)
    # --- entry proven before the outcome, results vs prices -----------------------------------
    pre_ok, pre_n, r_ok, r_n, r_bad = 0, 0, 0, 0, []
    res = {"closed": 0, "win": 0, "loss": 0, "be": 0, "cancelled": 0, "no_r": 0, "sum_r": Decimal("0")}
    for sid, (ch, c) in sorted(closes.items()):
        e = entries.get(sid)
        if c["outcome"] == "cancelled":
            res["cancelled"] += 1
            if c["exit"] is not None or c["result_r"] is not None:
                rep.fail("close #%d: cancelled signal has a result" % c["seq"])
        else:
            rr = dec(c["result_r"]) if c["result_r"] is not None else None
            if rr is None:
                res["no_r"] += 1
                if c["outcome"] != "closed":
                    rep.fail("close #%d: outcome %s without result_r" % (c["seq"], c["outcome"]))
            else:
                res["closed"] += 1
                res["sum_r"] += rr
                exp = "profit" if rr >= Decimal("0.01") else "loss" if rr <= Decimal("-0.01") else None
                if c["outcome"] == "breakeven":
                    ok = abs(rr) <= Decimal("0.01")
                else:
                    ok = c["outcome"] == exp
                if not ok:
                    rep.fail("close #%d: outcome %s contradicts result %sR" % (c["seq"], c["outcome"], c["result_r"]))
                res["win" if c["outcome"] == "profit" else "loss" if c["outcome"] == "loss" else "be"] += 1
                if e:
                    ir = implied_r(e[1], c)
                    if ir is not None:
                        r_n += 1
                        if abs(ir - float(rr)) <= r_tol + 0.005:
                            r_ok += 1
                        else:
                            r_bad.append("#%d signal %d: published %sR, prices give %+.2fR" % (c["seq"], sid, c["result_r"], ir))
        if e and e[0] in anchor:
            pre_n += 1
            if anchor[e[0]][1] < ts(c["time"]):
                pre_ok += 1
        elif e:
            pre_n += 1
    for m in r_bad:
        rep.warn("R differs from entry/stop/exit by more than %.2fR (fees, partial exits or a moved stop?): %s" % (r_tol, m))
    res["sum_r"] = float(res["sum_r"])
    rep.stats.update(pre_ok=pre_ok, pre_n=pre_n, r_ok=r_ok, r_n=r_n, results=res,
                     open_signals=sum(1 for s in entries if s not in closes) + len(hidden_entry_sigs))
    return rep


def _short(ns):
    return ", ".join(str(n) for n in ns[:20]) + (" ..." if len(ns) > 20 else "")


def render(rep):
    s = rep.stats
    L = ["AlicjaLab signal journal - independent verification", "source: %s%s" % (s.get("source"), (" (downloaded %s)" % s["fetched_at"]) if s.get("fetched_at") else "")]
    L.append("records: %d (%d entries, %d closes); %d public, %d hidden until the trade closes (fingerprint only)"
             % (s["records"], s["entries"], s["closes"], s["visible"], s["hidden"]))
    L.append("numbering: 1..%d, %s" % (s["seq_max"], "no gaps, no duplicates" if not s["gaps"] else "%d MISSING" % s["gaps"]))
    if s.get("anchored"):
        L.append("bitcoin: %d records anchored in blocks %d..%d (%s .. %s), checked against %s"
                 % (s["anchored"], s["block_min"], s["block_max"], iso(s["btime_min"]), iso(s["btime_max"]), ", ".join(s.get("header_sources") or ["-"])))
        L.append("         record -> block delay: median %sh, max %sh" % (s.get("lag_median_h"), s.get("lag_max_h")))
    L.append("not yet in Bitcoin: %d pending at calendars, %d queued (no .ots yet)%s"
             % (s["pending"], s["queued"], ", %d attested but not checked" % s["unchecked"] if s["unchecked"] else ""))
    L.append("entry anchored in Bitcoin before the close: %d/%d closed signals" % (s["pre_ok"], s["pre_n"]))
    r = s["results"]
    L.append("results: %d closed with R, total %+.2fR (%d profit, %d loss, %d breakeven), %d cancelled, %d still open"
             % (r["closed"], r["sum_r"], r["win"], r["loss"], r["be"], r["cancelled"], s["open_signals"]))
    L.append("R vs entry/stop/exit: %d/%d consistent" % (s["r_ok"], s["r_n"]))
    for w in rep.warns:
        L.append("WARN  " + w)
    for f in rep.fails:
        L.append("FAIL  " + f)
    if rep.ok and s.get("records") and not s.get("anchored"):
        L.append("VERDICT: INCOMPLETE - no failures, but no record has been checked against a Bitcoin block yet.")
    elif rep.ok and s.get("unchecked"):
        L.append("VERDICT: INCOMPLETE - no failures, but %d record(s) attested to Bitcoin were not checked against block headers." % s["unchecked"])
    elif rep.ok:
        L.append("VERDICT: OK - every downloaded record matches its fingerprint; records anchored in Bitcoin were not edited after their block time.")
    else:
        L.append("VERDICT: FAILED - %d problem(s), see FAIL lines." % len(rep.fails))
    L.append("Note: a timestamp proves WHEN a record existed and that it was not changed - not that the signals are profitable.")
    # index.json (source, download problems) is not trusted: no control characters reach the terminal
    return "\n".join(_SAFE_RE.sub("?", x) for x in L)
