"""Command line: alicja-verify {fetch,verify,run,record}"""
import argparse
import json
import os
import re
import sys
import tempfile

from . import __version__
from .btc import DEFAULT_EXPLORERS, BitcoinCliSource, EsploraSource, HeaderOracle, StaticSource
from .fetch import download
from .journal import check_record, render, verify_bundle
from .net import Http, NetError
from .ots import OtsError, parse_detached

DEFAULT_BASE = "https://alicjalab.com"


def _oracle(a, http):
    if a.no_bitcoin:
        return None
    src = []
    if a.headers_file:
        src.append(StaticSource(a.headers_file, name=os.path.basename(a.headers_file)))
    if a.bitcoin_cli:
        src.append(BitcoinCliSource(a.bitcoin_cli))
    if not src or a.explorer:
        for e in a.explorer or DEFAULT_EXPLORERS:
            src.append(EsploraSource(e, http))
    return HeaderOracle(src)


def _cross_check(path, out=None):
    """Optional second, independent parser: python-opentimestamps (pip install opentimestamps-client)."""
    try:
        from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
        from opentimestamps.core.serialize import BytesDeserializationContext
        from opentimestamps.core.timestamp import DetachedTimestampFile
    except ImportError:
        print("cross-check skipped: python-opentimestamps is not installed", file=sys.stderr)
        return True
    from .journal import load_bundle
    _, _, proofs, _, _ = load_bundle(path)
    bad = 0
    for h, data in proofs.items():
        try:
            d = DetachedTimestampFile.deserialize(BytesDeserializationContext(data))
            theirs = sorted((a.height, m) for m, a in d.timestamp.all_attestations() if isinstance(a, BitcoinBlockHeaderAttestation))
            ours = sorted((v, m) for m, k, v in parse_detached(data)[1] if k == "bitcoin")
            same = d.file_digest.hex() == h and theirs == ours
        except Exception:  # malformed proof: either parser rejecting it counts as a mismatch
            same = False
        if not same:
            bad += 1
            print("cross-check MISMATCH for %s" % h, file=sys.stderr)
    print("cross-check with python-opentimestamps: %d proofs, %d mismatches" % (len(proofs), bad), file=out or sys.stdout)
    return bad == 0


def _verify(a, path, http):
    rep = verify_bundle(path, _oracle(a, http), r_tol=a.r_tol, partial=a.partial)
    ok = rep.ok
    s = rep.stats
    # same rule as the VERDICT line of render(): INCOMPLETE there <=> exit code 3 here (also with --no-bitcoin, like `record`)
    incomplete = ok and (s.get("unchecked", 0) > 0 or (s.get("records", 0) > 0 and not s.get("anchored")))
    if a.cross_check:
        # with --json stdout must stay a single JSON document
        ok = _cross_check(path, sys.stderr if a.json else None) and ok
    if a.json:
        print(json.dumps({"ok": ok, "complete": not incomplete, "fails": rep.fails, "warnings": rep.warns, "stats": rep.stats}, indent=1, default=str))
    else:
        print(render(rep))
    return 1 if not ok else 3 if incomplete else 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="alicja-verify", description="Independent verifier of the alicjalab.com signal journal (OpenTimestamps / Bitcoin).")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def net_opts(q):
        q.add_argument("--timeout", type=float, default=20.0)
        q.add_argument("--delay", type=float, default=0.6, help="seconds between requests (site limit: 120/min)")
        q.add_argument("--allow-http", action="store_true", help=argparse.SUPPRESS)  # local test servers only

    def ver_opts(q):
        q.add_argument("--explorer", action="append", help="Esplora API base (repeatable). Default: %s" % ", ".join(DEFAULT_EXPLORERS))
        q.add_argument("--bitcoin-cli", metavar="PATH", help="use your own node via bitcoin-cli")
        q.add_argument("--headers-file", help="JSON {height: {hash, header}} (offline / air-gapped)")
        q.add_argument("--no-bitcoin", action="store_true", help="skip block header checks")
        q.add_argument("--cross-check", action="store_true", help="also parse proofs with python-opentimestamps")
        q.add_argument("--r-tol", type=float, default=0.05, help="tolerance for R vs prices (default 0.05R)")
        q.add_argument("--partial", action="store_true", help="bundle is a subset: do not fail on numbering gaps")
        q.add_argument("--json", action="store_true", help="machine-readable output")

    f = sub.add_parser("fetch", help="download the public journal into a directory")
    f.add_argument("out")
    f.add_argument("--base", default=DEFAULT_BASE)
    f.add_argument("--lang", default="en")
    net_opts(f)
    v = sub.add_parser("verify", help="verify a downloaded bundle (or a directory of <sha256>.json/.ots files)")
    v.add_argument("bundle")
    net_opts(v)
    ver_opts(v)
    r = sub.add_parser("run", help="fetch into a temp dir and verify")
    r.add_argument("--base", default=DEFAULT_BASE)
    r.add_argument("--lang", default="en")
    r.add_argument("--keep", metavar="DIR", help="keep the bundle in DIR")
    net_opts(r)
    ver_opts(r)
    one = sub.add_parser("record", help="check one record file against its .ots proof")
    one.add_argument("json_file")
    one.add_argument("ots_file")
    net_opts(one)
    ver_opts(one)
    a = p.parse_args(argv)
    if getattr(a, "lang", None) is not None and not re.match(r"^[a-z]{2,3}$", a.lang):
        p.error("--lang must be a language code such as en, ru, pl")
    http = Http(timeout=a.timeout, delay=a.delay, allow_http=a.allow_http)
    log = lambda m: print(m, file=sys.stderr)
    try:
        if a.cmd == "fetch":
            idx = download(http, a.base, a.out, a.lang, log)
            log("saved %d records to %s (%d problems)" % (len(idx["hashes"]), a.out, len(idx["download_problems"])))
            return 0
        if a.cmd == "verify":
            return _verify(a, a.bundle, http)
        if a.cmd == "run":
            if a.keep:
                download(http, a.base, a.keep, a.lang, log)
                return _verify(a, a.keep, http)
            with tempfile.TemporaryDirectory() as d:
                download(http, a.base, d, a.lang, log)
                return _verify(a, d, http)
        if a.cmd == "record":
            with open(a.json_file, "rb") as fh:
                raw = fh.read()
            with open(a.ots_file, "rb") as fh:
                digest, atts = parse_detached(fh.read())
            h = digest.hex()
            rec, errs = check_record(h, raw)
            for e in errs:
                print("FAIL  " + e)
            oracle = _oracle(a, http)
            good = not errs
            checked = 0
            for msg, kind, val in atts:
                if kind == "pending":
                    print("pending at calendar %s" % val)
                elif kind == "bitcoin":
                    b = oracle.block(val) if oracle else None
                    if not b:
                        print("attested to Bitcoin block %d (not checked)" % val)
                    elif b.get("missing") or b.get("conflict"):
                        print("block %d: could not get an agreed header" % val)
                        good = False
                    elif b["merkle"] == msg:
                        from .journal import iso
                        checked += 1
                        print("OK: record %s existed before Bitcoin block %d (%s), checked against %s" % (h[:16], val, iso(b["time"]), ", ".join(b["sources"])))
                    else:
                        print("FAIL  block %d Merkle root does not match the proof" % val)
                        good = False
            if rec:
                print("record: #%d %s signal %d %s %s" % (rec["seq"], rec["kind"], rec["signal_id"], rec["pair"], rec["side"]))
            if not good:
                return 1
            if not checked:
                print("INCOMPLETE: no Bitcoin attestation was checked (proof still pending, or --no-bitcoin)")
                return 3
            return 0
    except (NetError, OtsError, OSError, RuntimeError, ValueError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    return 2
