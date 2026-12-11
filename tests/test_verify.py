import copy
import hashlib
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from alicja_verify.btc import EsploraSource, HeaderOracle, StaticSource
from alicja_verify.cli import main
from alicja_verify.fetch import download
from alicja_verify.journal import canon, implied_r, render, verify_bundle
from alicja_verify.net import Http
from alicja_verify.ots import OtsError, parse_detached
from tests.sitemock import FIX, Site

BLOCKS = os.path.join(FIX, "blocks.json")


def _rb(p):
    with open(p, "rb") as f:
        return f.read()


def _wb(p, b):
    with open(p, "wb") as f:
        f.write(b)


def _jl(p):
    return json.loads(_rb(p))


def _jd(o, p):
    _wb(p, json.dumps(o).encode())


def oracle():
    return HeaderOracle([StaticSource(BLOCKS)])


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        with Site() as s:
            download(Http(allow_http=True), s.base, self.tmp, log=lambda m: None)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def jpath(self, h, ext="json"):
        return os.path.join(self.tmp, "journal", "%s.%s" % (h, ext))

    def find(self, **kw):
        for fn in os.listdir(os.path.join(self.tmp, "journal")):
            if fn.endswith(".json"):
                r = _jl(os.path.join(self.tmp, "journal", fn))
                if all(r.get(k) == v for k, v in kw.items()):
                    return fn[:-5], r
        raise KeyError(kw)

    def replace_record(self, old_h, rec):
        """Rewrite a record the way a forger would: new bytes, new hash, same position in the index."""
        raw = canon(rec)
        h = hashlib.sha256(raw).hexdigest()
        os.remove(self.jpath(old_h))
        _wb(self.jpath(h), raw)
        if os.path.exists(self.jpath(old_h, "ots")):
            os.rename(self.jpath(old_h, "ots"), self.jpath(h, "ots"))
        ip = os.path.join(self.tmp, "index.json")
        idx = _jl(ip)
        idx["hashes"] = [h if x == old_h else x for x in idx["hashes"]]
        _jd(idx, ip)
        return h


class TestHappyPath(Base):
    def test_full_journal_ok(self):
        rep = verify_bundle(self.tmp, oracle())
        self.assertEqual(rep.fails, [], rep.fails)
        s = rep.stats
        self.assertEqual((s["records"], s["visible"], s["hidden"], s["seq_max"], s["gaps"]), (10, 9, 1, 10, 0))
        self.assertEqual((s["anchored"], s["pending"], s["queued"]), (8, 1, 1))
        self.assertEqual((s["block_min"], s["block_max"]), (900000, 900042))
        self.assertEqual((s["pre_ok"], s["pre_n"], s["r_ok"], s["r_n"]), (3, 3, 2, 2))
        r = s["results"]
        self.assertEqual((r["closed"], r["win"], r["loss"], r["cancelled"]), (2, 1, 1, 1))
        self.assertAlmostEqual(r["sum_r"], 1.0)

    def test_hidden_record_only_fingerprint(self):
        idx = _jl(os.path.join(self.tmp, "index.json"))
        self.assertEqual(len(idx["hidden_meta"]), 1)
        (h, m), = idx["hidden_meta"].items()
        # /ots/index.json gives a hidden record only its number, kind and fingerprint (no signal number)
        self.assertEqual((m["n"], m["kind"], m["sig"]), (8, "entry", None))
        self.assertEqual(idx["list_source"], "index")
        self.assertFalse(os.path.exists(self.jpath(h)))
        self.assertTrue(os.path.exists(self.jpath(h, "ots")))

    def test_canonical_form_matches_site(self):
        for fn in os.listdir(os.path.join(self.tmp, "journal")):
            if fn.endswith(".json"):
                raw = _rb(os.path.join(self.tmp, "journal", fn))
                self.assertEqual(canon(json.loads(raw)), raw)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), fn[:-5])

    def test_ots_digest_is_record_hash(self):
        for fn in os.listdir(os.path.join(self.tmp, "journal")):
            if fn.endswith(".ots"):
                d, atts = parse_detached(_rb(os.path.join(self.tmp, "journal", fn)))
                self.assertEqual(d.hex(), fn[:-4])
                self.assertTrue(any(k in ("pending", "bitcoin") for _, k, _ in atts))

    def test_esplora_over_http(self):
        with Site() as s:
            o = HeaderOracle([EsploraSource(s.base + "/api", Http(allow_http=True))])
            rep = verify_bundle(self.tmp, o)
        self.assertEqual(rep.fails, [])
        self.assertEqual(rep.stats["anchored"], 8)

    def test_cli_run_end_to_end(self):
        with Site() as s:
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["run", "--base", s.base, "--allow-http", "--delay", "0", "--explorer", s.base + "/api"])
            ua = {u for _, u in s.requests}
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("VERDICT: OK", out.getvalue())
        self.assertTrue(all(u.startswith("alicja-verify/") for u in ua))

    def test_cli_record(self):
        h, _ = self.find(kind="entry", signal_id=101)
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["record", self.jpath(h), self.jpath(h, "ots"), "--headers-file", BLOCKS])
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("existed before Bitcoin block 900000", out.getvalue())

    def test_unchecked_is_incomplete(self):
        with Site() as s:
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["verify", self.tmp, "--explorer", s.base + "/nothing-here", "--allow-http", "--delay", "0"])
        self.assertEqual(code, 3, out.getvalue())
        self.assertIn("INCOMPLETE", out.getvalue())


class TestTampering(Base):
    def test_edited_bytes_detected(self):
        h, _ = self.find(kind="entry", signal_id=101)
        raw = _rb(self.jpath(h)).replace(b'"stop":"58800"', b'"stop":"59400"')
        _wb(self.jpath(h), raw)
        rep = verify_bundle(self.tmp, oracle())
        self.assertTrue(any("altered" in f for f in rep.fails), rep.fails)

    def test_rewritten_record_breaks_proof_and_link(self):
        h, r = self.find(kind="entry", signal_id=102)
        r = dict(r, stop="3030")
        self.replace_record(h, r)
        rep = verify_bundle(self.tmp, oracle())
        self.assertTrue(any("proves a different fingerprint" in f for f in rep.fails), rep.fails)
        self.assertTrue(any("entry_sha256" in f for f in rep.fails), rep.fails)

    def test_deleted_record_is_a_gap(self):
        h, r = self.find(kind="close", signal_id=102)
        os.remove(self.jpath(h))
        os.remove(self.jpath(h, "ots"))
        ip = os.path.join(self.tmp, "index.json")
        idx = _jl(ip)
        idx["hashes"].remove(h)
        _jd(idx, ip)
        rep = verify_bundle(self.tmp, oracle())
        self.assertTrue(any("missing journal numbers" in f and "5" in f for f in rep.fails), rep.fails)
        self.assertTrue(verify_bundle(self.tmp, oracle(), partial=True).ok)

    def test_wrong_block_merkle_root(self):
        b = _jl(BLOCKS)
        hdr = bytearray.fromhex(b["900000"]["header"])
        hdr[40] ^= 1
        from alicja_verify.ots import sha256d
        b["900000"] = {"hash": sha256d(bytes(hdr))[::-1].hex(), "header": hdr.hex()}
        rep = verify_bundle(self.tmp, HeaderOracle([StaticSource(b)]))
        self.assertTrue(any("does NOT match" in f for f in rep.fails), rep.fails)

    def test_header_not_matching_hash_is_rejected(self):
        b = _jl(BLOCKS)
        b["900000"] = dict(b["900000"], hash="00" * 32)
        rep = verify_bundle(self.tmp, HeaderOracle([StaticSource(b)]))
        self.assertTrue(rep.ok)  # not a forgery proof, but nothing is counted as anchored there
        self.assertEqual(rep.stats["unchecked"], 3)
        self.assertTrue(any("does not hash" in w for w in rep.warns), rep.warns)

    def test_sources_disagree(self):
        b = copy.deepcopy(_jl(BLOCKS))
        hdr = bytearray.fromhex(b["900042"]["header"])
        hdr[79] ^= 1  # other nonce -> other hash, same merkle root
        from alicja_verify.ots import sha256d
        b["900042"] = {"hash": sha256d(bytes(hdr))[::-1].hex(), "header": hdr.hex()}
        rep = verify_bundle(self.tmp, HeaderOracle([StaticSource(BLOCKS, "a"), StaticSource(b, "b")]))
        self.assertTrue(any("disagree" in f for f in rep.fails), rep.fails)

    def test_r_mismatch_warns_and_outcome_contradiction_fails(self):
        h, r = self.find(kind="close", signal_id=101)
        self.replace_record(h, dict(r, result_r="+1.50"))
        rep = verify_bundle(self.tmp, None)
        self.assertTrue(any("R differs" in w for w in rep.warns), rep.warns)
        h, r = self.find(kind="close", signal_id=101)
        self.replace_record(h, dict(r, result_r="-0.50"))
        rep = verify_bundle(self.tmp, None)
        self.assertTrue(any("contradicts" in f for f in rep.fails), rep.fails)

    def test_duplicate_seq(self):
        h, r = self.find(kind="entry", signal_id=104)
        self.replace_record(h, dict(r, seq=1))
        rep = verify_bundle(self.tmp, None)
        self.assertTrue(any("seq 1 is used" in f for f in rep.fails), rep.fails)

    def test_empty_journal_is_not_ok(self):
        ip = os.path.join(self.tmp, "index.json")
        idx = _jl(ip)
        idx["hashes"] = []
        _jd(idx, ip)
        shutil.rmtree(os.path.join(self.tmp, "journal"))
        os.makedirs(os.path.join(self.tmp, "journal"))
        rep = verify_bundle(self.tmp, oracle())
        self.assertFalse(rep.ok)
        self.assertTrue(any("empty" in f for f in rep.fails), rep.fails)

    def test_no_anchor_is_incomplete(self):
        for fn in os.listdir(os.path.join(self.tmp, "journal")):
            if fn.endswith(".ots"):
                os.remove(os.path.join(self.tmp, "journal", fn))
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["verify", self.tmp, "--headers-file", BLOCKS])
        self.assertEqual(code, 3, out.getvalue())
        self.assertIn("INCOMPLETE", out.getvalue())

    def test_control_characters_rejected(self):
        h, r = self.find(kind="entry", signal_id=101)
        self.replace_record(h, dict(r, pair="BTC\x1b[2JUSDT"))
        rep = verify_bundle(self.tmp, None)
        self.assertTrue(any("non-printable" in f for f in rep.fails), rep.fails)


class TestOtsParser(unittest.TestCase):
    def one(self):
        d = os.path.join(FIX, "journal")
        fn = next(f for f in sorted(os.listdir(d)) if f.endswith(".ots"))
        return _rb(os.path.join(d, fn))

    def test_bad_magic(self):
        with self.assertRaises(OtsError):
            parse_detached(b"x" + self.one()[1:])

    def test_trailing_bytes(self):
        with self.assertRaises(OtsError):
            parse_detached(self.one() + b"\x00")

    def test_truncated(self):
        with self.assertRaises(OtsError):
            parse_detached(self.one()[:-3])

    def test_pending_uri_with_control_chars_rejected(self):
        from alicja_verify.ots import MAGIC, TAG_PENDING
        def mk(uri):
            payload = bytes([len(uri)]) + uri
            return MAGIC + b"\x01\x08" + b"\x11" * 32 + b"\x00" + TAG_PENDING + bytes([len(payload)]) + payload
        with self.assertRaises(OtsError):
            parse_detached(mk(b"https://x\x1b[2J"))
        self.assertEqual(parse_detached(mk(b"https://a.pool.x"))[1][0][1:], ("pending", "https://a.pool.x"))

    def test_implied_r(self):
        e = {"entry": "3000", "stop": "3060", "side": "SHORT"}
        self.assertAlmostEqual(implied_r(e, {"exit": "2880"}), 2.0)
        self.assertIsNone(implied_r(dict(e, stop=None), {"exit": "2880"}))


class TestReview2(Base):
    def test_impossible_date_is_a_failure_not_a_crash(self):
        h, r = self.find(kind="entry", signal_id=101)
        self.replace_record(h, dict(r, time="2026-13-45T25:00:00Z"))
        rep = verify_bundle(self.tmp, oracle())
        self.assertTrue(any("bad side/time" in f for f in rep.fails), rep.fails)

    def test_malformed_index_metadata_and_escapes(self):
        ip = os.path.join(self.tmp, "index.json")
        idx = _jl(ip)
        (h, m), = idx["hidden_meta"].items()
        idx["hidden_meta"] = {h: {"n": [1], "sig": {"x": 1}, "kind": "entry"}, "f" * 64: "junk"}
        idx["download_problems"] = ["evil \x1b[2J text"]
        idx["source"] = "x\x1b]0;pwned\x07"
        _jd(idx, ip)
        rep = verify_bundle(self.tmp, oracle())   # must not crash
        self.assertFalse(rep.ok)
        self.assertNotIn("\x1b", render(rep))
        self.assertTrue(any("missing journal numbers" in f for f in rep.fails), rep.fails)

    def test_hidden_record_is_not_a_gap(self):
        rep = verify_bundle(self.tmp, oracle())
        self.assertEqual((rep.stats["hidden"], rep.stats["gaps"]), (1, 0))
        self.assertFalse(any("hidden" in f or "neither" in f for f in rep.fails + rep.warns), rep.fails + rep.warns)

    def test_no_bitcoin_exit_code_matches_verdict(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["verify", self.tmp, "--no-bitcoin"])
        self.assertIn("INCOMPLETE", out.getvalue())
        self.assertEqual(code, 3)

    def test_json_output_is_one_document(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["verify", self.tmp, "--headers-file", BLOCKS, "--json", "--cross-check"])
        d = json.loads(out.getvalue())
        self.assertEqual((code, d["ok"], d["complete"]), (0, True, True))

    def test_bad_lang_rejected(self):
        with self.assertRaises(SystemExit):
            with redirect_stderr(io.StringIO()):
                main(["fetch", self.tmp, "--lang", "../x"])


class TestIndex(unittest.TestCase):
    """Site 1.10.28+: the list of records comes from /ots/index.json; older sites: from the /audit pages."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def fetch(self, **kw):
        with Site(**kw) as s:
            download(Http(allow_http=True), s.base, self.tmp, log=lambda m: None)
            return s.requests

    def test_index_used_no_html_crawl(self):
        reqs = self.fetch()
        self.assertFalse(any(p.startswith("/en/audit") for p, _ in reqs), reqs)
        self.assertFalse(any(p.startswith("/api/ots") for p, _ in reqs), reqs)
        idx = _jl(os.path.join(self.tmp, "index.json"))
        self.assertEqual([_jl(os.path.join(self.tmp, "journal", h + ".json"))["seq"] for h in idx["hashes"][:3]], [1, 2, 3])
        rep = verify_bundle(self.tmp, oracle())
        self.assertEqual(rep.fails, [], rep.fails)
        self.assertEqual((rep.stats["records"], rep.stats["hidden"], rep.stats["gaps"]), (10, 1, 0))

    def test_index_paging(self):
        import alicja_verify.fetch as F
        old = F.INDEX_LIMIT
        F.INDEX_LIMIT = 3
        try:
            reqs = self.fetch()
        finally:
            F.INDEX_LIMIT = old
        froms = [p for p, _ in reqs if p.startswith("/ots/index.json")]
        self.assertEqual(froms, ["/ots/index.json?from=%d&limit=3" % n for n in (1, 4, 7, 10)])
        self.assertEqual(verify_bundle(self.tmp, oracle()).fails, [])

    def test_fallback_to_audit_pages(self):
        reqs = self.fetch(index=False)
        self.assertTrue(any(p.startswith("/en/audit") for p, _ in reqs))
        idx = _jl(os.path.join(self.tmp, "index.json"))
        self.assertEqual(idx["list_source"], "audit")
        (h, m), = idx["hidden_meta"].items()
        self.assertEqual((m["n"], m["kind"], m["sig"]), (8, "entry", 105))
        rep = verify_bundle(self.tmp, oracle())
        self.assertEqual(rep.fails, [], rep.fails)
        self.assertEqual(rep.stats["open_signals"], self._open_signals_index())

    def _open_signals_index(self):
        d = tempfile.mkdtemp()
        try:
            with Site() as s:
                download(Http(allow_http=True), s.base, d, log=lambda m: None)
            return verify_bundle(d, oracle()).stats["open_signals"]
        finally:
            shutil.rmtree(d)

    def test_index_dropping_a_record_is_a_gap(self):
        def drop(doc):
            doc["items"] = [i for i in doc["items"] if i["n"] != 5]
            return doc
        self.fetch(index_hook=drop)
        rep = verify_bundle(self.tmp, oracle())
        self.assertTrue(any("missing journal numbers" in f for f in rep.fails), rep.fails)

    def test_index_loop_and_junk_rejected(self):
        for hook in (lambda d: dict(d, next=d["from"]),
                     lambda d: dict(d, next=True),
                     lambda d: dict(d, v=2),
                     lambda d: dict(d, items=[{"n": 1, "h": "../x"}]),
                     lambda d: dict(d, items=d["items"] + d["items"][:1]),
                     lambda d: dict(d, v=True),
                     lambda d: dict(d, items=[dict(i, n=str(i["n"])) for i in d["items"]]),
                     lambda d: dict(d, items=[dict(i, n=1) for i in d["items"]]),
                     lambda d: dict(d, items=list(reversed(d["items"]))),
                     lambda d: dict(d, items=[dict(i, n=i["n"] + 1000) for i in d["items"]], next=d["from"] + 1)):
            with self.assertRaises(RuntimeError):
                self.fetch(index_hook=hook)

    def test_hidden_entries_counted_as_open_without_signal_numbers(self):
        self.fetch()
        ip = os.path.join(self.tmp, "index.json")
        idx = _jl(ip)
        (h, m), = idx["hidden_meta"].items()
        # a second hidden entry (as if another record were hidden): both count as open signals
        h2 = "e" * 64
        idx["hashes"].append(h2)
        idx["hidden_meta"][h2] = {"n": 11, "sig": None, "kind": "entry"}
        _jd(idx, ip)
        before = verify_bundle(self.tmp, oracle(), partial=True).stats["open_signals"]
        del idx["hidden_meta"][h2]
        idx["hashes"].remove(h2)
        _jd(idx, ip)
        self.assertEqual(before, verify_bundle(self.tmp, oracle()).stats["open_signals"] + 1)

    def test_script_user_agent_allowed_on_journal_files_only(self):
        import urllib.request
        with Site() as s:
            for path, code in (("/ots/index.json", 200), ("/en/audit", 403)):
                req = urllib.request.Request(s.base + path, headers={"User-Agent": "curl/8.5.0"})
                try:
                    got = urllib.request.urlopen(req, timeout=5).status
                except urllib.error.HTTPError as e:
                    got = e.code
                self.assertEqual(got, code, path)


if __name__ == "__main__":
    unittest.main()
