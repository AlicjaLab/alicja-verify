"""Bitcoin block header sources.

The verifier never trusts an explorer's JSON: it downloads the raw 80-byte header,
checks that double-SHA256(header) equals the block hash the source reports for that
height, and reads the Merkle root and time from the header bytes itself.
What remains trusted is only "block <hash> is at height N of the main chain" —
cross-check it with several explorers or your own node (--bitcoin-cli).
"""
import json
import re
import shutil
import subprocess

from .ots import parse_header

HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX160 = re.compile(r"^[0-9a-f]{160}$")
DEFAULT_EXPLORERS = ["https://blockstream.info/api", "https://mempool.space/api"]


class HeaderError(RuntimeError):
    pass


class EsploraSource:
    """Esplora REST API (blockstream.info, mempool.space): /block-height/N and /block/<hash>/header."""

    def __init__(self, base, http):
        self.base = base.rstrip("/")
        self.http = http
        self.name = re.sub(r"^https?://", "", self.base)

    def header(self, height):
        st, body = self.http.get("%s/block-height/%d" % (self.base, height))
        h = body.decode("ascii", "replace").strip()
        if st != 200 or not HEX64.match(h):
            raise HeaderError("%s: no block hash for height %d (HTTP %s)" % (self.name, height, st))
        st, body = self.http.get("%s/block/%s/header" % (self.base, h))
        hx = body.decode("ascii", "replace").strip()
        if st != 200 or not HEX160.match(hx):
            raise HeaderError("%s: no header for block %s (HTTP %s)" % (self.name, h, st))
        return h, bytes.fromhex(hx)


class BitcoinCliSource:
    """Your own node: bitcoin-cli getblockhash / getblockheader <hash> false."""

    def __init__(self, cli="bitcoin-cli", extra=None):
        self.cmd = [shutil.which(cli) or cli] + list(extra or [])
        self.name = "bitcoin-cli"

    def _run(self, *args):
        try:
            return subprocess.run(self.cmd + list(args), capture_output=True, text=True, timeout=30, check=True).stdout.strip()
        except (OSError, subprocess.SubprocessError) as e:
            raise HeaderError("bitcoin-cli failed: %s" % e)

    def header(self, height):
        h = self._run("getblockhash", str(int(height)))
        hx = self._run("getblockheader", h, "false")
        if not HEX64.match(h) or not HEX160.match(hx):
            raise HeaderError("bitcoin-cli: unexpected output")
        return h, bytes.fromhex(hx)


class StaticSource:
    """Headers from a JSON file {"height": {"hash": ..., "header": ...}} (tests, air-gapped use)."""

    def __init__(self, path_or_dict, name="static"):
        if isinstance(path_or_dict, dict):
            self.d = path_or_dict
        else:
            with open(path_or_dict, encoding="utf-8") as f:
                self.d = json.load(f)
        self.name = name

    def header(self, height):
        x = self.d.get(str(height))
        if not x:
            raise HeaderError("%s: no header for height %d" % (self.name, height))
        return x["hash"], bytes.fromhex(x["header"])


class HeaderOracle:
    """Asks every source; each answer is checked (hash == sha256d(header)); all answers must agree."""

    def __init__(self, sources):
        self.sources = list(sources)
        self.cache = {}

    def block(self, height):
        """-> dict(height, hash, merkle(bytes, internal order), time, sources[list], errors[list])."""
        if height in self.cache:
            return self.cache[height]
        got, errors = [], []
        for s in self.sources:
            try:
                h, hdr = s.header(height)
                calc, merkle, t = parse_header(hdr)
                if calc != h:
                    raise HeaderError("%s: header does not hash to the reported block hash" % s.name)
                got.append((s.name, h, merkle, t))
            except Exception as e:  # one dead explorer must not abort the run
                errors.append(str(e))
        if not got:
            res = None
        elif len({g[1] for g in got}) != 1:
            res = {"height": height, "conflict": True, "sources": [g[0] for g in got], "errors": errors}
        else:
            res = {"height": height, "hash": got[0][1], "merkle": got[0][2], "time": got[0][3],
                   "sources": [g[0] for g in got], "errors": errors, "conflict": False}
        self.cache[height] = res if res is not None else {"height": height, "missing": True, "errors": errors}
        return self.cache[height]
