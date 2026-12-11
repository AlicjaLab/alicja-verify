# alicja-verify

Independent, dependency-free verifier for the public signal journal of
[AlicjaLab](https://alicjalab.com/en/audit) — a crypto-futures signal service that
records every public signal twice (at entry and at close) and timestamps each record
in the Bitcoin blockchain via [OpenTimestamps](https://opentimestamps.org).

You should not have to trust the site to check its track record. This tool downloads
the journal, recomputes everything locally and tells you what holds:

```
AlicjaLab signal journal - independent verification
source: https://alicjalab.com (downloaded 2026-12-11T10:00:00Z)
records: 10 (6 entries, 3 closes); 9 public, 1 hidden until the trade closes (fingerprint only)
numbering: 1..10, no gaps, no duplicates
bitcoin: 8 records anchored in blocks 900000..900042 (...), checked against blockstream.info/api, mempool.space/api
not yet in Bitcoin: 1 pending at calendars, 1 queued (no .ots yet)
entry anchored in Bitcoin before the close: 3/3 closed signals
results: 2 closed with R, total +1.00R (1 profit, 1 loss, 0 breakeven), 1 cancelled, 3 still open
R vs entry/stop/exit: 2/2 consistent
VERDICT: OK - every downloaded record matches its fingerprint; records anchored in Bitcoin were not edited after their block time.
```
(output on the test fixture; block numbers there are fake)

## Quick start

Python 3.9+; no third-party packages.

```sh
git clone https://github.com/AlicjaLab/alicja-verify && cd alicja-verify
python -m alicja_verify run                      # download + verify (a few minutes: the tool is polite, ~1.6 req/s)
python -m alicja_verify fetch bundle/            # or: download once ...
python -m alicja_verify verify bundle/           # ... verify (again) offline except block headers
python -m alicja_verify verify bundle/ --bitcoin-cli bitcoin-cli   # headers from your own node
python -m alicja_verify record rec.json rec.json.ots               # a single record downloaded from /audit
```

Exit codes: `0` OK, `1` verification failed, `2` usage/network error,
`3` no failures, but the check is incomplete: some Bitcoin attestations could not be checked
(no header source answered, or `--no-bitcoin`), no record is in Bitcoin yet, or (`record`) the proof is still pending.
`--json` adds `"complete": false` in that case.
`--json` prints a machine-readable report.

## What exactly is verified

| # | Check | Fails when |
|---|-------|-----------|
| 1 | `sha256(record bytes) == fingerprint` for every public record | any byte of a record changed |
| 2 | record is canonical JSON (sorted keys, no spaces, ASCII, strings/ints/null only) with the exact v1 field set | the record was re-serialized or has extra/missing fields |
| 3 | journal numbers `seq` are `1..N`, unique, no gaps (hidden records are numbered via `/ots/index.json`, or `/api/ots` on older sites) | a record was deleted or inserted later with a reused number |
| 4 | each close record's `entry_sha256` is the fingerprint of that signal's entry record; same pair/side/signal; numbered and dated after the entry | the outcome was attached to a different/edited entry |
| 5 | each `.ots` proof commits to exactly that fingerprint; the Merkle path + calendar path leads to a Bitcoin attestation | proof belongs to another record |
| 6 | the attested value equals the Merkle root **inside the raw 80-byte block header**, and `sha256d(header)` equals the block hash reported for that height by every header source (they must agree) | the proof points to a block that does not contain it |
| 7 | a record's own `time` is not later than the block that contains it (2 h slack for Bitcoin clock rules) | back-dating |
| 8 | for every closed signal: the **entry record was in Bitcoin before the close time** (entry/stop/target fixed before the result was known) | reported as `k/n` |
| 9 | `outcome` agrees with `result_r` (profit > 0, loss < 0, breakeven ≈ 0, cancelled has no result) | contradiction |
| 10 | `result_r` vs `side × (exit − entry) / |entry − stop|` within `--r-tol` (default 0.05R) | **warning only**: the published R may include fees, a stop moved after entry or partial exits |

The summary also lists total R over all closed signals, **including losses**.

### Trust model

* Records and proofs come from the site, but nothing the site says is trusted: hashes, Merkle
  paths and OpenTimestamps operations are recomputed locally (`alicja_verify/ots.py`, ~200 lines).
* The only external fact needed is "block *H* of the Bitcoin main chain has hash *X*".
  By default it is taken from two independent public Esplora explorers
  (`blockstream.info/api`, `mempool.space/api`), which must agree; the header bytes are
  checked locally. With `--bitcoin-cli` it comes from your own node — then nothing is trusted.
* `--cross-check` additionally parses every proof with the reference library
  `python-opentimestamps` (`pip install opentimestamps-client`) and compares the attestations.
  You can also verify any single record with the official client:
  `ots verify -f record.json record.json.ots` (needs a Bitcoin node) or on opentimestamps.org.

## Where the data comes from (public endpoints only)

| URL | Content |
|-----|---------|
| `/ots/index.json?from=N&limit=M` | (site 1.10.28+) the list of all records in journal order, ≤ 500 per request: `{"v":1,"from":N,"next":M\|null,"items":[{"n","sig","kind","h","st","height"}]}`; a hidden record has only `n`, `kind`, `h` |
| `/<lang>/audit`, `/<lang>/audit?p=N` | (fallback when the site has no `/ots/index.json`) journal pages (25 signals per page); each record's fingerprint is in a `data-au-h="…"` attribute |
| `/<lang>/audit/<signal id>` | one signal |
| `/ots/<sha256>.json` | exact bytes of the canonical record. **404 while hidden**: open signals that guests can't see on /signals are shown only as a fingerprint until the trade closes |
| `/ots/<sha256>.ots` | OpenTimestamps proof (404 while queued, i.e. not yet sent to the calendars) |
| `/api/ots?h=<sha256>` | `{found, n, sig, kind, st, height}` — fallback only: hidden records on sites without `/ots/index.json` |

The downloader identifies itself as `alicja-verify/<version>`. Since site 1.10.28 the journal files,
`/ots/index.json` and `/api/ots` also answer generic clients (`curl`, `wget`, `python-requests`), so you can
check single records by hand; the HTML pages still reject them. It waits 0.6 s between requests
(site limit: 120 requests/minute for `/ots/`). The bundle is saved as
`index.json` + `journal/<sha256>.json|.ots`, so a verification can be repeated and shared.

## Record format (v1)

```json
{"by":"AlicjaLab","entry":"60000","kind":"entry","pair":"BTCUSDT","salt":"<16 random bytes hex>",
 "seq":1,"side":"LONG","signal":"Alicja L","signal_id":101,"stop":"58800","target":"trailing",
 "time":"2025-12-01T00:10:00Z","v":1}
{"by":"AlicjaLab","entry_sha256":"<fingerprint of the entry record>","exit":"62400","kind":"close",
 "outcome":"profit","pair":"BTCUSDT","result_r":"+2.00","salt":"…","seq":4,"side":"LONG",
 "signal":"Alicja L","signal_id":101,"time":"2025-12-01T11:06:40Z","v":1}
```

* prices are decimal strings (12 significant digits, no exponent); `target` is a price,
  `"trailing"` or `"hold_<N>d"`; `outcome` ∈ profit, loss, breakeven, cancelled, closed.
* `salt` makes hidden records impossible to guess from their fingerprint.
* Anchoring: new fingerprints (in `seq` order) form a Merkle tree — a left node gets
  `append(right) + sha256`, a right node `prepend(left) + sha256`, an unpaired node moves up
  unchanged. The root is submitted to public OpenTimestamps calendars. Each record's `.ots` =
  its Merkle path followed by the calendar proof, so every record is provable on its own.

## Limitations — read before drawing conclusions

* A timestamp proves **when** a record existed and that it was **not changed** afterwards.
  It does **not** prove that signals are profitable, that they were tradable at that price,
  or that future results will be similar.
* Coverage starts when the journal was switched on; earlier signals are not in it.
* Records not yet in Bitcoin (pending/queued, usually the last few hours) are only as good as the site's word.
* Records are linked by number (`seq`) and entry↔close hash links, not by a hash chain
  over all previous records. Deleting the newest records and never publishing them again
  is detectable only by someone who saw them before (keep your bundles and compare their `index.json` fingerprint lists).
* The tool checks the journal the site publishes; it cannot know about signals that were
  never published in the first place.
* Bitcoin block timestamps can deviate from real time by up to ~2 hours.

## Development

```sh
python -m unittest discover -s tests -t . -v
```

Tests run fully offline: `tests/sitemock.py` serves the fixture as a fake site + fake
Esplora explorer on 127.0.0.1 (with the same user-agent filter as the real site).
The fixture (`tests/fixtures/`) was produced by `tools/gen_fixture.php`, which runs the
site's own journal functions (canonical record, Merkle tree, `.ots` serialization) with
simulated calendars and fake block headers. No network access is needed.
The site's source code is not public; the generator is included so that the exact
construction of the fixture can be reviewed.

License: MIT.
