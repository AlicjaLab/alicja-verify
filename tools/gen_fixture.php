<?php
// Generates tests/fixtures/ using the site's OWN journal code (app/lib/ots.php of the AlicjaLab site).
// Usage: php tools/gen_fixture.php /path/to/site/app/lib/ots.php tests/fixtures
// Network: none. Calendars and Bitcoin blocks are simulated (fake block headers with the right Merkle root),
// so the fixture exercises the exact record/Merkle/.ots byte formats without touching the real chain.
declare(strict_types=1);
[$_, $lib, $out] = $argv + [null, null, null];
if (!$lib || !$out) { fwrite(STDERR, "usage: php gen_fixture.php <ots.php> <outdir>\n"); exit(2); }
define('STORAGE', sys_get_temp_dir() . '/av_fixture_storage'); @mkdir(STORAGE . '/cache', 0777, true);
define('AL_VER', 'fixture');
const PUB_HOLD = ['hold_strat' => 7];
function pub_name(string $k): string { return ['trend' => 'Alicja L', 'hold_strat' => 'Alicja B'][$k] ?? 'Alicja'; }
require $lib;
@mkdir($out . '/journal', 0777, true);

$T = 1764547200; // 2025-12-01T00:00:00Z (any fixed time)
$sig = [
  101 => ['id' => 101, 's' => 'trend', 'sym' => 'BTC', 'd' => 1,  'pi' => 60000.0, 'sl' => 58800.0, 'tp' => 0,      'ti' => $T + 600],
  102 => ['id' => 102, 's' => 'trend', 'sym' => 'ETH', 'd' => -1, 'pi' => 3000.0,  'sl' => 3060.0,  'tp' => 2880.0, 'ti' => $T + 900],
  103 => ['id' => 103, 's' => 'hold_strat', 'sym' => 'SOL', 'd' => 1, 'pi' => 150.25, 'sl' => 147.1, 'tp' => 0,  'ti' => $T + 1200],
  104 => ['id' => 104, 's' => 'trend', 'sym' => 'XRP', 'd' => -1, 'pi' => 0.61234, 'sl' => 0.6299, 'tp' => 0,    'ti' => $T + 90000],
  105 => ['id' => 105, 's' => 'trend', 'sym' => 'DOGE', 'd' => 1, 'pi' => 0.1432, 'sl' => 0.139,  'tp' => 0,      'ti' => $T + 90300],
  106 => ['id' => 106, 's' => 'trend', 'sym' => 'ADA', 'd' => 1,  'pi' => 0.45,   'sl' => 0.44,   'tp' => 0,      'ti' => $T + 200000],
  107 => ['id' => 107, 's' => 'trend', 'sym' => 'LINK', 'd' => 1, 'pi' => 14.2,   'sl' => 13.9,   'tp' => 0,      'ti' => $T + 260000],
];
$L = []; $seq = 0;   // leaves: [n, sig, kind, rec(bytes), h]
$add = function (int $sid, string $kind, array $rec) use (&$L): string { $s = ots_canon($rec); $h = hash('sha256', $s); $L[] = ['n' => $rec['seq'], 'sig' => $sid, 'kind' => $kind, 'rec' => $s, 'h' => $h]; return $h; };
$E = [];
foreach ([101, 102, 103] as $id) { $r = ots_rec_entry($sig[$id], ++$seq); $E[$id] = [$r, $add($id, 'o', $r)]; }
$closes = [101 => ['po' => 62400.0, 'r' => 2.0, 'to' => $T + 40000], 102 => ['po' => 3060.0, 'r' => -1.0, 'to' => $T + 50000], 103 => ['cancel' => true, 'to' => $T + 60000]];
foreach ($closes as $id => $c) $add($id, 'c', ots_rec_close($E[$id][0], $E[$id][1], $c, ++$seq));
foreach ([104, 105] as $id) { $r = ots_rec_entry($sig[$id], ++$seq); $E[$id] = [$r, $add($id, 'o', $r)]; }
foreach ([106, 107] as $id) { $r = ots_rec_entry($sig[$id], ++$seq); $E[$id] = [$r, $add($id, 'o', $r)]; }

// Batches as ots_anchor() would form them: [first n, last n, block height | null (pending only), block time]
$batches = [[1, 3, 900000, $T + 3000], [4, 8, 900042, $T + 95000], [9, 9, null, 0]];   // n=10 stays queued (no .ots yet)
$blocks = [];
foreach ($batches as [$a, $b, $height, $btime]) {
  $idx = []; foreach ($L as $i => $l) if ($l['n'] >= $a && $l['n'] <= $b) $idx[] = $i;
  [$root, $paths] = ots_merkle(array_map(fn($i) => hex2bin($L[$i]['h']), $idx));
  // Calendar-like proof: root -> append(nonce) -> sha256 = commitment -> [pending]; for confirmed batches also
  // -> prepend(tx prefix) append(tx suffix) sha256 sha256 (txid) -> append(sibling) sha256 sha256 = block Merkle root -> [Bitcoin block N]
  $nonce = random_bytes(8); $commit = hash('sha256', $root . $nonce, true);
  $leafNode = ['a' => [ots_att_pending('https://a.pool.opentimestamps.org')], 'o' => []];
  if ($height !== null) {
    $pre = random_bytes(40); $suf = random_bytes(30); $sib = random_bytes(32);
    $txid = hash('sha256', hash('sha256', $pre . $commit . $suf, true), true);
    $mroot = hash('sha256', hash('sha256', $txid . $sib, true), true);
    $btcNode = ['a' => [ots_att_btc($height)], 'o' => []];
    $n4 = ['a' => [], 'o' => [["\x08", $btcNode]]]; $n3 = ['a' => [], 'o' => [["\x08", $n4]]]; $n2 = ['a' => [], 'o' => [[ots_op_append($sib), $n3]]];
    $t2 = ['a' => [], 'o' => [["\x08", $n2]]]; $t1 = ['a' => [], 'o' => [["\x08", $t2]]]; $t0 = ['a' => [], 'o' => [[ots_op_append($suf), $t1]]];
    $leafNode = ['a' => [ots_att_pending('https://b.pool.opentimestamps.org')], 'o' => [[ots_op_prepend($pre), $t0]]];
    $hdr = pack('V', 0x20000000) . random_bytes(32) . $mroot . pack('V', $btime) . pack('V', 0x17034219) . pack('V', 12345);   // fake 80-byte header
    $bh = bin2hex(strrev(hash('sha256', hash('sha256', $hdr, true), true)));
    $blocks[(string)$height] = ['hash' => $bh, 'header' => bin2hex($hdr), 'merkle_root' => bin2hex(strrev($mroot)), 'timestamp' => $btime];
  }
  $tree = ['a' => [], 'o' => [[ots_op_append($nonce), ['a' => [], 'o' => [["\x08", $leafNode]]]]]];
  $ser = ots_ser($tree); $treeP = ots_parse_all($ser, $root);   // round-trip through the site's parser
  if ($height !== null && ots_btc($treeP, $root)[0] !== [$mroot, $height]) throw new RuntimeException('fixture: btc path');
  foreach ($idx as $k => $i) { $f = ots_file(hex2bin($L[$i]['h']), $paths[$k], $ser);
    if (ots_path_apply(hex2bin($L[$i]['h']), $paths[$k]) !== $root) throw new RuntimeException('fixture: path');
    file_put_contents("$out/journal/{$L[$i]['h']}.ots", $f); }
}
$api = []; $rows = [];
foreach ($L as $l) {
  $locked = $l['sig'] === 105 && $l['kind'] === 'o';   // open signal hidden from guests: hash visible, record 404 until close
  if (!$locked) file_put_contents("$out/journal/{$l['h']}.json", $l['rec']);
  $st = $l['n'] <= 8 ? 'b' : ($l['n'] === 9 ? 'p' : 'q');
  $api[$l['h']] = ['found' => true, 'n' => $l['n'], 'sig' => $l['sig'], 'kind' => $l['kind'] === 'c' ? 'close' : 'entry', 'st' => $st,
                   'height' => $st === 'b' ? ($l['n'] <= 3 ? 900000 : 900042) : 0, 'url' => '/en/audit/' . $l['sig']];
  $rows[$l['sig']][$l['kind']] = $l['h'];
}
file_put_contents("$out/api_ots.json", json_encode($api, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
file_put_contents("$out/blocks.json", json_encode($blocks, JSON_PRETTY_PRINT) . "\n");
// Minimal audit pages with the same markup hooks as app/views/audit.php (data-au-h, /ots/<h>.json|.ots links, pager ?p=N), newest signal first, 4 per page
krsort($rows); $chunks = array_chunk($rows, 4, true);
foreach ($chunks as $pi => $ch) {
  $html = "<!doctype html><html><body><article class=\"lp au\"><div class=\"au-list\">\n";
  foreach ($ch as $sid => $r) { $html .= "<article class=\"card au-item\" id=\"s$sid\"><div class=\"au-legs\">\n";
    foreach (['o', 'c'] as $k) if (isset($r[$k])) { $h = $r[$k]; $html .= "<div class=\"au-leg au-leg-$k\"><div class=\"au-hash\"><code data-au-h=\"$h\">$h</code></div>"
      . (is_file("$out/journal/$h.ots") ? "<a href=\"/ots/$h.ots\">ots</a>" : '') . (is_file("$out/journal/$h.json") ? "<a href=\"/ots/$h.json\">json</a>" : '') . "</div>\n"; }
    $html .= "</div></article>\n"; }
  $html .= "</div><nav class=\"pager\">"; for ($i = 1; $i <= count($chunks); $i++) $html .= '<a href="/en/audit' . ($i > 1 ? "?p=$i" : '') . "\">$i</a>"; $html .= "</nav></article></body></html>\n";
  file_put_contents("$out/audit_p" . ($pi + 1) . ".html", $html);
}
echo "ok: " . count($L) . " records\n";
