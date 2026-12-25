<?php
/**
 * LYDEX VIP - Radio Categories & Stations Endpoint
 * Matches: Core$radio$2.smali & Radio.smali -> radio.php?h=<hash>
 * Format: { ok: true, on: 1, h: "<hash>", cats: [{id, n, c}], st: [{i, n, u, l, c, b}] }
 */
require_once __DIR__ . '/../../config.php';
vorix_shield_check('api');

$pdo = lydex_db();
$cfg = lydex_settings();
$clientHash = trim((string)($_GET['h'] ?? ''));

$isOn = !empty($cfg['radio_on']) ? 1 : 0;

$catRows = $pdo->query("SELECT id, name, sort_order FROM radio_cats WHERE is_active = 1 ORDER BY sort_order ASC, id ASC")->fetchAll();
$stRows  = $pdo->query("SELECT id, cat_id, name, stream_url, logo_url, bitrate FROM radio_stations WHERE is_active = 1 ORDER BY sort_order ASC, id ASC")->fetchAll();

$counts = [];
$stations = [];
foreach ($stRows as $s) {
    $cid = (string)$s['cat_id'];
    $counts[$cid] = ($counts[$cid] ?? 0) + 1;
    $stations[] = [
        'i' => (string)$s['id'],
        'n' => (string)$s['name'],
        'u' => (string)$s['stream_url'],
        'l' => (string)$s['logo_url'],
        'c' => $cid,
        'b' => (int)$s['bitrate'],
    ];
}

$cats = [];
foreach ($catRows as $c) {
    $cid = (string)$c['id'];
    $cats[] = [
        'id' => $cid,
        'n'  => (string)$c['name'],
        'c'  => (int)($counts[$cid] ?? 0),
    ];
}

$payload = [
    'on'   => $isOn,
    'cats' => $cats,
    'st'   => $stations,
];
$hash = substr(md5(json_encode($payload, JSON_UNESCAPED_UNICODE)), 0, 12);

if ($clientHash !== '' && $clientHash === $hash) {
    lydex_json(['ok' => true, 'same' => true, 'h' => $hash]);
}

lydex_json([
    'ok'   => true,
    'on'   => $isOn,
    'h'    => $hash,
    'cats' => $cats,
    'st'   => $stations,
]);
