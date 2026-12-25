<?php
/**
 * LYDEX VIP - Recently Added Movies & Series Endpoint
 * Matches: Core$recent$2.smali -> recent.php?u=&h=&t=
 */
require_once __DIR__ . '/../../config.php';
vorix_shield_check('api');

$pdo = lydex_db();
$clientHash = trim((string)($_GET['h'] ?? ''));

$rows = $pdo->query("SELECT * FROM recent_items ORDER BY added_at DESC, id DESC LIMIT 60")->fetchAll();
$movies = [];
$series = [];

foreach ($rows as $r) {
    $obj = [
        'id'     => (string)($r['stream_id'] ?: $r['id']),
        'name'   => (string)$r['name'],
        'poster' => (string)$r['poster'],
        'icon'   => (string)$r['poster'],
        'rating' => (string)$r['rating'],
        'year'   => (string)$r['year'],
        'added'  => (int)$r['added_at'],
    ];
    if ($r['kind'] === 'series') {
        $series[] = $obj;
    } else {
        $movies[] = $obj;
    }
}

if (empty($movies) && empty($series)) {
    lydex_json(['ok' => true, 'none' => true, 'h' => 'empty', 'movies' => [], 'series' => []]);
}

$hash = substr(md5(json_encode([$movies, $series], JSON_UNESCAPED_UNICODE)), 0, 12);
if ($clientHash !== '' && $clientHash === $hash) {
    lydex_json(['ok' => true, 'same' => true, 'h' => $hash]);
}

lydex_json([
    'ok'     => true,
    'h'      => $hash,
    'movies' => $movies,
    'series' => $series,
]);
