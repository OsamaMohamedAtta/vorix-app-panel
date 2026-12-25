<?php
/**
 * LYDEX VIP - Custom EPG Guide Endpoint
 * Matches: Core$epg$2.smali & Epg.smali -> epg.php?t=<ts>
 * Format: { ok: true, on: 1, now: <ts>, show: { bar: 1 }, map: [[alias, sig], ...], ch: { "<sig>": { p: [[start, end, titleAr, titleEn], ...] } } }
 */
require_once __DIR__ . '/../../config.php';
vorix_shield_check('api');

$pdo = lydex_db();
$cfg = lydex_settings();
$now = time();

$isOn  = !empty($cfg['epg_on']) ? 1 : 0;
$barOn = !empty($cfg['epg_bar']) ? 1 : 0;

$chRows = $pdo->query("SELECT sig, display_name, aliases FROM epg_channels WHERE is_active = 1 ORDER BY id ASC")->fetchAll();
$progRows = $pdo->prepare("SELECT channel_sig, title_ar, title_en, start_ts, end_ts FROM epg_programs WHERE end_ts >= ? ORDER BY start_ts ASC");
$progRows->execute([$now - 7200]);

$progsByCh = [];
foreach ($progRows->fetchAll() as $p) {
    $sig = strtolower(trim((string)$p['channel_sig']));
    $progsByCh[$sig][] = [
        (int)$p['start_ts'],
        (int)$p['end_ts'],
        (string)$p['title_ar'],
        (string)($p['title_en'] ?: $p['title_ar']),
    ];
}

$map = [];
$ch  = [];
foreach ($chRows as $c) {
    $sig = strtolower(trim((string)$c['sig']));
    $ch[$sig] = [
        'name' => (string)$c['display_name'],
        'p'    => $progsByCh[$sig] ?? [],
    ];
    if (!empty($c['aliases'])) {
        foreach (explode(',', $c['aliases']) as $al) {
            $al = strtolower(trim($al));
            if ($al !== '') {
                $map[] = [$al, $sig];
            }
        }
    }
}

lydex_json([
    'ok'   => true,
    'on'   => $isOn,
    'now'  => $now,
    'show' => ['bar' => $barOn],
    'map'  => $map,
    'ch'   => (object)$ch,
]);
