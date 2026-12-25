<?php
/**
 * LYDEX VIP - Playback Statistics Endpoint
 * Matches: Core.smali -> app_stats.php?d=&u=&k=&i=&n=
 */
require_once __DIR__ . '/../../config.php';
vorix_shield_check('api');

$pdo = lydex_db();

$deviceId = trim((string)($_GET['d'] ?? $_POST['d'] ?? ''));
$user     = trim((string)($_GET['u'] ?? $_POST['u'] ?? ''));
$kind     = trim((string)($_GET['k'] ?? $_POST['k'] ?? 'live'));
$itemId   = trim((string)($_GET['i'] ?? $_POST['i'] ?? ''));
$itemName = trim((string)($_GET['n'] ?? $_POST['n'] ?? ''));

if (!in_array($kind, ['live', 'vod', 'series'], true)) {
    $kind = 'live';
}

$stmt = $pdo->prepare("
    INSERT INTO play_stats (device_id, username, kind, item_id, item_name, ip_address, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
");
$stmt->execute([
    $deviceId,
    $user,
    $kind,
    $itemId,
    $itemName,
    lydex_client_ip(),
    time(),
]);

lydex_json(['ok' => true]);
