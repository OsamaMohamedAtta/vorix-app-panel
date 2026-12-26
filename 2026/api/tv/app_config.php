<?php
/**
 * LYDEX VIP - TV App Config & Live Device Telemetry Endpoint
 * Matches: https://appdx.us/lydex/api/tv/app_config.php?t=&mac=&ack=&d=&v=&a=&s=&u=&x=&m=
 */
require_once __DIR__ . '/../../config.php';
vorix_shield_check('api');

$pdo = lydex_db();
$cfg = lydex_settings();
$now = time();

$mac       = trim((string)($_GET['mac'] ?? ''));
$deviceId  = trim((string)($_GET['d'] ?? ''));
$appVer    = trim((string)($_GET['v'] ?? ''));
$androidV  = trim((string)($_GET['a'] ?? ''));
$screen    = trim((string)($_GET['s'] ?? ''));
$username  = trim((string)($_GET['u'] ?? ''));
$password  = trim((string)($_GET['p'] ?? ''));
$expDate   = (int)($_GET['x'] ?? 0);
$model     = trim((string)($_GET['m'] ?? ''));
$ack       = (int)($_GET['ack'] ?? 0);
$ip        = lydex_client_ip();

// Track / update device record if mac or device_id provided
$deviceRow = null;
$devKey = $mac !== '' ? $mac : ($deviceId !== '' ? 'DEV-' . substr(md5($deviceId), 0, 12) : '');

if ($devKey !== '') {
    $stmt = $pdo->prepare("SELECT * FROM devices WHERE mac = ? LIMIT 1");
    $stmt->execute([$devKey]);
    $deviceRow = $stmt->fetch();

    if ($deviceRow) {
        $clearPending = ($ack > 0 && $ack >= (int)$deviceRow['pending_cid'] && (int)$deviceRow['pending_cid'] > 0);
        $upd = $pdo->prepare("
            UPDATE devices SET
                device_id    = CASE WHEN ? != '' THEN ? ELSE device_id END,
                username     = CASE WHEN ? != '' THEN ? ELSE username END,
                password     = CASE WHEN ? != '' THEN ? ELSE password END,
                exp_date     = CASE WHEN ? > 0  THEN ? ELSE exp_date END,
                app_version  = CASE WHEN ? != '' THEN ? ELSE app_version END,
                android_ver  = CASE WHEN ? != '' THEN ? ELSE android_ver END,
                device_model = CASE WHEN ? != '' THEN ? ELSE device_model END,
                screen_info  = CASE WHEN ? != '' THEN ? ELSE screen_info END,
                ip_address   = ?,
                last_ack     = CASE WHEN ? > last_ack THEN ? ELSE last_ack END,
                pending_cmd  = CASE WHEN ? = 1 THEN '' ELSE pending_cmd END,
                pending_msg  = CASE WHEN ? = 1 THEN '' ELSE pending_msg END,
                total_pings  = total_pings + 1,
                last_seen    = ?
            WHERE id = ?
        ");
        $upd->execute([
            $deviceId, $deviceId,
            $username, $username,
            $password, $password,
            $expDate, $expDate,
            $appVer, $appVer,
            $androidV, $androidV,
            $model, $model,
            $screen, $screen,
            $ip,
            $ack, $ack,
            $clearPending ? 1 : 0,
            $clearPending ? 1 : 0,
            $now,
            $deviceRow['id']
        ]);
        // Reload updated row
        $stmt->execute([$devKey]);
        $deviceRow = $stmt->fetch();
    } else {
        $ins = $pdo->prepare("
            INSERT INTO devices (device_id, mac, username, password, exp_date, app_version, android_ver, device_model, screen_info, ip_address, last_ack, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ");
        $ins->execute([$deviceId, $devKey, $username, $password, $expDate, $appVer, $androidV, $model, $screen, $ip, $ack, $now, $now]);
        $stmt->execute([$devKey]);
        $deviceRow = $stmt->fetch();
    }
}

// Parse servers array
$servers = json_decode($cfg['servers_json'] ?? '[]', true);
if (!is_array($servers) || empty($servers)) {
    $servers = [$cfg['server'] ?? 'http://5dx.us'];
}
$servers = array_values(array_filter(array_map(function($s){ return rtrim(trim((string)$s), '/'); }, $servers)));
$primaryServer = rtrim(trim((string)($cfg['server'] ?? ($servers[0] ?? 'http://5dx.us'))), '/');

// Parse hidden themes
$thHide = json_decode($cfg['tv_th_hide_json'] ?? '[]', true);
if (!is_array($thHide)) {
    $thHide = [];
}

// Build `tv` object matching Core.smali / HomeKt.smali / LoginKt.smali
$tvObj = [
    'logo'   => trim((string)($cfg['tv_logo'] ?? '')) !== '' ? trim((string)$cfg['tv_logo']) : (lydex_base_url() . '/uploads/vorix_logo_v3.png?v=23'),
    'act'    => 0,
    'notice' => (string)($cfg['notice'] ?? ''),
    'themes' => (string)($cfg['tv_theme_default'] ?? 'gold'),
    'thHide' => array_values($thHide),
    'feat'   => [
        'exit'   => (int)($cfg['feat_exit'] ?? 1),
        'theme'  => (int)($cfg['feat_theme'] ?? 1),
        'dns'    => (int)($cfg['feat_dns'] ?? 1),
        'engine' => (int)($cfg['feat_engine'] ?? 1),
        'afr'    => (int)($cfg['feat_afr'] ?? 1),
    ],
];

// Build `ctl` object (Remote Device Control)
$ctlObj = [
    'blocked' => !empty($deviceRow['is_blocked']) ? 1 : 0,
    'bmsg'    => (string)($deviceRow['block_msg'] ?? ''),
];
if (!empty($deviceRow['pending_cmd']) && (int)$deviceRow['pending_cid'] > (int)$deviceRow['last_ack']) {
    $ctlObj['cid'] = (int)$deviceRow['pending_cid'];
    $ctlObj['cmd'] = (string)$deviceRow['pending_cmd']; // refresh | logout | msg
    if ($deviceRow['pending_cmd'] === 'msg') {
        $ctlObj['msg'] = (string)$deviceRow['pending_msg'];
    }
}

// Build `update` object (OTA APK Update)
$updObj = null;
if (!empty($cfg['upd_enabled']) && !empty($cfg['upd_url'])) {
    $updObj = [
        'code'  => (int)($cfg['upd_code'] ?? 376),
        'name'  => (string)($cfg['upd_name'] ?? '3.6.16'),
        'url'   => (string)$cfg['upd_url'],
        'notes' => (string)($cfg['upd_notes'] ?? ''),
        'force' => !empty($cfg['upd_force']) ? 1 : 0,
    ];
}

// Maintenance object
$maintObj = [
    'on'  => !empty($cfg['maint_on']) ? 1 : 0,
    'msg' => (string)($cfg['maint_msg'] ?? 'التطبيق في صيانة حالياً، نعود قريباً'),
];

$response = [
    'ok'          => true,
    'server'      => $primaryServer,
    'servers'     => array_values($servers),
    'ua'          => (string)($cfg['ua'] ?? 'VLC/3.0.20 LibVLC/3.0.20'),
    'notice'      => (string)($cfg['notice'] ?? ''),
    'maintenance' => $maintObj,
    'maint'       => $maintObj,
    'tv'          => $tvObj,
    'ctl'         => $ctlObj,
    'app'         => [
        'name'    => (string)($cfg['panel_title'] ?? 'VORIX'),
        'version' => (string)($cfg['upd_name'] ?? '3.6.16'),
        'package' => 'tv.vorix.tv',
    ],
    'sig'         => (string)($cfg['app_sig'] ?? ''),
    'server_at'   => $now,
];

if ($updObj !== null) {
    $response['update'] = $updObj;
}

if (
    $deviceRow
    && empty($deviceRow['is_blocked'])
    && (string)($deviceRow['pending_cmd'] ?? '') !== 'logout'
    && trim((string)($deviceRow['username'] ?? '')) !== ''
    && trim((string)($deviceRow['password'] ?? '')) !== ''
) {
    $response['cred'] = [
        'u' => (string)$deviceRow['username'],
        'p' => (string)$deviceRow['password'],
    ];
}

lydex_json($response);
