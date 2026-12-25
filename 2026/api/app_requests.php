<?php
/**
 * LYDEX VIP - App Requests Endpoint (Auth, Notifications, Read Status, FCM Push Token)
 * Matches: https://appdx.us/lydex/api/app_requests.php
 */
require_once __DIR__ . '/../../config.php';
vorix_shield_check('api');

$pdo = lydex_db();
$raw = file_get_contents('php://input');
$in  = json_decode($raw, true);
if (!is_array($in)) {
    $in = array_merge($_GET, $_POST);
}

$action = trim((string)($in['action'] ?? ''));
$token  = trim((string)($in['token'] ?? ''));

// Simple stateless HMAC token helper (compatible with KSWEB & multi-server hosting)
function lydex_make_token(string $username): string
{
    $secret = lydex_settings()['app_sig'] ?? 'lydex_secret';
    $payload = base64_encode($username . '|' . time());
    $sig = hash_hmac('sha256', $payload, $secret);
    return $payload . '.' . substr($sig, 0, 24);
}

function lydex_verify_token(string $token): ?string
{
    if ($token === '' || strpos($token, '.') === false) {
        return null;
    }
    [$payload, $sig] = explode('.', $token, 2);
    $secret = lydex_settings()['app_sig'] ?? 'lydex_secret';
    $expected = substr(hash_hmac('sha256', $payload, $secret), 0, 24);
    if (!hash_equals($expected, $sig)) {
        return null;
    }
    $dec = base64_decode($payload, true);
    if (!$dec || strpos($dec, '|') === false) {
        return null;
    }
    [$user] = explode('|', $dec, 2);
    return $user;
}

if ($action === 'auth') {
    $user = trim((string)($in['username'] ?? ''));
    $pass = trim((string)($in['password'] ?? ''));
    if ($user === '') {
        lydex_json(['ok' => false, 'code' => 'AUTH', 'error' => 'بيانات الدخول غير صالحة']);
    }
    lydex_json([
        'ok'    => true,
        'token' => lydex_make_token($user),
        'user'  => $user,
    ]);
}

// Verify token for authenticated actions
$authUser = lydex_verify_token($token);
if ($authUser === null) {
    // Allow fallback username if sent directly
    $authUser = trim((string)($in['username'] ?? ''));
    if ($authUser === '') {
        lydex_json(['ok' => false, 'code' => 'AUTH', 'error' => 'Session expired']);
    }
}

if ($action === 'notifs') {
    $anns = $pdo->query("SELECT id, title, message, created_at FROM notifications WHERE type = 'ann' AND is_active = 1 ORDER BY id DESC LIMIT 30")->fetchAll();
    $stmtMine = $pdo->prepare("SELECT id, title, message, is_read, created_at FROM notifications WHERE type = 'mine' AND is_active = 1 AND (target_user = ? OR target_user = '') ORDER BY id DESC LIMIT 30");
    $stmtMine->execute([$authUser]);
    $mine = $stmtMine->fetchAll();

    $unread = 0;
    foreach ($mine as &$m) {
        $m['id'] = (int)$m['id'];
        $m['is_read'] = (int)$m['is_read'];
        $m['created_at'] = date('Y-m-d H:i', (int)$m['created_at']);
        if ($m['is_read'] === 0) {
            $unread++;
        }
    }
    unset($m);

    foreach ($anns as &$a) {
        $a['id'] = (int)$a['id'];
        $a['created_at'] = date('Y-m-d H:i', (int)$a['created_at']);
    }
    unset($a);

    lydex_json([
        'ok'            => true,
        'announcements' => $anns,
        'mine'          => $mine,
        'unread'        => $unread,
    ]);
}

if ($action === 'notifs_read') {
    $stmt = $pdo->prepare("UPDATE notifications SET is_read = 1 WHERE type = 'mine' AND target_user = ?");
    $stmt->execute([$authUser]);
    lydex_json(['ok' => true]);
}

if ($action === 'push_token') {
    $fcm = trim((string)($in['fcm'] ?? ''));
    $dp  = trim((string)($in['dp'] ?? '1'));
    if ($fcm !== '') {
        $stmt = $pdo->prepare("
            INSERT INTO push_tokens (username, fcm_token, device_flag, ip_address, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(fcm_token) DO UPDATE SET username = excluded.username, device_flag = excluded.device_flag, ip_address = excluded.ip_address, updated_at = excluded.updated_at
        ");
        $stmt->execute([$authUser, $fcm, $dp, lydex_client_ip(), time()]);
    }
    lydex_json(['ok' => true]);
}

lydex_json(['ok' => false, 'error' => 'Unknown action']);
