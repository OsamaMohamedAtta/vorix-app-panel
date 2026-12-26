<?php
/**
 * LYDEX VIP Control Panel - Core Configuration & Database Bootstrap
 * Compatible with KSWEB (Android Local Server) & Shared Hosting (LWS / cPanel)
 * PHP 7.4 - 8.4 | SQLite3 (Zero MySQL setup required)
 */

if (session_status() === PHP_SESSION_NONE) {
    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
    @ini_set('session.use_strict_mode', '1');
    @ini_set('session.cookie_httponly', '1');
    @ini_set('session.cookie_samesite', 'Strict');
    if ($isHttps) {
        @ini_set('session.cookie_secure', '1');
    }
    session_name('VORIX_SESSID');
    session_start();
}

error_reporting(E_ALL & ~E_NOTICE & ~E_DEPRECATED);
ini_set('display_errors', '0');
date_default_timezone_set('Africa/Algiers');
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'OPTIONS') { header('Access-Control-Allow-Origin: *'); header('Access-Control-Allow-Methods: GET, POST, OPTIONS'); header('Access-Control-Allow-Headers: Content-Type, Authorization'); http_response_code(204); exit; }

define('LYDEX_ROOT', __DIR__);
define('LYDEX_DATA_DIR', LYDEX_ROOT . '/data');
define('LYDEX_UPLOADS_DIR', LYDEX_ROOT . '/uploads');
define('LYDEX_DB_PATH', LYDEX_DATA_DIR . '/.vorix_vault_7c9e4a1b.sqlite');
define('LYDEX_PANEL_VERSION', '3.0.0 SHIELD');

// Ensure writable directories exist with hardened permissions
if (!is_dir(LYDEX_DATA_DIR)) { @mkdir(LYDEX_DATA_DIR, 0700, true); }
if (!is_dir(LYDEX_UPLOADS_DIR)) { @mkdir(LYDEX_UPLOADS_DIR, 0755, true); }
require_once LYDEX_ROOT . '/security.php';

// Protect data directory from direct web download
$dataHtaccess = LYDEX_DATA_DIR . '/.htaccess';
if (!file_exists($dataHtaccess)) {
    @file_put_contents($dataHtaccess, "Deny from all\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n");
}

function lydex_db(): PDO
{
    static $pdo = null;
    if ($pdo !== null) {
            // Auto-migrate legacy UA / boxed logo in existing SQLite databases
    $pdo->exec("UPDATE settings SET v = 'VLC/3.0.20 LibVLC/3.0.20' WHERE k = 'ua' AND v = 'VORIX-TV/4.0'");
    $pdo->exec("UPDATE settings SET v = '' WHERE k = 'tv_logo' AND v LIKE '%vorix_logo.png%'");
    return $pdo;
    }

    if (!extension_loaded('pdo_sqlite')) {
        http_response_code(500);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['ok' => false, 'error' => 'امتداد pdo_sqlite غير مفعّل في PHP'], JSON_UNESCAPED_UNICODE);
        exit;
    }

    $pdo = new PDO('sqlite:' . LYDEX_DB_PATH, null, null, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    $pdo->exec('PRAGMA journal_mode = WAL;');
    $pdo->exec('PRAGMA busy_timeout = 8000;');
    $pdo->exec('PRAGMA synchronous = NORMAL;');
    $pdo->exec('PRAGMA temp_store = MEMORY;');
    $pdo->exec('PRAGMA foreign_keys = ON;');
    @chmod(LYDEX_DB_PATH, 0600);

    lydex_init_schema($pdo);
    return $pdo;
}

function lydex_init_schema(PDO $pdo): void
{
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS admin_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'admin',
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS settings (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL DEFAULT '',
            updated_at INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS activation_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT UNIQUE NOT NULL,
            xtream_user TEXT NOT NULL DEFAULT '',
            xtream_pass TEXT NOT NULL DEFAULT '',
            label TEXT NOT NULL DEFAULT '',
            bound_mac TEXT NOT NULL DEFAULT '',
            bound_device_id TEXT NOT NULL DEFAULT '',
            max_devices INTEGER NOT NULL DEFAULT 1,
            used_count INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'active', -- active | used | suspended | expired
            expires_at INTEGER NOT NULL DEFAULT 0, -- 0 = unlimited
            notes TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL,
            activated_at INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL DEFAULT '',
            mac TEXT UNIQUE NOT NULL,
            username TEXT NOT NULL DEFAULT '',
            password TEXT NOT NULL DEFAULT '',
            exp_date INTEGER NOT NULL DEFAULT 0,
            app_version TEXT NOT NULL DEFAULT '',
            android_ver TEXT NOT NULL DEFAULT '',
            device_model TEXT NOT NULL DEFAULT '',
            screen_info TEXT NOT NULL DEFAULT '',
            ip_address TEXT NOT NULL DEFAULT '',
            is_blocked INTEGER NOT NULL DEFAULT 0,
            block_msg TEXT NOT NULL DEFAULT '',
            pending_cid INTEGER NOT NULL DEFAULT 0,
            pending_cmd TEXT NOT NULL DEFAULT '', -- refresh | logout | msg
            pending_msg TEXT NOT NULL DEFAULT '',
            last_ack INTEGER NOT NULL DEFAULT 0,
            total_pings INTEGER NOT NULL DEFAULT 1,
            first_seen INTEGER NOT NULL,
            last_seen INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS play_stats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL DEFAULT '',
            username TEXT NOT NULL DEFAULT '',
            kind TEXT NOT NULL DEFAULT 'live', -- live | vod | series
            item_id TEXT NOT NULL DEFAULT '',
            item_name TEXT NOT NULL DEFAULT '',
            ip_address TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT NOT NULL DEFAULT 'ann', -- ann (global announcement) | mine (personal)
            target_user TEXT NOT NULL DEFAULT '', -- empty for global, username for personal
            title TEXT NOT NULL DEFAULT '',
            message TEXT NOT NULL DEFAULT '',
            is_read INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS push_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL DEFAULT '',
            fcm_token TEXT UNIQUE NOT NULL,
            device_flag TEXT NOT NULL DEFAULT '1',
            ip_address TEXT NOT NULL DEFAULT '',
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS radio_cats (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            sort_order INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS radio_stations (
            id TEXT PRIMARY KEY,
            cat_id TEXT NOT NULL,
            name TEXT NOT NULL,
            stream_url TEXT NOT NULL,
            logo_url TEXT NOT NULL DEFAULT '',
            bitrate INTEGER NOT NULL DEFAULT 128,
            sort_order INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS epg_channels (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sig TEXT UNIQUE NOT NULL, -- e.g. 'bein sports 1'
            display_name TEXT NOT NULL,
            aliases TEXT NOT NULL DEFAULT '', -- comma-separated aliases
            is_active INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS epg_programs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            channel_sig TEXT NOT NULL,
            title_ar TEXT NOT NULL,
            title_en TEXT NOT NULL DEFAULT '',
            start_ts INTEGER NOT NULL,
            end_ts INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS recent_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL DEFAULT 'movie', -- movie | series
            stream_id TEXT NOT NULL DEFAULT '',
            name TEXT NOT NULL,
            poster TEXT NOT NULL DEFAULT '',
            rating TEXT NOT NULL DEFAULT '',
            year TEXT NOT NULL DEFAULT '',
            added_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL DEFAULT '',
            event_type TEXT NOT NULL DEFAULT '',
            detail TEXT NOT NULL DEFAULT '',
            user_agent TEXT NOT NULL DEFAULT '',
            request_uri TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ip_blacklist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT UNIQUE NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            expires_at INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );
    ");

    // Seed default admin account if empty
    $countAdmin = (int)$pdo->query("SELECT COUNT(*) FROM admin_users")->fetchColumn();
    if ($countAdmin === 0) {
        $stmt = $pdo->prepare("INSERT INTO admin_users (username, password_hash, role, created_at) VALUES (?, ?, 'admin', ?)");
        $stmt->execute(['admin', password_hash('admin123', PASSWORD_DEFAULT), time()]);
    }

    // Seed default settings if empty
    $defaults = [
        'panel_title'       => 'VORIX',
        'server'            => 'http://5dx.us',
        'servers_json'      => json_encode(['http://5dx.us'], JSON_UNESCAPED_SLASHES),
        'ua'                => 'VLC/3.0.20 LibVLC/3.0.20',
        'notice'            => 'أهلاً بكم في VORIX — جودة 4K',
        'maint_on'          => '0',
        'maint_msg'         => 'التطبيق في صيانة حالياً لتحسين الجودة، نعود قريباً.',
        'tv_logo'           => '',
        'tv_act'            => '0',
        'tv_theme_default'  => 'ocean',
        'tv_th_hide_json'   => '[]',
        'feat_exit'         => '1',
        'feat_theme'        => '1',
        'feat_dns'          => '1',
        'feat_engine'       => '1',
        'feat_afr'          => '1',
        'radio_on'          => '1',
        'epg_on'            => '1',
        'epg_bar'           => '1',
        'upd_enabled'       => '0',
        'upd_code'          => '376',
        'upd_name'          => '3.6.16',
        'upd_url'           => '',
        'upd_notes'         => "تحسين سرعة فتح القنوات\nإصلاحات عامة في الاستقرار",
        'upd_force'         => '0',
        'tmdb_api_key'      => '',
        'fcm_server_key'    => '',
        'app_sig'           => substr(md5('lydex_vip_' . __FILE__), 0, 12),
    ];

    $ins = $pdo->prepare("INSERT OR IGNORE INTO settings (k, v, updated_at) VALUES (?, ?, ?)");
    $now = time();
    foreach ($defaults as $k => $v) {
        $ins->execute([$k, $v, $now]);
    }

    // Seed sample radio if empty
    $countRadio = (int)$pdo->query("SELECT COUNT(*) FROM radio_cats")->fetchColumn();
    if ($countRadio === 0) {
        $pdo->prepare("INSERT OR IGNORE INTO radio_cats (id, name, sort_order, is_active) VALUES (?, ?, ?, 1)")
            ->execute(['quran', 'القرآن الكريم', 1]);
        $pdo->prepare("INSERT OR IGNORE INTO radio_cats (id, name, sort_order, is_active) VALUES (?, ?, ?, 1)")
            ->execute(['arabic', 'إذاعات عربية', 2]);
        $pdo->prepare("INSERT OR IGNORE INTO radio_stations (id, cat_id, name, stream_url, logo_url, bitrate, sort_order, is_active) VALUES (?, ?, ?, ?, ?, ?, ?, 1)")
            ->execute(['q1', 'quran', 'إذاعة القرآن الكريم - القاهرة', 'https://stream.radiojar.com/8s5u5tpdtwzuv', '', 128, 1]);
        $pdo->prepare("INSERT OR IGNORE INTO radio_stations (id, cat_id, name, stream_url, logo_url, bitrate, sort_order, is_active) VALUES (?, ?, ?, ?, ?, ?, ?, 1)")
            ->execute(['q2', 'quran', 'القرآن الكريم - مشاري العفاسي', 'https://backup.qurango.net/radio/mishary_alafasi', '', 128, 2]);
    }

    // ── Auto-migrate devices.password for MAC auto-restore ──
    try {
        $cols = $pdo->query("PRAGMA table_info(devices)")->fetchAll(PDO::FETCH_COLUMN, 1);
        if (is_array($cols) && !in_array('password', $cols, true)) {
            $pdo->exec("ALTER TABLE devices ADD COLUMN password TEXT NOT NULL DEFAULT ''");
        }
    } catch (Throwable $e) {}

        // Seed welcome announcement if empty
    $countNotif = (int)$pdo->query("SELECT COUNT(*) FROM notifications")->fetchColumn();
    if ($countNotif === 0) {
        $pdo->prepare("INSERT INTO notifications (type, target_user, title, message, is_read, is_active, created_at) VALUES ('ann', '', 'أهلاً بك في سيرفر VORIX', 'تم ربط التطبيق بنجاح مع لوحة التحكم الخاصة بك.', 0, 1, ?)")
            ->execute([$now]);
    }
}

function lydex_settings(): array
{
    $pdo = lydex_db();
    $rows = $pdo->query("SELECT k, v FROM settings")->fetchAll();
    $out = [];
    foreach ($rows as $r) {
        $out[$r['k']] = $r['v'];
    }
    return $out;
}

function lydex_set_setting(string $key, string $val): void
{
    $pdo = lydex_db();
    $stmt = $pdo->prepare("INSERT INTO settings (k, v, updated_at) VALUES (?, ?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = excluded.updated_at");
    $stmt->execute([$key, $val, time()]);
}

function lydex_json(array $data, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Access-Control-Allow-Origin: *');
    header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function lydex_client_ip(): string
{
    foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'REMOTE_ADDR'] as $k) {
        if (!empty($_SERVER[$k])) {
            $parts = explode(',', $_SERVER[$k]);
            return trim($parts[0]);
        }
    }
    return '0.0.0.0';
}

function lydex_base_url(): string
{
    $scheme = ((!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https')) ? 'https' : 'http';
    $host = $_SERVER['HTTP_HOST'] ?? 'localhost:8080';
    $scriptDir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/')), '/');
    // Strip /api/tv or /api if called from API endpoint
    $scriptDir = preg_replace('#/api(/tv)?$#', '', $scriptDir);
    return $scheme . '://' . $host . $scriptDir;
}

function lydex_is_logged_in(): bool
{
    if (empty($_SESSION['lydex_admin_id'])) {
        return false;
    }
    $now = time();
    if (!empty($_SESSION['vorix_last_act']) && ($now - (int)$_SESSION['vorix_last_act']) > 7200) {
        session_unset();
        session_destroy();
        return false;
    }
    $uaHash = hash('sha256', (string)($_SERVER['HTTP_USER_AGENT'] ?? ''));
    if (!empty($_SESSION['vorix_ua_hash']) && !hash_equals($_SESSION['vorix_ua_hash'], $uaHash)) {
        session_unset();
        session_destroy();
        return false;
    }
    $_SESSION['vorix_last_act'] = $now;
    return true;
}

function lydex_csrf_token(): string
{
    if (empty($_SESSION['lydex_csrf'])) {
        $_SESSION['lydex_csrf'] = bin2hex(random_bytes(16));
    }
    return $_SESSION['lydex_csrf'];
}

function lydex_h(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
