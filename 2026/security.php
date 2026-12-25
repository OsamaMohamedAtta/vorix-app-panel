<?php
/**
 * VORIX Shield v3.0 — Multi-Layer Anti-DDoS, WAF, Math CAPTCHA & DB Protection
 * Zero-DB-Lock file-based rate limiter + IP Blacklist + Scanner/SQLi Blocker
 */

if (!defined('LYDEX_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

define('VORIX_RL_DIR', LYDEX_DATA_DIR . '/.ratelimit');
define('VORIX_BAN_DIR', LYDEX_DATA_DIR . '/.bans');

foreach ([VORIX_RL_DIR, VORIX_BAN_DIR] as $_d) {
    if (!is_dir($_d)) {
        @mkdir($_d, 0700, true);
    }
}

/**
 * Send hardened HTTP security headers on every response.
 */
function vorix_security_headers(bool $isApi = false): void
{
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('X-XSS-Protection: 1; mode=block');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()');
    if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    }
    if (!$isApi) {
        header("Content-Security-Policy: default-src 'self'; img-src 'self' data: https: http:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
    }
}

/**
 * Validate and normalize client IP (Cloudflare / Proxy safe).
 */
function vorix_safe_ip(): string
{
    foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'REMOTE_ADDR'] as $k) {
        if (!empty($_SERVER[$k])) {
            $first = trim(explode(',', (string)$_SERVER[$k])[0]);
            if (filter_var($first, FILTER_VALIDATE_IP)) {
                return $first;
            }
        }
    }
    return '0.0.0.0';
}

/**
 * Check if an IP is temporarily banned in fast file cache (0ms, no SQLite lock).
 */
function vorix_is_temp_banned(string $ip): int
{
    $f = VORIX_BAN_DIR . '/' . md5($ip) . '.ban';
    if (!is_file($f)) {
        return 0;
    }
    $until = (int)@file_get_contents($f);
    if ($until > time()) {
        return $until - time();
    }
    @unlink($f);
    return 0;
}

function vorix_temp_ban_ip(string $ip, int $seconds = 300): void
{
    $f = VORIX_BAN_DIR . '/' . md5($ip) . '.ban';
    @file_put_contents($f, (string)(time() + $seconds), LOCK_EX);
    @chmod($f, 0600);
}

function vorix_unban_ip_file(string $ip): void
{
    $f = VORIX_BAN_DIR . '/' . md5($ip) . '.ban';
    if (is_file($f)) {
        @unlink($f);
    }
}

/**
 * Log security event into SQLite (safe non-fatal wrapper).
 */
function vorix_log_security(string $event, string $detail = '', string $ip = ''): void
{
    try {
        if (!function_exists('lydex_db')) {
            return;
        }
        $pdo = lydex_db();
        $ip = $ip !== '' ? $ip : vorix_safe_ip();
        $ua = substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 180);
        $uri = substr((string)($_SERVER['REQUEST_URI'] ?? ''), 0, 180);
        $stmt = $pdo->prepare("INSERT INTO security_logs (ip_address, event_type, detail, user_agent, request_uri, created_at) VALUES (?, ?, ?, ?, ?, ?)");
        $stmt->execute([$ip, $event, substr($detail, 0, 240), $ua, $uri, time()]);
        // Keep last 500 security logs max
        if (mt_rand(1, 20) === 1) {
            $pdo->exec("DELETE FROM security_logs WHERE id NOT IN (SELECT id FROM security_logs ORDER BY id DESC LIMIT 500)");
        }
    } catch (Throwable $e) {
        // Never break request on logging error
    }
}

/**
 * Zero-DB-Lock Sliding-Window Rate Limiter & WAF Shield.
 * $zone: 'api' (60 req/60s, burst ban >120/60s) | 'admin' (30 req/60s) | 'login' (10 req/300s)
 */
function vorix_shield_check(string $zone = 'api'): void
{
    $isApi = ($zone === 'api');
    vorix_security_headers($isApi);

    $ip = vorix_safe_ip();
    $ua = strtolower((string)($_SERVER['HTTP_USER_AGENT'] ?? ''));

    // 1. Fast file-based temporary ban check (no DB hit)
    $remBan = vorix_is_temp_banned($ip);
    if ($remBan > 0) {
        http_response_code(429);
        header('Retry-After: ' . $remBan);
        if ($isApi) {
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['ok' => false, 'error' => 'تم حظر عنوان IP مؤقتاً بسبب كثرة الطلبات', 'retry_after' => $remBan], JSON_UNESCAPED_UNICODE);
        } else {
            echo '<!DOCTYPE html><html lang="ar" dir="rtl"><meta charset="UTF-8"><body style="background:#040a1a;color:#ff8a8e;font-family:system-ui;display:flex;align-items:center;justify-content:center;min-height:100vh;text-align:center"><div><h2>🛡️ تم حظر الوصول مؤقتاً</h2><p>بسبب نشاط غير طبيعي أو محاولات متكررة. أعد المحاولة بعد ' . $remBan . ' ثانية.</p></div></body></html>';
        }
        exit;
    }

    // 2. Bad Bot / Vulnerability Scanner Blocker
    $badBots = ['sqlmap', 'nikto', 'nmap', 'masscan', 'acunetix', 'dirbuster', 'gobuster', 'zgrab', 'wpscan', 'nuclei', 'havij', 'netsparker', 'nessus'];
    foreach ($badBots as $bot) {
        if ($ua !== '' && strpos($ua, $bot) !== false) {
            vorix_temp_ban_ip($ip, 1800);
            vorix_log_security('WAF_BOT', 'Blocked scanner: ' . $bot, $ip);
            http_response_code(403);
            exit('Forbidden');
        }
    }

    // 3. Lightweight WAF: SQLi / Path Traversal / XSS probe detection on query string
    $qs = urldecode((string)($_SERVER['QUERY_STRING'] ?? ''));
    if ($qs !== '') {
        $wafPatterns = [
            '/(\bunion\b.+\bselect\b|\bselect\b.+\bfrom\b|\bdrop\s+table\b|\binformation_schema\b|\bsleep\s*\(|\bbenchmark\s*\()/i',
            '/(\.\.\/|\.\.\\\\|\/etc\/passwd|\/proc\/self|php:\/\/input|base64_decode\s*\()/i',
            '/(<script\b|javascript:|onerror\s*=|onload\s*=)/i',
        ];
        foreach ($wafPatterns as $pat) {
            if (preg_match($pat, $qs)) {
                vorix_temp_ban_ip($ip, 900);
                vorix_log_security('WAF_PROBE', 'Blocked malicious query: ' . substr($qs, 0, 120), $ip);
                http_response_code(403);
                exit('Forbidden');
            }
        }
    }

    // 4. Sliding-Window Anti-DDoS Rate Limiter (file-based, atomic LOCK_EX)
    $limits = [
        'api'   => ['window' => 60,  'max' => 65, 'ban_at' => 130, 'ban_sec' => 300],
        'admin' => ['window' => 60,  'max' => 45, 'ban_at' => 90,  'ban_sec' => 600],
        'login' => ['window' => 300, 'max' => 12, 'ban_at' => 20,  'ban_sec' => 900],
    ];
    $cfg = $limits[$zone] ?? $limits['api'];
    $rlFile = VORIX_RL_DIR . '/' . $zone . '_' . md5($ip) . '.rl';
    $now = time();
    $hits = [];

    $fp = @fopen($rlFile, 'c+');
    if ($fp) {
        if (flock($fp, LOCK_EX)) {
            $raw = stream_get_contents($fp);
            if ($raw) {
                foreach (explode(',', trim($raw)) as $ts) {
                    $t = (int)$ts;
                    if ($t > ($now - $cfg['window'])) {
                        $hits[] = $t;
                    }
                }
            }
            $hits[] = $now;
            ftruncate($fp, 0);
            rewind($fp);
            fwrite($fp, implode(',', $hits));
            fflush($fp);
            flock($fp, LOCK_UN);
        }
        fclose($fp);
        @chmod($rlFile, 0600);
    }

    $count = count($hits);
    if ($count >= $cfg['ban_at']) {
        vorix_temp_ban_ip($ip, $cfg['ban_sec']);
        vorix_log_security('DDOS_BAN', "Flood detected on {$zone}: {$count} req/{$cfg['window']}s", $ip);
        http_response_code(429);
        header('Retry-After: ' . $cfg['ban_sec']);
        exit('Too Many Requests');
    }
    if ($count > $cfg['max']) {
        if ($count === $cfg['max'] + 1) {
            vorix_log_security('RATE_LIMIT', "Rate limit exceeded on {$zone}: {$count} req/{$cfg['window']}s", $ip);
        }
        http_response_code(429);
        header('Retry-After: ' . $cfg['window']);
        if ($isApi) {
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['ok' => false, 'error' => 'Rate limit exceeded'], JSON_UNESCAPED_UNICODE);
        } else {
            echo 'Too Many Requests — Please slow down.';
        }
        exit;
    }

    // 5. Check permanent IP blacklist from SQLite (only for non-cached admin or occasional API check)
    if (!$isApi || mt_rand(1, 5) === 1) {
        try {
            $pdo = lydex_db();
            $st = $pdo->prepare("SELECT reason, expires_at FROM ip_blacklist WHERE ip_address = ? LIMIT 1");
            $st->execute([$ip]);
            $row = $st->fetch();
            if ($row) {
                $exp = (int)$row['expires_at'];
                if ($exp === 0 || $exp > $now) {
                    vorix_temp_ban_ip($ip, $exp > 0 ? ($exp - $now) : 600);
                    http_response_code(403);
                    exit('Access Denied');
                }
            }
        } catch (Throwable $e) {
            // ignore
        }
    }

    // 6. Occasional garbage collection of stale rate-limit files (1% chance)
    if (mt_rand(1, 100) === 1) {
        foreach (glob(VORIX_RL_DIR . '/*.rl') ?: [] as $f) {
            if (@filemtime($f) < ($now - 600)) {
                @unlink($f);
            }
        }
    }
}

/**
 * Track failed login attempts per IP (5 failures = 15-minute lockout).
 */
function vorix_record_login_fail(string $username): int
{
    $ip = vorix_safe_ip();
    $f = VORIX_RL_DIR . '/loginfail_' . md5($ip) . '.rl';
    $now = time();
    $fails = [];
    if (is_file($f)) {
        foreach (explode(',', trim((string)@file_get_contents($f))) as $ts) {
            $t = (int)$ts;
            if ($t > ($now - 900)) {
                $fails[] = $t;
            }
        }
    }
    $fails[] = $now;
    @file_put_contents($f, implode(',', $fails), LOCK_EX);
    $cnt = count($fails);
    vorix_log_security('LOGIN_FAIL', "Failed login for user '{$username}' (attempt {$cnt}/5)", $ip);
    if ($cnt >= 5) {
        vorix_temp_ban_ip($ip, 900);
        vorix_log_security('LOGIN_LOCKOUT', "Locked out IP for 15 min after 5 failed logins", $ip);
    }
    return max(0, 5 - $cnt);
}

function vorix_clear_login_fails(): void
{
    $f = VORIX_RL_DIR . '/loginfail_' . md5(vorix_safe_ip()) . '.rl';
    if (is_file($f)) {
        @unlink($f);
    }
}

/**
 * Human Verification Math CAPTCHA (رقم + رقم = ؟)
 */
function vorix_captcha_generate(): string
{
    $a = random_int(2, 15);
    $b = random_int(2, 14);
    $_SESSION['vorix_captcha_ans'] = $a + $b;
    $_SESSION['vorix_captcha_q']   = "{$a} + {$b}";
    $_SESSION['vorix_captcha_ts']  = time();
    return $_SESSION['vorix_captcha_q'];
}

function vorix_captcha_question(): string
{
    if (empty($_SESSION['vorix_captcha_q']) || empty($_SESSION['vorix_captcha_ts']) || (time() - (int)$_SESSION['vorix_captcha_ts']) > 600) {
        return vorix_captcha_generate();
    }
    return (string)$_SESSION['vorix_captcha_q'];
}

function vorix_captcha_verify(string $input): bool
{
    $expected = $_SESSION['vorix_captcha_ans'] ?? null;
    $ts = (int)($_SESSION['vorix_captcha_ts'] ?? 0);
    // Always consume CAPTCHA immediately (single-use prevents replay attacks)
    unset($_SESSION['vorix_captcha_ans'], $_SESSION['vorix_captcha_q'], $_SESSION['vorix_captcha_ts']);

    if ($expected === null || (time() - $ts) > 600) {
        return false;
    }
    // Support both Western (0-9) and Eastern Arabic (٠-٩) digits cleanly
    $normalized = strtr(trim($input), [
        '٠' => '0', '١' => '1', '٢' => '2', '٣' => '3', '٤' => '4',
        '٥' => '5', '٦' => '6', '٧' => '7', '٨' => '8', '٩' => '9',
    ]);
    if ($normalized === '' || !ctype_digit($normalized)) {
        return false;
    }
    return ((int)$normalized) === ((int)$expected);
}
