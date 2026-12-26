<?php
/**
 * VORIX Control Panel — Full Luxury Responsive Dashboard
 * Features: 2-Column Card Layout, Modal Popup Pages, Live Analytics, Full API Coverage
 * Zero external CDN dependencies (100% KSWEB offline & Production Hosting compatible)
 */
require_once __DIR__ . '/config.php';
vorix_shield_check(($_POST['form_action'] ?? '') === 'login' ? 'login' : 'admin');

$pdo = lydex_db();
$flashMsg = '';
$flashType = 'ok';

// Handle Logout
if (isset($_GET['logout'])) {
    session_destroy();
    header('Location: admin.php');
    exit;
}

// Handle DB Backup Download (CSRF-protected + WAL Checkpoint)
if (isset($_GET['download_db']) && lydex_is_logged_in()) {
    $dlCsrf = (string)($_GET['csrf'] ?? '');
    if (hash_equals(lydex_csrf_token(), $dlCsrf) && file_exists(LYDEX_DB_PATH)) {
        try { $pdo->exec('PRAGMA wal_checkpoint(TRUNCATE);'); } catch (Throwable $e) {}
        vorix_log_security('DB_BACKUP', 'Admin downloaded SQLite backup');
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="vorix_vault_backup_' . date('Y-m-d_H-i') . '.sqlite"');
        header('Content-Length: ' . filesize(LYDEX_DB_PATH));
        readfile(LYDEX_DB_PATH);
        exit;
    }
}

// Handle Login POST (CSRF + Honeypot + Math CAPTCHA + Anti-Bruteforce Lockout)
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['form_action'] ?? '') === 'login') {
    $u = trim((string)($_POST['username'] ?? ''));
    $p = (string)($_POST['password'] ?? '');
    $cap = trim((string)($_POST['captcha_ans'] ?? ''));
    $hp  = trim((string)($_POST['website_url'] ?? ''));
    $tok = (string)($_POST['login_csrf'] ?? '');

    if ($hp !== '') {
        vorix_temp_ban_ip(vorix_safe_ip(), 1800);
        vorix_log_security('HONEYPOT_TRAP', 'Bot filled hidden login trap');
        http_response_code(403);
        exit('Forbidden');
    } elseif (!hash_equals(lydex_csrf_token(), $tok)) {
        $flashMsg = 'انتهت جلسة الحماية (CSRF)، يرجى تحديث الصفحة والمحاولة مجدداً.';
        $flashType = 'err';
    } elseif (!vorix_captcha_verify($cap)) {
        $left = vorix_record_login_fail($u . ' [bad_captcha]');
        $flashMsg = 'إجابة التحقق البشري غير صحيحة! المحاولات المتبقية قبل الحظر: ' . $left;
        $flashType = 'err';
    } else {
        $stmt = $pdo->prepare("SELECT * FROM admin_users WHERE username = ? LIMIT 1");
        $stmt->execute([$u]);
        $adm = $stmt->fetch();
        if ($adm && password_verify($p, $adm['password_hash'])) {
            vorix_clear_login_fails();
            session_regenerate_id(true);
            $_SESSION['lydex_admin_id'] = (int)$adm['id'];
            $_SESSION['lydex_admin_user'] = $adm['username'];
            $_SESSION['vorix_last_act'] = time();
            $_SESSION['vorix_ua_hash'] = hash('sha256', (string)($_SERVER['HTTP_USER_AGENT'] ?? ''));
            $_SESSION['vorix_default_pw'] = password_verify('admin123', $adm['password_hash']) ? 1 : 0;
            vorix_log_security('LOGIN_OK', 'Admin logged in: ' . $adm['username']);
            header('Location: admin.php');
            exit;
        } else {
            $left = vorix_record_login_fail($u);
            $flashMsg = 'اسم المستخدم أو كلمة المرور غير صحيحة. المتبقي: ' . $left . ' محاولات';
            $flashType = 'err';
        }
    }
}

// Render Login Screen if not logged in
if (!lydex_is_logged_in()):
?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<title>تسجيل الدخول — VORIX Panel</title>
<style>
*{box-sizing:border-box;margin:0;padding:0;font-family:system-ui,-apple-system,"Segoe UI",Tahoma,Arial,sans-serif}
body{background:#040a1a;color:#f3efe6;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:18px;background-image:radial-gradient(circle at top,#1f1809 0%,#040a1a 60%)}
.login-box{width:100%;max-width:390px;background:#0a1329;border:1px solid rgba(0,168,255,.25);border-radius:20px;padding:28px 24px;box-shadow:0 24px 60px rgba(0,0,0,.6)}
.brand{text-align:center;margin-bottom:22px}
.brand-badge{display:inline-flex;align-items:center;justify-content:center;width:58px;height:58px;border-radius:16px;background:linear-gradient(135deg,#ff7a00,#0088ff);color:#040a1a;font-weight:900;font-size:22px;margin-bottom:10px;box-shadow:0 8px 24px rgba(0,168,255,.3)}
.brand h1{font-size:22px;color:#ff7a00;letter-spacing:.5px}
.brand p{font-size:13px;color:#9da3b4;margin-top:4px}
.fg{margin-bottom:14px}
label{display:block;font-size:13px;color:#d6d0c2;margin-bottom:6px;font-weight:600}
input{width:100%;padding:12px 14px;border-radius:12px;border:1px solid #262c3d;background:#0b0d14;color:#fff;font-size:14px;outline:none}
input:focus{border-color:#ff7a00}
.btn{width:100%;padding:13px;border:none;border-radius:12px;background:linear-gradient(135deg,#ff7a00,#ff9500);color:#040a1a;font-size:15px;font-weight:800;cursor:pointer;margin-top:6px}
.err{background:rgba(229,72,77,.15);border:1px solid rgba(229,72,77,.4);color:#ff8a8e;padding:10px 12px;border-radius:10px;font-size:13px;margin-bottom:14px;text-align:center}
.hint{margin-top:16px;text-align:center;font-size:12px;color:#788096}
</style>
</head>
<body>
<div class="login-box">
  <div class="brand">
    <img src="uploads/vorix_logo_v3.png?v=23" alt="VORIX" style="width:168px;height:auto;border-radius:14px;margin-bottom:10px;box-shadow:0 10px 28px rgba(0,168,255,.28)">
    <h1>VORIX</h1>
    <p>لوحة التحكم الشاملة للتطبيق</p>
  </div>
  <?php if ($flashMsg): ?><div class="err"><?= lydex_h($flashMsg) ?></div><?php endif; ?>
  <?php $captchaQ = vorix_captcha_generate(); ?>
  <form method="post" autocomplete="off">
    <input type="hidden" name="form_action" value="login">
    <input type="hidden" name="login_csrf" value="<?= lydex_h(lydex_csrf_token()) ?>">
    <div style="position:absolute;left:-9999px;opacity:0;height:0;overflow:hidden" aria-hidden="true">
      <input type="text" name="website_url" tabindex="-1" autocomplete="off">
    </div>
    <div class="fg"><label>اسم المستخدم</label><input name="username" placeholder="اسم المستخدم" required autocomplete="username"></div>
    <div class="fg"><label>كلمة المرور</label><input type="password" name="password" placeholder="••••••••" required autocomplete="current-password"></div>
    <div class="fg" style="background:rgba(0,168,255,.08);border:1px solid rgba(0,168,255,.28);border-radius:12px;padding:12px">
      <label style="color:#00c2ff;display:flex;justify-content:space-between;align-items:center">
        <span>🛡️ التحقق البشري: كم يساوي؟</span>
        <b style="font-size:18px;color:#ff9500;letter-spacing:1px;direction:ltr"><?= lydex_h($captchaQ) ?> = ?</b>
      </label>
      <input type="text" name="captcha_ans" inputmode="numeric" placeholder="أدخل الناتج الرقمي هنا..." required autocomplete="off" style="margin-top:6px;text-align:center;font-size:16px;font-weight:700">
    </div>
    <button class="btn" type="submit">🔐 دخول آمن إلى اللوحة</button>
  </form>
  <div class="hint">🛡️ محمي بدرع VORIX Anti-DDoS &amp; WAF — v3.0 SHIELD</div>
</div>
</body>
</html>
<?php
exit;
endif;

// ============================================================================
// HANDLE AUTHENTICATED POST ACTIONS
// ============================================================================
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $act = (string)($_POST['form_action'] ?? '');
    $csrf = (string)($_POST['csrf'] ?? '');
    if (!hash_equals(lydex_csrf_token(), $csrf)) {
        $flashMsg = 'انتهت جلسة الحماية (CSRF)، يرجى إعادة المحاولة.';
        $flashType = 'err';
    } else {
        try {
            // 1. Save Servers & UA
            if ($act === 'save_servers') {
                $oldPrimary = rtrim(trim((string)lydex_get_setting('server', '')), '/');
                $primary = rtrim(trim((string)($_POST['server'] ?? '')), '/');
                $lines = preg_split('/\r\n|\r|\n/', (string)($_POST['servers_list'] ?? ''));
                $list = [];
                foreach ($lines as $ln) {
                    $ln = trim($ln);
                    if ($ln !== '') $list[] = $ln;
                }
                if ($primary !== '' && !in_array($primary, $list, true)) {
                    array_unshift($list, $primary);
                }
                if ($primary === '' && !empty($list)) {
                    $primary = $list[0];
                }
                lydex_set_setting('server', $primary);
                lydex_set_setting('servers_json', json_encode(array_values(array_unique($list)), JSON_UNESCAPED_SLASHES));
                lydex_set_setting('ua', trim((string)($_POST['ua'] ?? 'VLC/3.0.20 LibVLC/3.0.20')) ?: 'VLC/3.0.20 LibVLC/3.0.20');
                if ($primary !== '' && $primary !== $oldPrimary) {
                    $pdo->prepare("UPDATE devices SET pending_cid=?, pending_cmd='refresh', pending_msg='' WHERE is_blocked=0")->execute([time()]);
                    $flashMsg = 'تم تحديث الدومين الرئيسي وإرساله تلقائياً لجميع المستخدمين دفعة واحدة.';
                } else {
                    $flashMsg = 'تم حفظ إعدادات السيرفرات و User-Agent بنجاح.';
                }
            }

            // 2. Save Appearance, Features & Maintenance
            elseif ($act === 'save_appearance') {
                $logoUrl = trim((string)($_POST['tv_logo'] ?? ''));
                if (!empty($_FILES['logo_file']['name']) && $_FILES['logo_file']['error'] === UPLOAD_ERR_OK) {
                    $ext = strtolower(pathinfo($_FILES['logo_file']['name'], PATHINFO_EXTENSION));
                    if (in_array($ext, ['png', 'jpg', 'jpeg', 'webp'], true) && @getimagesize($_FILES['logo_file']['tmp_name']) !== false) {
                        $fname = 'logo_' . time() . '.' . $ext;
                        if (@move_uploaded_file($_FILES['logo_file']['tmp_name'], LYDEX_UPLOADS_DIR . '/' . $fname)) {
                            $logoUrl = lydex_base_url() . '/uploads/' . $fname;
                        }
                    }
                }
                lydex_set_setting('panel_title', trim((string)($_POST['panel_title'] ?? 'VORIX')));
                lydex_set_setting('tv_logo', $logoUrl);
                lydex_set_setting('notice', trim((string)($_POST['notice'] ?? '')));
                lydex_set_setting('maint_on', !empty($_POST['maint_on']) ? '1' : '0');
                lydex_set_setting('maint_msg', trim((string)($_POST['maint_msg'] ?? '')));
                lydex_set_setting('tv_act', '0');
                lydex_set_setting('tv_theme_default', trim((string)($_POST['tv_theme_default'] ?? 'gold')));
                $thHide = isset($_POST['th_hide']) && is_array($_POST['th_hide']) ? array_values($_POST['th_hide']) : [];
                lydex_set_setting('tv_th_hide_json', json_encode($thHide));
                lydex_set_setting('feat_exit', !empty($_POST['feat_exit']) ? '1' : '0');
                lydex_set_setting('feat_theme', !empty($_POST['feat_theme']) ? '1' : '0');
                lydex_set_setting('feat_dns', !empty($_POST['feat_dns']) ? '1' : '0');
                lydex_set_setting('feat_engine', !empty($_POST['feat_engine']) ? '1' : '0');
                lydex_set_setting('feat_afr', !empty($_POST['feat_afr']) ? '1' : '0');
                $flashMsg = 'تم تحديث المظهر والميزات وحالة الصيانة بنجاح.';
            }

            // 3. Save OTA Update
            elseif ($act === 'save_update') {
                $updUrl = trim((string)($_POST['upd_url'] ?? ''));
                if (!empty($_FILES['apk_file']['name']) && $_FILES['apk_file']['error'] === UPLOAD_ERR_OK) {
                    $ext = strtolower(pathinfo($_FILES['apk_file']['name'], PATHINFO_EXTENSION));
                    if ($ext === 'apk') {
                        $fname = 'VORIX-update-' . time() . '.apk';
                        if (@move_uploaded_file($_FILES['apk_file']['tmp_name'], LYDEX_UPLOADS_DIR . '/' . $fname)) {
                            $updUrl = lydex_base_url() . '/uploads/' . $fname;
                        }
                    }
                }
                lydex_set_setting('upd_enabled', !empty($_POST['upd_enabled']) ? '1' : '0');
                lydex_set_setting('upd_code', (string)max(1, (int)($_POST['upd_code'] ?? 376)));
                lydex_set_setting('upd_name', trim((string)($_POST['upd_name'] ?? '3.6.16')));
                lydex_set_setting('upd_url', $updUrl);
                lydex_set_setting('upd_notes', trim((string)($_POST['upd_notes'] ?? '')));
                lydex_set_setting('upd_force', !empty($_POST['upd_force']) ? '1' : '0');
                $flashMsg = 'تم حفظ إعدادات التحديث الهوائي (OTA) بنجاح.';
            }

            // 4. User Quick Action (Block/Unblock all devices of user or Logout)
            elseif ($act === 'user_op') {
                $uname = trim((string)($_POST['username'] ?? ''));
                $op = (string)($_POST['op'] ?? '');
                if ($uname !== '') {
                    if ($op === 'block') {
                        $pdo->prepare("UPDATE devices SET is_blocked=1, block_msg='تم إيقاف هذا الحساب من الإدارة.' WHERE username=?")->execute([$uname]);
                        $flashMsg = "تم حظر جميع أجهزة المستخدم {$uname}.";
                    } elseif ($op === 'unblock') {
                        $pdo->prepare("UPDATE devices SET is_blocked=0, block_msg='' WHERE username=?")->execute([$uname]);
                        $flashMsg = "تم فك الحظر عن أجهزة المستخدم {$uname}.";
                    } elseif ($op === 'logout') {
                        $pdo->prepare("UPDATE devices SET password='', pending_cid=?, pending_cmd='logout', pending_msg='' WHERE username=?")->execute([time(), $uname]);
                        $flashMsg = "تم إرسال أمر تسجيل الخروج لجميع أجهزة المستخدم {$uname}.";
                    } elseif ($op === 'refresh') {
                        $pdo->prepare("UPDATE devices SET pending_cid=?, pending_cmd='refresh', pending_msg='' WHERE username=?")->execute([time(), $uname]);
                        $flashMsg = "تم إرسال أمر تحديث القوائم للمستخدم {$uname}.";
                    }
                }
            }

            // 6. Device Remote Control (Block/Unblock + Instant Command refresh/logout/msg + Delete)
            elseif ($act === 'device_ctl') {
                $id = (int)($_POST['id'] ?? 0);
                $op = (string)($_POST['op'] ?? '');
                if ($op === 'delete') {
                    $pdo->prepare("DELETE FROM devices WHERE id=?")->execute([$id]);
                    $flashMsg = 'تم حذف الجهاز من السجل.';
                } else {
                    $isBlocked = !empty($_POST['is_blocked']) ? 1 : 0;
                    $blockMsg = trim((string)($_POST['block_msg'] ?? ''));
                    $cmd = trim((string)($_POST['pending_cmd'] ?? ''));
                    $msg = trim((string)($_POST['pending_msg'] ?? ''));
                    if (in_array($cmd, ['refresh', 'logout', 'msg'], true)) {
                        $cid = time();
                        $pdo->prepare("UPDATE devices SET is_blocked=?, block_msg=?, pending_cid=?, pending_cmd=?, pending_msg=? WHERE id=?")
                            ->execute([$isBlocked, $blockMsg, $cid, $cmd, $msg, $id]);
                        $flashMsg = 'تم إرسال الأمر عن بُعد وتحديث حالة الجهاز بنجاح.';
                    } else {
                        $pdo->prepare("UPDATE devices SET is_blocked=?, block_msg=? WHERE id=?")
                            ->execute([$isBlocked, $blockMsg, $id]);
                        $flashMsg = 'تم تحديث حالة الحظر للجهاز بنجاح.';
                    }
                }
            }

            // 7. Broadcast Command to ALL Devices
            elseif ($act === 'broadcast_cmd') {
                $cmd = trim((string)($_POST['cmd'] ?? ''));
                $msg = trim((string)($_POST['msg'] ?? ''));
                if (in_array($cmd, ['refresh', 'logout', 'msg'], true)) {
                    $cid = time();
                    $pdo->prepare("UPDATE devices SET pending_cid=?, pending_cmd=?, pending_msg=?")
                        ->execute([$cid, $cmd, $msg]);
                    $flashMsg = 'تم تعميم الأمر الفوري على جميع الأجهزة المتصلة.';
                }
            }

            // 8. Notifications (Add / Delete)
            elseif ($act === 'add_notif') {
                $type = ($_POST['type'] ?? 'ann') === 'mine' ? 'mine' : 'ann';
                $target = trim((string)($_POST['target_user'] ?? ''));
                $title = trim((string)($_POST['title'] ?? ''));
                $message = trim((string)($_POST['message'] ?? ''));
                if ($message !== '') {
                    $pdo->prepare("INSERT INTO notifications (type, target_user, title, message, is_read, is_active, created_at) VALUES (?, ?, ?, ?, 0, 1, ?)")
                        ->execute([$type, $type === 'mine' ? $target : '', $title ?: 'إشعار من VORIX', $message, time()]);
                    $flashMsg = 'تم إرسال الإشعار بنجاح.';
                }
            } elseif ($act === 'del_notif') {
                $pdo->prepare("DELETE FROM notifications WHERE id=?")->execute([(int)($_POST['id'] ?? 0)]);
                $flashMsg = 'تم حذف الإشعار.';
            }

            // 9. Radio (Toggle / Add Cat / Del Cat / Add Station / Del Station)
            elseif ($act === 'radio_toggle') {
                lydex_set_setting('radio_on', !empty($_POST['radio_on']) ? '1' : '0');
                $flashMsg = 'تم تحديث حالة قسم الراديو.';
            } elseif ($act === 'add_radio_cat') {
                $cid = preg_replace('/[^a-zA-Z0-9_-]/', '', trim((string)($_POST['cat_id'] ?? ''))) ?: ('cat_' . time());
                $cname = trim((string)($_POST['cat_name'] ?? ''));
                if ($cname !== '') {
                    $pdo->prepare("INSERT OR REPLACE INTO radio_cats (id, name, sort_order, is_active) VALUES (?, ?, ?, 1)")
                        ->execute([$cid, $cname, (int)($_POST['sort_order'] ?? 0)]);
                    $flashMsg = 'تمت إضافة تصنيف الراديو.';
                }
            } elseif ($act === 'del_radio_cat') {
                $cid = trim((string)($_POST['cat_id'] ?? ''));
                $pdo->prepare("DELETE FROM radio_stations WHERE cat_id=?")->execute([$cid]);
                $pdo->prepare("DELETE FROM radio_cats WHERE id=?")->execute([$cid]);
                $flashMsg = 'تم حذف التصنيف ومحطاته.';
            } elseif ($act === 'add_radio_st') {
                $sid = 'st_' . substr(md5(uniqid('', true)), 0, 8);
                $cid = trim((string)($_POST['cat_id'] ?? ''));
                $name = trim((string)($_POST['name'] ?? ''));
                $url = trim((string)($_POST['stream_url'] ?? ''));
                $logo = trim((string)($_POST['logo_url'] ?? ''));
                $br = max(32, (int)($_POST['bitrate'] ?? 128));
                if ($name !== '' && $url !== '') {
                    $pdo->prepare("INSERT INTO radio_stations (id, cat_id, name, stream_url, logo_url, bitrate, sort_order, is_active) VALUES (?, ?, ?, ?, ?, ?, 0, 1)")
                        ->execute([$sid, $cid, $name, $url, $logo, $br]);
                    $flashMsg = 'تمت إضافة محطة الراديو بنجاح.';
                }
            } elseif ($act === 'del_radio_st') {
                $pdo->prepare("DELETE FROM radio_stations WHERE id=?")->execute([trim((string)($_POST['id'] ?? ''))]);
                $flashMsg = 'تم حذف محطة الراديو.';
            }

            // 10. EPG (Toggle / Add Channel / Del Channel / Add Program / Del Program)
            elseif ($act === 'epg_toggle') {
                lydex_set_setting('epg_on', !empty($_POST['epg_on']) ? '1' : '0');
                lydex_set_setting('epg_bar', !empty($_POST['epg_bar']) ? '1' : '0');
                $flashMsg = 'تم تحديث إعدادات دليل البرامج EPG.';
            } elseif ($act === 'add_epg_ch') {
                $sig = strtolower(trim((string)($_POST['sig'] ?? '')));
                $dname = trim((string)($_POST['display_name'] ?? ''));
                $aliases = trim((string)($_POST['aliases'] ?? ''));
                if ($sig !== '' && $dname !== '') {
                    $pdo->prepare("INSERT OR REPLACE INTO epg_channels (sig, display_name, aliases, is_active) VALUES (?, ?, ?, 1)")
                        ->execute([$sig, $dname, $aliases]);
                    $flashMsg = 'تم حفظ قناة EPG بنجاح.';
                }
            } elseif ($act === 'del_epg_ch') {
                $sig = trim((string)($_POST['sig'] ?? ''));
                $pdo->prepare("DELETE FROM epg_programs WHERE channel_sig=?")->execute([$sig]);
                $pdo->prepare("DELETE FROM epg_channels WHERE sig=?")->execute([$sig]);
                $flashMsg = 'تم حذف القناة وبرامجها.';
            } elseif ($act === 'add_epg_prog') {
                $sig = strtolower(trim((string)($_POST['channel_sig'] ?? '')));
                $tar = trim((string)($_POST['title_ar'] ?? ''));
                $ten = trim((string)($_POST['title_en'] ?? ''));
                $sTs = strtotime((string)($_POST['start_dt'] ?? ''));
                $eTs = strtotime((string)($_POST['end_dt'] ?? ''));
                if ($sig !== '' && $tar !== '' && $sTs && $eTs && $eTs > $sTs) {
                    $pdo->prepare("INSERT INTO epg_programs (channel_sig, title_ar, title_en, start_ts, end_ts) VALUES (?, ?, ?, ?, ?)")
                        ->execute([$sig, $tar, $ten, $sTs, $eTs]);
                    $flashMsg = 'تمت إضافة البرنامج إلى دليل EPG.';
                } else {
                    $flashMsg = 'يرجى التأكد من صحة التوقيت (النهاية بعد البداية).';
                    $flashType = 'err';
                }
            } elseif ($act === 'del_epg_prog') {
                $pdo->prepare("DELETE FROM epg_programs WHERE id=?")->execute([(int)($_POST['id'] ?? 0)]);
                $flashMsg = 'تم حذف البرنامج.';
            }

            // 11. Recent Movies & Series
            elseif ($act === 'add_recent') {
                $kind = ($_POST['kind'] ?? 'movie') === 'series' ? 'series' : 'movie';
                $name = trim((string)($_POST['name'] ?? ''));
                if ($name !== '') {
                    $pdo->prepare("INSERT INTO recent_items (kind, stream_id, name, poster, rating, year, added_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
                        ->execute([
                            $kind,
                            trim((string)($_POST['stream_id'] ?? '')),
                            $name,
                            trim((string)($_POST['poster'] ?? '')),
                            trim((string)($_POST['rating'] ?? '')),
                            trim((string)($_POST['year'] ?? date('Y'))),
                            time(),
                        ]);
                    $flashMsg = 'تمت إضافة العمل إلى قائمة أحدث الإضافات.';
                }
            } elseif ($act === 'del_recent') {
                $pdo->prepare("DELETE FROM recent_items WHERE id=?")->execute([(int)($_POST['id'] ?? 0)]);
                $flashMsg = 'تم حذف العنصر من أحدث الإضافات.';
            }

            // 12. Panel Settings & Security
            elseif ($act === 'ban_ip') {
                $bip = trim((string)($_POST['ban_ip_addr'] ?? ''));
                $breason = trim((string)($_POST['ban_reason'] ?? 'حظر يدوي من الأدمن'));
                if (filter_var($bip, FILTER_VALIDATE_IP) && $bip !== vorix_safe_ip()) {
                    $pdo->prepare("INSERT OR REPLACE INTO ip_blacklist (ip_address, reason, expires_at, created_at) VALUES (?, ?, 0, ?)")
                        ->execute([$bip, $breason, time()]);
                    vorix_temp_ban_ip($bip, 86400);
                    vorix_log_security('MANUAL_BAN', $breason, $bip);
                    $flashMsg = 'تم حظر العنوان ' . $bip . ' بنجاح.';
                } else {
                    $flashMsg = 'عنوان IP غير صالح أو هو عنوانك الحالي.';
                    $flashType = 'err';
                }
            } elseif ($act === 'unban_ip') {
                $uip = trim((string)($_POST['unban_ip_addr'] ?? ''));
                if ($uip !== '') {
                    $pdo->prepare("DELETE FROM ip_blacklist WHERE ip_address = ?")->execute([$uip]);
                    vorix_unban_ip_file($uip);
                    $flashMsg = 'تم رفع الحظر عن ' . $uip;
                }
            } elseif ($act === 'clear_sec_logs') {
                $pdo->exec("DELETE FROM security_logs");
                $flashMsg = 'تم مسح سجل الحماية بنجاح.';
            } elseif ($act === 'save_panel_sec') {
                lydex_set_setting('tmdb_api_key', trim((string)($_POST['tmdb_api_key'] ?? '')));
                lydex_set_setting('fcm_server_key', trim((string)($_POST['fcm_server_key'] ?? '')));
                $newUser = trim((string)($_POST['new_admin_user'] ?? ''));
                $newPass = (string)($_POST['new_admin_pass'] ?? '');
                if ($newUser !== '' && $newPass !== '') {
                    $pdo->prepare("UPDATE admin_users SET username=?, password_hash=? WHERE id=?")
                        ->execute([$newUser, password_hash($newPass, PASSWORD_DEFAULT), (int)$_SESSION['lydex_admin_id']]);
                    $_SESSION['lydex_admin_user'] = $newUser;
                } elseif ($newPass !== '') {
                    $pdo->prepare("UPDATE admin_users SET password_hash=? WHERE id=?")
                        ->execute([password_hash($newPass, PASSWORD_DEFAULT), (int)$_SESSION['lydex_admin_id']]);
                }
                $flashMsg = 'تم تحديث إعدادات اللوحة ومفاتيح الربط والأمان بنجاح.';
            } elseif ($act === 'clear_stats') {
                $pdo->exec("DELETE FROM play_stats");
                $flashMsg = 'تم تصفير سجل إحصائيات المشاهدة.';
            }
        } catch (Throwable $e) {
            $flashMsg = 'حدث خطأ: ' . $e->getMessage();
            $flashType = 'err';
        }
    }
}

// ============================================================================
// LOAD DASHBOARD METRICS & DATA
// ============================================================================
$cfg = lydex_settings();
$now = time();
$baseUrl = lydex_base_url();
$csrf = lydex_csrf_token();

$statTotalDevices   = (int)$pdo->query("SELECT COUNT(*) FROM devices")->fetchColumn();
$statOnlineNow      = (int)$pdo->query("SELECT COUNT(*) FROM devices WHERE last_seen >= " . ($now - 300))->fetchColumn();
$statActive24h      = (int)$pdo->query("SELECT COUNT(*) FROM devices WHERE last_seen >= " . ($now - 86400))->fetchColumn();
$statBlockedDevices = (int)$pdo->query("SELECT COUNT(*) FROM devices WHERE is_blocked = 1")->fetchColumn();
$statTotalUsers     = (int)$pdo->query("SELECT COUNT(DISTINCT username) FROM devices WHERE username != ''")->fetchColumn();
$statExpiringSoon   = (int)$pdo->query("SELECT COUNT(DISTINCT username) FROM devices WHERE username != '' AND exp_date > {$now} AND exp_date <= " . ($now + 7*86400))->fetchColumn();
$statTotalPlays     = (int)$pdo->query("SELECT COUNT(*) FROM play_stats")->fetchColumn();
$statNotifs         = (int)$pdo->query("SELECT COUNT(*) FROM notifications WHERE is_active = 1")->fetchColumn();
$statPushTokens     = (int)$pdo->query("SELECT COUNT(*) FROM push_tokens")->fetchColumn();
$statRadioSt        = (int)$pdo->query("SELECT COUNT(*) FROM radio_stations WHERE is_active = 1")->fetchColumn();
$statEpgCh          = (int)$pdo->query("SELECT COUNT(*) FROM epg_channels WHERE is_active = 1")->fetchColumn();
$statRecent         = (int)$pdo->query("SELECT COUNT(*) FROM recent_items")->fetchColumn();

// Play breakdown
$playBreakdown = ['live' => 0, 'vod' => 0, 'series' => 0];
foreach ($pdo->query("SELECT kind, COUNT(*) c FROM play_stats GROUP BY kind")->fetchAll() as $r) {
    $playBreakdown[$r['kind']] = (int)$r['c'];
}

// 7-day activity chart data
$daysChart = [];
$maxDayVal = 1;
for ($d = 6; $d >= 0; $d--) {
    $dayStart = strtotime(date('Y-m-d 00:00:00', $now - ($d * 86400)));
    $dayEnd = $dayStart + 86399;
    $cnt = (int)$pdo->query("SELECT COUNT(*) FROM play_stats WHERE created_at BETWEEN {$dayStart} AND {$dayEnd}")->fetchColumn();
    if ($cnt > $maxDayVal) $maxDayVal = $cnt;
    $daysChart[] = ['label' => date('m/d', $dayStart), 'count' => $cnt];
}

// Top watched
$topWatched = $pdo->query("SELECT item_name, kind, COUNT(*) c FROM play_stats WHERE item_name != '' GROUP BY item_name, kind ORDER BY c DESC LIMIT 10")->fetchAll();
$verDist = $pdo->query("SELECT COALESCE(NULLIF(app_version,''),'غير محدد') v, COUNT(*) c FROM devices GROUP BY v ORDER BY c DESC LIMIT 8")->fetchAll();

// Lists for modals
$usersList     = $pdo->query("SELECT username, MAX(exp_date) exp_date, COUNT(*) dev_count, MAX(last_seen) last_seen, MAX(is_blocked) any_blocked, MAX(app_version) app_version FROM devices WHERE username != '' GROUP BY username ORDER BY last_seen DESC LIMIT 100")->fetchAll();
$devicesList   = $pdo->query("SELECT * FROM devices ORDER BY last_seen DESC LIMIT 100")->fetchAll();
$notifsList    = $pdo->query("SELECT * FROM notifications ORDER BY id DESC LIMIT 60")->fetchAll();
$radioCats     = $pdo->query("SELECT * FROM radio_cats ORDER BY sort_order ASC, id ASC")->fetchAll();
$radioStations = $pdo->query("SELECT * FROM radio_stations ORDER BY sort_order ASC, id ASC")->fetchAll();
$epgChannels   = $pdo->query("SELECT * FROM epg_channels ORDER BY id DESC")->fetchAll();
$epgPrograms   = $pdo->query("SELECT * FROM epg_programs ORDER BY start_ts DESC LIMIT 60")->fetchAll();
$recentList    = $pdo->query("SELECT * FROM recent_items ORDER BY added_at DESC, id DESC LIMIT 60")->fetchAll();

$serversArr = json_decode($cfg['servers_json'] ?? '[]', true);
if (!is_array($serversArr)) $serversArr = [$cfg['server'] ?? 'http://5dx.us'];
$thHideArr = json_decode($cfg['tv_th_hide_json'] ?? '[]', true);
if (!is_array($thHideArr)) $thHideArr = [];
$allThemes = [
    'gold' => 'الذهبي الملكي (Gold)',
    'ocean' => 'المحيط الأزرق (Ocean)',
    'emerald' => 'الزمردي (Emerald)',
    'cyber' => 'سايبر نيون (Cyber)',
    'sunset' => 'الغروب الناري (Sunset)',
    'royal' => 'الأرجواني (Royal)',
];
?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<title><?= lydex_h($cfg['panel_title'] ?: 'VORIX') ?> — لوحة التحكم</title>
<style>
:root{
  --bg:#040a1a;
  --surf:#0a1329;
  --surf2:#101d3b;
  --border:rgba(0,168,255,.16);
  --border2:rgba(255,255,255,.08);
  --gold:#ff7a00;
  --gold2:#38b6ff;
  --text:#f3efe6;
  --muted:#9aa2b6;
  --ok:#3fbf7f;
  --err:#e5484d;
  --info:#4fc3ff;
  --radius:16px;
}
*{box-sizing:border-box;margin:0;padding:0;font-family:system-ui,-apple-system,"Segoe UI",Tahoma,Arial,sans-serif}
body{background:var(--bg);color:var(--text);min-height:100vh;padding-bottom:84px;background-image:radial-gradient(ellipse at top right,rgba(0,168,255,.08),transparent 50%)}
a{color:var(--gold);text-decoration:none}

/* Top Header */
.topbar{position:sticky;top:0;z-index:40;background:rgba(9,11,16,.88);backdrop-filter:blur(12px);border-bottom:1px solid var(--border);padding:12px 16px;display:flex;align-items:center;justify-content:space-between;gap:10px}
.tb-brand{display:flex;align-items:center;gap:10px}
.tb-logo{width:38px;height:38px;border-radius:11px;background:linear-gradient(135deg,var(--gold),#0088ff);color:#040a1a;font-weight:900;font-size:15px;display:flex;align-items:center;justify-content:center;flex-shrink:0}
.tb-title h1{font-size:16px;color:var(--gold);line-height:1.2}
.tb-title span{font-size:11px;color:var(--muted)}
.tb-actions{display:flex;align-items:center;gap:8px}
.pill{display:inline-flex;align-items:center;gap:6px;padding:6px 11px;border-radius:999px;font-size:12px;font-weight:700;background:var(--surf2);border:1px solid var(--border2);color:var(--text);cursor:pointer}
.pill.live{border-color:rgba(63,191,127,.4);color:var(--ok)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--ok);display:inline-block;box-shadow:0 0 8px var(--ok)}

/* Container */
.wrap{max-width:1040px;margin:0 auto;padding:16px}
.flash{padding:12px 16px;border-radius:12px;margin-bottom:16px;font-size:13px;font-weight:600;display:flex;align-items:center;justify-content:space-between}
.flash.ok{background:rgba(63,191,127,.14);border:1px solid rgba(63,191,127,.4);color:#7ef0b4}
.flash.err{background:rgba(229,72,77,.14);border:1px solid rgba(229,72,77,.4);color:#ff8a8e}

/* Section Heading */
.sec-head{display:flex;align-items:center;justify-content:space-between;margin:18px 0 12px}
.sec-head h2{font-size:15px;color:var(--gold2);font-weight:800;display:flex;align-items:center;gap:8px}
.sec-head small{font-size:12px;color:var(--muted)}

/* 2-Column Grid (Always 2 columns as requested!) */
.grid-2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}

/* KPI Stat Cards */
.kpi{background:linear-gradient(180deg,var(--surf2),var(--surf));border:1px solid var(--border2);border-radius:var(--radius);padding:14px;position:relative;overflow:hidden}
.kpi::after{content:'';position:absolute;top:0;right:0;width:3px;height:100%;background:var(--accent,var(--gold))}
.kpi-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:8px}
.kpi-lbl{font-size:12px;color:var(--muted);font-weight:600}
.kpi-ic{width:30px;height:30px;border-radius:9px;background:rgba(0,168,255,.12);color:var(--accent,var(--gold));display:flex;align-items:center;justify-content:center;font-size:15px}
.kpi-val{font-size:24px;font-weight:900;color:#fff;line-height:1.1}
.kpi-sub{font-size:11px;color:var(--muted);margin-top:4px}

/* Hub Module Cards (2-Column Interactive Cards -> Open Popups) */
.hub-card{background:var(--surf);border:1px solid var(--border);border-radius:var(--radius);padding:15px;cursor:pointer;transition:transform .16s,border-color .16s,background .16s;display:flex;flex-direction:column;justify-content:space-between;min-height:118px;text-align:right}
.hub-card:hover,.hub-card:active{transform:translateY(-2px);border-color:var(--gold);background:var(--surf2)}
.hub-top{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px}
.hub-icon{width:38px;height:38px;border-radius:11px;background:rgba(0,168,255,.12);border:1px solid rgba(0,168,255,.25);color:var(--gold);display:flex;align-items:center;justify-content:center;font-size:18px;flex-shrink:0}
.hub-badge{font-size:11px;font-weight:700;padding:3px 8px;border-radius:999px;background:rgba(255,255,255,.07);color:var(--gold2)}
.hub-badge.on{background:rgba(63,191,127,.16);color:var(--ok)}
.hub-badge.off{background:rgba(229,72,77,.16);color:#ff8a8e}
.hub-card h3{font-size:14px;font-weight:800;color:#fff;margin-bottom:4px}
.hub-card p{font-size:11.5px;color:var(--muted);line-height:1.45}

/* Mini Chart Card */
.chart-box{background:var(--surf);border:1px solid var(--border2);border-radius:var(--radius);padding:14px;margin-top:12px}
.bars{display:flex;align-items:flex-end;justify-content:space-between;gap:8px;height:96px;padding-top:14px}
.bar-col{flex:1;display:flex;flex-direction:column;align-items:center;gap:5px;height:100%;justify-content:flex-end}
.bar-fill{width:100%;max-width:34px;border-radius:7px 7px 3px 3px;background:linear-gradient(180deg,var(--gold),rgba(0,168,255,.28));min-height:4px;position:relative}
.bar-val{font-size:10px;color:var(--gold2);font-weight:700}
.bar-lbl{font-size:10px;color:var(--muted)}

/* Bottom Mobile Nav */
.bnav{position:fixed;bottom:0;left:0;right:0;z-index:45;background:rgba(12,14,21,.95);backdrop-filter:blur(12px);border-top:1px solid var(--border);display:flex;justify-content:space-around;padding:8px 6px}
.bnav button{background:none;border:none;color:var(--muted);font-size:11px;font-weight:700;display:flex;flex-direction:column;align-items:center;gap:3px;cursor:pointer;padding:4px 8px;border-radius:10px}
.bnav button.active,.bnav button:hover{color:var(--gold)}

/* Modal / Popup Pages */
.modal-bg{position:fixed;inset:0;z-index:100;background:rgba(0,0,0,.76);backdrop-filter:blur(6px);display:none;align-items:flex-end;justify-content:center;padding:0}
.modal-bg.open{display:flex}
@media(min-width:680px){.modal-bg{align-items:center;padding:18px}}
.modal{width:100%;max-width:760px;max-height:92vh;background:#091228;border:1px solid var(--border);border-radius:22px 22px 0 0;display:flex;flex-direction:column;overflow:hidden;box-shadow:0 24px 70px rgba(0,0,0,.75);animation:slideUp .18s ease-out}
@media(min-width:680px){.modal{border-radius:20px}}
@keyframes slideUp{from{transform:translateY(24px);opacity:.4}to{transform:translateY(0);opacity:1}}
.m-head{padding:15px 18px;background:#0e1a36;border-bottom:1px solid var(--border2);display:flex;align-items:center;justify-content:space-between;gap:10px}
.m-head h3{font-size:16px;color:var(--gold);font-weight:800}
.m-close{width:34px;height:34px;border-radius:10px;border:1px solid var(--border2);background:var(--surf);color:#fff;font-size:18px;cursor:pointer;display:flex;align-items:center;justify-content:center}
.m-body{padding:16px 18px;overflow-y:auto;flex:1}

/* Forms & Inputs inside Modals */
.f-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
@media(max-width:500px){.f-grid.stack-sm{grid-template-columns:1fr}}
.fg{margin-bottom:12px}
.fg label{display:block;font-size:12px;color:#d6d0c2;margin-bottom:5px;font-weight:700}
.fg input,.fg select,.fg textarea{width:100%;padding:10px 12px;border-radius:11px;border:1px solid #283044;background:#0a0c12;color:#fff;font-size:13px;outline:none}
.fg input:focus,.fg select:focus,.fg textarea:focus{border-color:var(--gold)}
.fg textarea{min-height:76px;resize:vertical}
.chk-row{display:flex;align-items:center;justify-content:space-between;padding:10px 12px;border-radius:11px;background:#0c0f17;border:1px solid var(--border2);margin-bottom:8px;font-size:13px}
.chk-row input[type=checkbox]{width:18px;height:18px;accent-color:var(--gold)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;padding:10px 15px;border-radius:11px;border:none;font-size:13px;font-weight:800;cursor:pointer;transition:.15s}
.btn-gold{background:linear-gradient(135deg,var(--gold),#ff9500);color:#040a1a}
.btn-dark{background:var(--surf2);color:var(--text);border:1px solid var(--border2)}
.btn-ok{background:rgba(63,191,127,.18);color:var(--ok);border:1px solid rgba(63,191,127,.35)}
.btn-err{background:rgba(229,72,77,.18);color:#ff8a8e;border:1px solid rgba(229,72,77,.35)}
.btn-sm{padding:6px 10px;font-size:11.5px;border-radius:8px}
.btn-block{width:100%}

/* Data Cards & Lists inside Modals */
.item-list{display:flex;flex-direction:column;gap:9px;margin-top:12px}
.item-row{background:#0c0f17;border:1px solid var(--border2);border-radius:12px;padding:11px 12px;display:flex;flex-direction:column;gap:7px}
.ir-top{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.ir-title{font-size:13.5px;font-weight:800;color:#fff}
.ir-meta{font-size:11.5px;color:var(--muted);display:flex;flex-wrap:wrap;gap:8px}
.ir-acts{display:flex;flex-wrap:wrap;gap:6px;margin-top:2px}
.tag{font-size:11px;padding:2px 8px;border-radius:999px;font-weight:700;background:rgba(255,255,255,.08);color:#d6d0c2}
.tag.g{background:rgba(63,191,127,.16);color:var(--ok)}
.tag.r{background:rgba(229,72,77,.16);color:#ff8a8e}
.tag.y{background:rgba(0,168,255,.16);color:var(--gold)}
.tag.b{background:rgba(79,195,255,.16);color:var(--info)}
.code-pill{font-family:monospace;font-size:13px;background:#181d2b;color:var(--gold);padding:3px 8px;border-radius:7px;border:1px dashed rgba(0,168,255,.4);cursor:pointer}
.sep{height:1px;background:var(--border2);margin:14px 0}
pre.json-out{background:#07090e;border:1px solid var(--border2);border-radius:12px;padding:12px;font-size:11.5px;color:#9ef5c7;direction:ltr;text-align:left;overflow:auto;max-height:260px;margin-top:10px}
.search-in{width:100%;padding:9px 12px;border-radius:10px;border:1px solid var(--border2);background:#0a0c12;color:#fff;font-size:13px;margin-bottom:10px}
</style>
</head>
<body>

<!-- TOP BAR -->
<header class="topbar">
  <div class="tb-brand">
    <img src="uploads/vorix_logo_v3.png?v=23" alt="VORIX" style="height:36px;width:auto;border-radius:9px;border:1px solid rgba(0,168,255,.35)">
    <div class="tb-title">
      <h1><?= lydex_h($cfg['panel_title'] ?: 'VORIX') ?></h1>
      <span>لوحة التحكم الشاملة · v<?= LYDEX_PANEL_VERSION ?></span>
    </div>
  </div>
  <div class="tb-actions">
    <span class="pill live"><span class="dot"></span> <?= $statOnlineNow ?> متصل</span>
    <a class="pill" href="?logout=1">خروج</a>
  </div>
</header>

<main class="wrap">
  <?php if (!empty($_SESSION['vorix_default_pw'])): ?>
    <div style="background:rgba(255,122,0,.15);border:1px solid rgba(255,122,0,.5);color:#ffb347;padding:10px 14px;border-radius:12px;margin-bottom:12px;font-size:13px;display:flex;justify-content:space-between;align-items:center;gap:10px">
      <span>⚠️ تنبيه أمني: أنت لا تزال تستخدم كلمة المرور الافتراضية! يُنصح بتغييرها فوراً قبل النشر.</span>
      <button class="btn btn-sm" onclick="openModal('m-security')" style="white-space:nowrap">تغيير الآن</button>
    </div>
  <?php endif; ?>
  <?php if ($flashMsg): ?>
    <div class="flash <?= $flashType ?>"><?= lydex_h($flashMsg) ?></div>
  <?php endif; ?>

  <!-- SECTION 1: ACCURATE LIVE KPIs (2-COLUMN GRID) -->
  <div class="sec-head">
    <h2>إحصائيات دقيقة ومباشرة</h2>
    <small><?= date('Y-m-d H:i') ?></small>
  </div>

  <div class="grid-2">
    <div class="kpi" style="--accent:#3fbf7f">
      <div class="kpi-top"><span class="kpi-lbl">متصلون الآن (5 د)</span><span class="kpi-ic">●</span></div>
      <div class="kpi-val"><?= $statOnlineNow ?></div>
      <div class="kpi-sub">نشط آخر 24 ساعة: <?= $statActive24h ?></div>
    </div>
    <div class="kpi" style="--accent:#ff7a00">
      <div class="kpi-top"><span class="kpi-lbl">إجمالي الأجهزة</span><span class="kpi-ic">TV</span></div>
      <div class="kpi-val"><?= $statTotalDevices ?></div>
      <div class="kpi-sub">موقوفة: <?= $statBlockedDevices ?> جهاز</div>
    </div>
    <div class="kpi" style="--accent:#4fc3ff">
      <div class="kpi-top"><span class="kpi-lbl">المستخدمون النشطون</span><span class="kpi-ic">👤</span></div>
      <div class="kpi-val"><?= $statTotalUsers ?></div>
      <div class="kpi-sub">تنتهي خلال 7 أيام: <?= $statExpiringSoon ?></div>
    </div>
    <div class="kpi" style="--accent:#ff9a3c">
      <div class="kpi-top"><span class="kpi-lbl">إجمالي المشاهدات</span><span class="kpi-ic">▶</span></div>
      <div class="kpi-val"><?= $statTotalPlays ?></div>
      <div class="kpi-sub">بث <?= $playBreakdown['live'] ?> · أفلام <?= $playBreakdown['vod'] ?> · مسلسلات <?= $playBreakdown['series'] ?></div>
    </div>
  </div>

  <!-- 7-DAY MINI ACTIVITY CHART -->
  <div class="chart-box">
    <div style="display:flex;justify-content:space-between;align-items:center">
      <span style="font-size:13px;font-weight:800;color:var(--gold2)">نشاط التشغيل خلال آخر 7 أيام</span>
      <button class="btn btn-dark btn-sm" onclick="openModal('m-analytics')">تفاصيل الإحصائيات</button>
    </div>
    <div class="bars">
      <?php foreach ($daysChart as $dc): $pct = max(6, (int)round(($dc['count'] / $maxDayVal) * 100)); ?>
        <div class="bar-col">
          <span class="bar-val"><?= $dc['count'] ?></span>
          <div class="bar-fill" style="height:<?= $pct ?>%"></div>
          <span class="bar-lbl"><?= $dc['label'] ?></span>
        </div>
      <?php endforeach; ?>
    </div>
  </div>

  <!-- SECTION 2: CONTROL HUB CARDS (2-COLUMN GRID -> POPUP PAGES) -->
  <div class="sec-head">
    <h2>إدارة وظائف التطبيق</h2>
    <small>اضغط على أي بطاقة لفتح صفحتها</small>
  </div>

  <div class="grid-2">
    <div class="hub-card" onclick="openModal('m-users')">
      <div class="hub-top"><div class="hub-icon">👤</div><span class="hub-badge"><?= $statTotalUsers ?> مستخدم</span></div>
      <div><h3>المستخدمون والاشتراكات</h3><p>متابعة حسابات الدخول (User/Pass)، الصلاحية، والتحكم بأجهزتهم</p></div>
    </div>

    <div class="hub-card" onclick="openModal('m-devices')">
      <div class="hub-top"><div class="hub-icon">📺</div><span class="hub-badge on"><?= $statTotalDevices ?> جهاز</span></div>
      <div><h3>الأجهزة والتحكم عن بُعد</h3><p>حظر جهاز، إرسال رسالة فورية، تحديث القوائم أو طرد (ctl)</p></div>
    </div>

    <div class="hub-card" onclick="openModal('m-servers')">
      <div class="hub-top"><div class="hub-icon">🌐</div><span class="hub-badge"><?= count($serversArr) ?> سيرفر</span></div>
      <div><h3>السيرفرات و User-Agent</h3><p>السيرفر الرئيسي، السيرفرات الاحتياطية، وهوية الاتصال</p></div>
    </div>

    <div class="hub-card" onclick="openModal('m-appearance')">
      <div class="hub-top"><div class="hub-icon">🎨</div><span class="hub-badge <?= !empty($cfg['maint_on']) ? 'off' : 'on' ?>"><?= !empty($cfg['maint_on']) ? 'صيانة' : 'يعمل' ?></span></div>
      <div><h3>المظهر والميزات والصيانة</h3><p>الشعار، شريط الأخبار، الثيمات، تفعيل/إخفاء DNS والمشغلات</p></div>
    </div>

    <div class="hub-card" onclick="openModal('m-notifs')">
      <div class="hub-top"><div class="hub-icon">🔔</div><span class="hub-badge"><?= $statNotifs ?> إشعار</span></div>
      <div><h3>الإشعارات والإعلانات</h3><p>إعلانات عامة ورسائل شخصية وتوكنات FCM (<?= $statPushTokens ?>)</p></div>
    </div>

    <div class="hub-card" onclick="openModal('m-radio')">
      <div class="hub-top"><div class="hub-icon">📻</div><span class="hub-badge <?= !empty($cfg['radio_on']) ? 'on' : 'off' ?>"><?= $statRadioSt ?> محطة</span></div>
      <div><h3>إدارة الراديو</h3><p>تصنيفات ومحطات البث الصوتي المباشر (radio.php)</p></div>
    </div>

    <div class="hub-card" onclick="openModal('m-epg')">
      <div class="hub-top"><div class="hub-icon">📅</div><span class="hub-badge <?= !empty($cfg['epg_on']) ? 'on' : 'off' ?>"><?= $statEpgCh ?> قناة</span></div>
      <div><h3>دليل البرامج (EPG)</h3><p>قنوات الدليل والأسماء البديلة وجدولة البرامج (epg.php)</p></div>
    </div>

    <div class="hub-card" onclick="openModal('m-recent')">
      <div class="hub-top"><div class="hub-icon">🎬</div><span class="hub-badge"><?= $statRecent ?> عمل</span></div>
      <div><h3>أحدث الإضافات</h3><p>عرض أحدث الأفلام والمسلسلات المميزة (recent.php)</p></div>
    </div>

    <div class="hub-card" onclick="openModal('m-update')">
      <div class="hub-top"><div class="hub-icon">🚀</div><span class="hub-badge <?= !empty($cfg['upd_enabled']) ? 'on' : '' ?>">v<?= lydex_h($cfg['upd_name'] ?: '3.6.16') ?></span></div>
      <div><h3>التحديث الهوائي (OTA)</h3><p>رفع APK جديد، ملاحظات الإصدار، وتحديث إجباري أو اختياري</p></div>
    </div>

    <div class="hub-card" onclick="openModal('m-analytics')">
      <div class="hub-top"><div class="hub-icon">📊</div><span class="hub-badge"><?= $statTotalPlays ?></span></div>
      <div><h3>تحليلات المشاهدة</h3><p>أكثر القنوات والأفلام مشاهدة وتوزيع إصدارات الأجهزة</p></div>
    </div>

    <div class="hub-card" onclick="openModal('m-api')">
      <div class="hub-top"><div class="hub-icon">⚡</div><span class="hub-badge on">KSWEB Ready</span></div>
      <div><h3>الربط وفحص الـ API</h3><p>روابط الربط مع التطبيق واختبار استجابات JSON مباشرة</p></div>
    </div>

    <div class="hub-card" onclick="openModal('m-security')">
      <div class="hub-top"><div class="hub-icon">🛡️</div><span class="hub-badge">SQLite</span></div>
      <div><h3>الأمان والنسخ الاحتياطي</h3><p>تغيير كلمة المرور، مفتاح TMDB/FCM، وتحميل نسخة القاعدة</p></div>
    </div>
  </div>
</main>

<!-- MOBILE BOTTOM NAV -->
<nav class="bnav">
  <button class="active" onclick="window.scrollTo({top:0,behavior:'smooth'})"><span>🏠</span>الرئيسية</button>
  <button onclick="openModal('m-users')"><span>👤</span>المستخدمون</button>
  <button onclick="openModal('m-devices')"><span>📺</span>الأجهزة</button>
  <button onclick="openModal('m-notifs')"><span>🔔</span>الإشعارات</button>
  <button onclick="openModal('m-api')"><span>⚡</span>الربط</button>
</nav>

<!-- ======================================================================== -->
<!-- MODAL 1: USERS & SUBSCRIPTIONS (USERNAME / PASSWORD) -->
<!-- ======================================================================== -->
<div class="modal-bg" id="m-users">
  <div class="modal">
    <div class="m-head"><h3>👤 المستخدمون والاشتراكات (Username / Password)</h3><button class="m-close" onclick="closeModal('m-users')">×</button></div>
    <div class="m-body">
      <input class="search-in" placeholder="ابحث باسم المستخدم..." oninput="filterList('users-list',this.value)">
      <div class="item-list" id="users-list">
        <?php if (empty($usersList)): ?><p style="color:var(--muted);text-align:center;font-size:13px">لا يوجد مستخدمون مسجلون بعد. سيظهر كل مستخدم تلقائياً فور تسجيل دخوله في التطبيق.</p><?php endif; ?>
        <?php foreach ($usersList as $u):
          $exp = (int)$u['exp_date'];
          $daysLeft = $exp > 0 ? (int)ceil(($exp - $now) / 86400) : null;
          $isOn = ($now - (int)$u['last_seen']) <= 300;
        ?>
          <div class="item-row" data-search="<?= lydex_h(strtolower($u['username'])) ?>">
            <div class="ir-top">
              <span class="ir-title"><?= $isOn ? '🟢 ' : '⚪ ' ?><?= lydex_h($u['username']) ?></span>
              <?php if (!empty($u['any_blocked'])): ?>
                <span class="tag r">محظور</span>
              <?php elseif ($daysLeft !== null && $daysLeft <= 0): ?>
                <span class="tag r">منتهي</span>
              <?php elseif ($daysLeft !== null): ?>
                <span class="tag <?= $daysLeft <= 7 ? 'y' : 'g' ?>">باقي <?= $daysLeft ?> يوم</span>
              <?php else: ?>
                <span class="tag b">غير محدد</span>
              <?php endif; ?>
            </div>
            <div class="ir-meta">
              <span>📺 الأجهزة: <?= (int)$u['dev_count'] ?></span>
              <span>📦 v<?= lydex_h($u['app_version'] ?: '-') ?></span>
              <span>⏳ الانتهاء: <?= $exp > 0 ? date('Y-m-d', $exp) : '—' ?></span>
              <span>🕒 آخر ظهور: <?= date('m/d H:i', (int)$u['last_seen']) ?></span>
            </div>
            <div class="ir-acts">
              <form method="post" style="display:inline"><input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="user_op"><input type="hidden" name="username" value="<?= lydex_h($u['username']) ?>"><input type="hidden" name="op" value="refresh"><button class="btn btn-dark btn-sm">تحديث القوائم</button></form>
              <form method="post" style="display:inline"><input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="user_op"><input type="hidden" name="username" value="<?= lydex_h($u['username']) ?>"><input type="hidden" name="op" value="logout"><button class="btn btn-dark btn-sm">تسجيل خروج</button></form>
              <?php if (empty($u['any_blocked'])): ?>
                <form method="post" style="display:inline"><input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="user_op"><input type="hidden" name="username" value="<?= lydex_h($u['username']) ?>"><input type="hidden" name="op" value="block"><button class="btn btn-err btn-sm">حظر</button></form>
              <?php else: ?>
                <form method="post" style="display:inline"><input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="user_op"><input type="hidden" name="username" value="<?= lydex_h($u['username']) ?>"><input type="hidden" name="op" value="unblock"><button class="btn btn-ok btn-sm">فك الحظر</button></form>
              <?php endif; ?>
            </div>
          </div>
        <?php endforeach; ?>
      </div>
    </div>
  </div>
</div>

<!-- ======================================================================== -->
<!-- MODAL 2: DEVICES & REMOTE CONTROL -->
<!-- ======================================================================== -->
<div class="modal-bg" id="m-devices">
  <div class="modal">
    <div class="m-head"><h3>📺 الأجهزة والتحكم عن بُعد (ctl)</h3><button class="m-close" onclick="closeModal('m-devices')">×</button></div>
    <div class="m-body">
      <form method="post" style="background:#0c0f17;border:1px solid var(--border);border-radius:12px;padding:12px;margin-bottom:12px">
        <input type="hidden" name="csrf" value="<?= $csrf ?>">
        <input type="hidden" name="form_action" value="broadcast_cmd">
        <div style="font-size:13px;font-weight:800;color:var(--gold2);margin-bottom:8px">📡 أمر جماعي لكل الأجهزة</div>
        <div class="f-grid">
          <div class="fg"><select name="cmd"><option value="refresh">تحديث القوائم للجميع (refresh)</option><option value="msg">إرسال رسالة منبثقة للجميع (msg)</option><option value="logout">تسجيل خروج للجميع (logout)</option></select></div>
          <div class="fg"><input name="msg" placeholder="نص الرسالة (عند اختيار msg)"></div>
        </div>
        <button class="btn btn-gold btn-sm" type="submit">تنفيذ على كل الأجهزة</button>
      </form>

      <input class="search-in" placeholder="ابحث بالماك أو المستخدم أو نوع الجهاز أو IP..." oninput="filterList('dev-list',this.value)">
      <div class="item-list" id="dev-list">
        <?php if (empty($devicesList)): ?><p style="color:var(--muted);text-align:center;font-size:13px">لم يتصل أي جهاز بعد. بمجرد فتح التطبيق سيظهر هنا تلقائياً.</p><?php endif; ?>
        <?php foreach ($devicesList as $d): $isOn = ($now - (int)$d['last_seen']) <= 300; ?>
          <div class="item-row" data-search="<?= lydex_h(strtolower($d['mac'].' '.$d['username'].' '.$d['device_model'].' '.$d['ip_address'])) ?>">
            <div class="ir-top">
              <span class="ir-title"><?= $isOn ? '🟢 ' : '⚪ ' ?><?= lydex_h($d['device_model'] ?: 'جهاز أندرويد') ?> <small style="color:var(--gold)">(<?= lydex_h($d['mac']) ?>)</small></span>
              <?php if (!empty($d['is_blocked'])): ?><span class="tag r">محظور</span><?php else: ?><span class="tag <?= $isOn?'g':'' ?>"><?= $isOn ? 'متصل الآن' : date('m/d H:i', (int)$d['last_seen']) ?></span><?php endif; ?>
            </div>
            <div class="ir-meta">
              <span>👤 <?= lydex_h($d['username'] ?: 'زائر') ?></span>
              <span>📦 v<?= lydex_h($d['app_version'] ?: '-') ?></span>
              <span>🤖 Android <?= lydex_h($d['android_ver'] ?: '-') ?></span>
              <span>🌍 <?= lydex_h($d['ip_address']) ?></span>
              <span>🔁 <?= (int)$d['total_pings'] ?> اتصال</span>
              <?php if (!empty($d['pending_cmd'])): ?><span class="tag y">أمر معلّق: <?= lydex_h($d['pending_cmd']) ?></span><?php endif; ?>
            </div>
            <form method="post" style="margin-top:6px;padding-top:8px;border-top:1px dashed var(--border2)">
              <input type="hidden" name="csrf" value="<?= $csrf ?>">
              <input type="hidden" name="form_action" value="device_ctl">
              <input type="hidden" name="id" value="<?= (int)$d['id'] ?>">
              <div class="f-grid">
                <div class="fg" style="margin-bottom:6px">
                  <select name="pending_cmd">
                    <option value="">— بدون أمر جديد —</option>
                    <option value="refresh">تحديث القوائم (refresh)</option>
                    <option value="msg">إرسال رسالة منبثقة (msg)</option>
                    <option value="logout">تسجيل خروج إجباري (logout)</option>
                  </select>
                </div>
                <div class="fg" style="margin-bottom:6px"><input name="pending_msg" placeholder="نص الرسالة الفورية..."></div>
              </div>
              <div class="f-grid">
                <label class="chk-row" style="margin-bottom:6px"><span>حظر الجهاز</span><input type="checkbox" name="is_blocked" value="1" <?= !empty($d['is_blocked'])?'checked':'' ?>></label>
                <div class="fg" style="margin-bottom:6px"><input name="block_msg" value="<?= lydex_h($d['block_msg']) ?>" placeholder="رسالة الحظر..."></div>
              </div>
              <div class="ir-acts">
                <button class="btn btn-gold btn-sm" type="submit">حفظ / إرسال</button>
                <button class="btn btn-err btn-sm" type="submit" name="op" value="delete" onclick="return confirm('حذف هذا الجهاز؟')">حذف</button>
              </div>
            </form>
          </div>
        <?php endforeach; ?>
      </div>
    </div>
  </div>
</div>

<!-- ======================================================================== -->
<!-- MODAL 3: SERVERS & UA -->
<!-- ======================================================================== -->
<div class="modal-bg" id="m-servers">
  <div class="modal">
    <div class="m-head"><h3>🌐 السيرفرات و User-Agent</h3><button class="m-close" onclick="closeModal('m-servers')">×</button></div>
    <div class="m-body">
      <form method="post">
        <input type="hidden" name="csrf" value="<?= $csrf ?>">
        <input type="hidden" name="form_action" value="save_servers">
        <div class="fg"><label>السيرفر الرئيسي (server)</label><input name="server" value="<?= lydex_h($cfg['server'] ?? '') ?>" placeholder="http://domain.com:8080" required></div>
        <div class="fg"><label>قائمة السيرفرات الاحتياطية (servers — رابط في كل سطر)</label><textarea name="servers_list"><?= lydex_h(implode("\n", $serversArr)) ?></textarea></div>
        <div class="fg"><label>User-Agent المخصص (ua)</label><input name="ua" value="<?= lydex_h($cfg['ua'] ?? 'VORIX-TV/4.0') ?>"></div>
        <button class="btn btn-gold btn-block" type="submit">حفظ إعدادات السيرفرات</button>
      </form>
    </div>
  </div>
</div>

<!-- ======================================================================== -->
<!-- MODAL 4: APPEARANCE, FEATURES & MAINTENANCE -->
<!-- ======================================================================== -->
<div class="modal-bg" id="m-appearance">
  <div class="modal">
    <div class="m-head"><h3>🎨 المظهر والميزات ووضع الصيانة</h3><button class="m-close" onclick="closeModal('m-appearance')">×</button></div>
    <div class="m-body">
      <form method="post" enctype="multipart/form-data">
        <input type="hidden" name="csrf" value="<?= $csrf ?>">
        <input type="hidden" name="form_action" value="save_appearance">
        <div class="f-grid">
          <div class="fg"><label>اسم التطبيق / اللوحة</label><input name="panel_title" value="<?= lydex_h($cfg['panel_title'] ?? 'VORIX') ?>"></div>
          <div class="fg"><label>الثيم الافتراضي (themes)</label>
            <select name="tv_theme_default">
              <?php foreach ($allThemes as $tk => $tl): ?>
                <option value="<?= $tk ?>" <?= ($cfg['tv_theme_default']??'gold')===$tk?'selected':'' ?>><?= $tl ?></option>
              <?php endforeach; ?>
            </select>
          </div>
        </div>
        <div class="f-grid">
          <div class="fg"><label>رابط الشعار (tv.logo)</label><input name="tv_logo" value="<?= lydex_h($cfg['tv_logo'] ?? '') ?>" placeholder="https://.../logo.png"></div>
          <div class="fg"><label>أو رفع شعار مباشر (PNG/JPG)</label><input type="file" name="logo_file" accept="image/*"></div>
        </div>
        <div class="fg"><label>شريط الأخبار / الإشعار العلوي (notice)</label><input name="notice" value="<?= lydex_h($cfg['notice'] ?? '') ?>"></div>

        <div class="sep"></div>
        <div style="font-size:13px;font-weight:800;color:var(--gold2);margin-bottom:8px">⚙️ التحكم في ميزات التطبيق (tv.feat)</div>
        <div class="grid-2">
          <label class="chk-row"><span>زر الخروج (exit)</span><input type="checkbox" name="feat_exit" value="1" <?= !empty($cfg['feat_exit'])?'checked':'' ?>></label>
          <label class="chk-row"><span>تبديل الثيمات (theme)</span><input type="checkbox" name="feat_theme" value="1" <?= !empty($cfg['feat_theme'])?'checked':'' ?>></label>
          <label class="chk-row"><span>إعدادات DNS</span><input type="checkbox" name="feat_dns" value="1" <?= !empty($cfg['feat_dns'])?'checked':'' ?>></label>
          <label class="chk-row"><span>اختيار المشغّل (engine)</span><input type="checkbox" name="feat_engine" value="1" <?= !empty($cfg['feat_engine'])?'checked':'' ?>></label>
          <label class="chk-row"><span>معدل الإطارات (afr)</span><input type="checkbox" name="feat_afr" value="1" <?= !empty($cfg['feat_afr'])?'checked':'' ?>></label>
        </div>

        <div class="sep"></div>
        <div style="font-size:13px;font-weight:800;color:var(--gold2);margin-bottom:8px">🎭 إخفاء ثيمات محددة (thHide)</div>
        <div class="grid-2">
          <?php foreach ($allThemes as $tk => $tl): ?>
            <label class="chk-row"><span><?= $tl ?></span><input type="checkbox" name="th_hide[]" value="<?= $tk ?>" <?= in_array($tk, $thHideArr, true)?'checked':'' ?>></label>
          <?php endforeach; ?>
        </div>

        <div class="sep"></div>
        <label class="chk-row" style="border-color:rgba(229,72,77,.4)"><span>🚧 تفعيل وضع الصيانة (maintenance.on)</span><input type="checkbox" name="maint_on" value="1" <?= !empty($cfg['maint_on'])?'checked':'' ?>></label>
        <div class="fg"><label>رسالة الصيانة (maintenance.msg)</label><textarea name="maint_msg"><?= lydex_h($cfg['maint_msg'] ?? '') ?></textarea></div>

        <button class="btn btn-gold btn-block" type="submit">حفظ المظهر والميزات</button>
      </form>
    </div>
  </div>
</div>

<!-- ======================================================================== -->
<!-- MODAL 5: NOTIFICATIONS -->
<!-- ======================================================================== -->
<div class="modal-bg" id="m-notifs">
  <div class="modal">
    <div class="m-head"><h3>🔔 الإشعارات والإعلانات (app_requests.php)</h3><button class="m-close" onclick="closeModal('m-notifs')">×</button></div>
    <div class="m-body">
      <form method="post">
        <input type="hidden" name="csrf" value="<?= $csrf ?>">
        <input type="hidden" name="form_action" value="add_notif">
        <div class="f-grid">
          <div class="fg"><label>النوع</label><select name="type"><option value="ann">إعلان عام للجميع (announcements)</option><option value="mine">إشعار شخصي لمستخدم (mine)</option></select></div>
          <div class="fg"><label>اسم المستخدم (للإشعار الشخصي)</label><input name="target_user" placeholder="اتركه فارغاً للإعلان العام"></div>
        </div>
        <div class="fg"><label>العنوان</label><input name="title" placeholder="تحديث جديد / عرض خاص"></div>
        <div class="fg"><label>نص الرسالة</label><textarea name="message" required placeholder="اكتب نص الإشعار هنا..."></textarea></div>
        <button class="btn btn-gold btn-block" type="submit">إرسال الإشعار</button>
      </form>
      <div class="sep"></div>
      <div class="item-list">
        <?php foreach ($notifsList as $n): ?>
          <div class="item-row">
            <div class="ir-top">
              <span class="ir-title"><?= lydex_h($n['title'] ?: 'إعلان') ?></span>
              <span class="tag <?= $n['type']==='ann'?'y':'b' ?>"><?= $n['type']==='ann'?'عام':'خاص: '.lydex_h($n['target_user']) ?></span>
            </div>
            <div style="font-size:12.5px;color:#d6d0c2"><?= lydex_h($n['message']) ?></div>
            <div class="ir-top">
              <span style="font-size:11px;color:var(--muted)"><?= date('Y-m-d H:i', (int)$n['created_at']) ?></span>
              <form method="post" style="display:inline"><input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="del_notif"><input type="hidden" name="id" value="<?= (int)$n['id'] ?>"><button class="btn btn-err btn-sm">حذف</button></form>
            </div>
          </div>
        <?php endforeach; ?>
      </div>
    </div>
  </div>
</div>

<!-- ======================================================================== -->
<!-- MODAL 6: RADIO -->
<!-- ======================================================================== -->
<div class="modal-bg" id="m-radio">
  <div class="modal">
    <div class="m-head"><h3>📻 إدارة الراديو (radio.php)</h3><button class="m-close" onclick="closeModal('m-radio')">×</button></div>
    <div class="m-body">
      <form method="post" style="margin-bottom:12px">
        <input type="hidden" name="csrf" value="<?= $csrf ?>">
        <input type="hidden" name="form_action" value="radio_toggle">
        <label class="chk-row"><span>تفعيل قسم الراديو في التطبيق</span><input type="checkbox" name="radio_on" value="1" <?= !empty($cfg['radio_on'])?'checked':'' ?> onchange="this.form.submit()"></label>
      </form>

      <div class="f-grid stack-sm">
        <form method="post" style="background:#0c0f17;padding:12px;border-radius:12px;border:1px solid var(--border2)">
          <input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="add_radio_cat">
          <div style="font-size:13px;font-weight:800;color:var(--gold2);margin-bottom:8px">+ تصنيف جديد</div>
          <div class="fg"><input name="cat_id" placeholder="معرف (مثال: sports)"></div>
          <div class="fg"><input name="cat_name" required placeholder="اسم التصنيف"></div>
          <button class="btn btn-dark btn-sm btn-block">إضافة تصنيف</button>
        </form>

        <form method="post" style="background:#0c0f17;padding:12px;border-radius:12px;border:1px solid var(--border2)">
          <input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="add_radio_st">
          <div style="font-size:13px;font-weight:800;color:var(--gold2);margin-bottom:8px">+ محطة جديدة</div>
          <div class="fg"><select name="cat_id"><?php foreach ($radioCats as $rc): ?><option value="<?= lydex_h($rc['id']) ?>"><?= lydex_h($rc['name']) ?></option><?php endforeach; ?></select></div>
          <div class="fg"><input name="name" required placeholder="اسم المحطة"></div>
          <div class="fg"><input name="stream_url" required placeholder="رابط البث المباشر (https://...)"></div>
          <div class="fg"><input name="logo_url" placeholder="رابط الشعار (اختياري)"></div>
          <button class="btn btn-gold btn-sm btn-block">إضافة محطة</button>
        </form>
      </div>

      <div class="sep"></div>
      <div class="item-list">
        <?php foreach ($radioStations as $st): ?>
          <div class="item-row">
            <div class="ir-top">
              <span class="ir-title">📻 <?= lydex_h($st['name']) ?></span>
              <span class="tag y"><?= lydex_h($st['cat_id']) ?> · <?= (int)$st['bitrate'] ?>k</span>
            </div>
            <div class="ir-top">
              <span style="font-size:11px;color:var(--muted);word-break:break-all"><?= lydex_h($st['stream_url']) ?></span>
              <form method="post"><input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="del_radio_st"><input type="hidden" name="id" value="<?= lydex_h($st['id']) ?>"><button class="btn btn-err btn-sm">حذف</button></form>
            </div>
          </div>
        <?php endforeach; ?>
      </div>
    </div>
  </div>
</div>

<!-- ======================================================================== -->
<!-- MODAL 7: EPG -->
<!-- ======================================================================== -->
<div class="modal-bg" id="m-epg">
  <div class="modal">
    <div class="m-head"><h3>📅 دليل البرامج التلفزيونية (epg.php)</h3><button class="m-close" onclick="closeModal('m-epg')">×</button></div>
    <div class="m-body">
      <form method="post" style="margin-bottom:12px">
        <input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="epg_toggle">
        <div class="grid-2">
          <label class="chk-row"><span>تفعيل EPG</span><input type="checkbox" name="epg_on" value="1" <?= !empty($cfg['epg_on'])?'checked':'' ?>></label>
          <label class="chk-row"><span>شريط البرنامج</span><input type="checkbox" name="epg_bar" value="1" <?= !empty($cfg['epg_bar'])?'checked':'' ?>></label>
        </div>
        <button class="btn btn-dark btn-sm btn-block">حفظ حالة EPG</button>
      </form>

      <div class="f-grid stack-sm">
        <form method="post" style="background:#0c0f17;padding:12px;border-radius:12px;border:1px solid var(--border2)">
          <input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="add_epg_ch">
          <div style="font-size:13px;font-weight:800;color:var(--gold2);margin-bottom:8px">+ قناة EPG</div>
          <div class="fg"><input name="sig" required placeholder="التوقيع (مثال: bein sports 1)"></div>
          <div class="fg"><input name="display_name" required placeholder="الاسم المعروض"></div>
          <div class="fg"><input name="aliases" placeholder="أسماء بديلة مفصولة بفاصلة"></div>
          <button class="btn btn-dark btn-sm btn-block">حفظ القناة</button>
        </form>

        <form method="post" style="background:#0c0f17;padding:12px;border-radius:12px;border:1px solid var(--border2)">
          <input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="add_epg_prog">
          <div style="font-size:13px;font-weight:800;color:var(--gold2);margin-bottom:8px">+ برنامج جديد</div>
          <div class="fg"><select name="channel_sig"><?php foreach ($epgChannels as $ec): ?><option value="<?= lydex_h($ec['sig']) ?>"><?= lydex_h($ec['display_name']) ?></option><?php endforeach; ?></select></div>
          <div class="fg"><input name="title_ar" required placeholder="عنوان البرنامج بالعربية"></div>
          <div class="fg"><input type="datetime-local" name="start_dt" required></div>
          <div class="fg"><input type="datetime-local" name="end_dt" required></div>
          <button class="btn btn-gold btn-sm btn-block">إضافة برنامج</button>
        </form>
      </div>

      <div class="sep"></div>
      <div class="item-list">
        <?php foreach ($epgPrograms as $ep): ?>
          <div class="item-row">
            <div class="ir-top">
              <span class="ir-title"><?= lydex_h($ep['title_ar']) ?></span>
              <span class="tag b"><?= lydex_h($ep['channel_sig']) ?></span>
            </div>
            <div class="ir-top">
              <span style="font-size:11.5px;color:var(--muted)"><?= date('m/d H:i', (int)$ep['start_ts']) ?> ➔ <?= date('H:i', (int)$ep['end_ts']) ?></span>
              <form method="post"><input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="del_epg_prog"><input type="hidden" name="id" value="<?= (int)$ep['id'] ?>"><button class="btn btn-err btn-sm">حذف</button></form>
            </div>
          </div>
        <?php endforeach; ?>
      </div>
    </div>
  </div>
</div>

<!-- ======================================================================== -->
<!-- MODAL 8: RECENT MOVIES & SERIES -->
<!-- ======================================================================== -->
<div class="modal-bg" id="m-recent">
  <div class="modal">
    <div class="m-head"><h3>🎬 أحدث الإضافات (recent.php)</h3><button class="m-close" onclick="closeModal('m-recent')">×</button></div>
    <div class="m-body">
      <form method="post">
        <input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="add_recent">
        <div class="f-grid">
          <div class="fg"><label>النوع</label><select name="kind"><option value="movie">فيلم (Movie)</option><option value="series">مسلسل (Series)</option></select></div>
          <div class="fg"><label>رقم Stream ID</label><input name="stream_id" placeholder="مثال: 1024"></div>
          <div class="fg"><label>الاسم</label><input name="name" required placeholder="اسم الفيلم أو المسلسل"></div>
          <div class="fg"><label>السنة / التقييم</label><input name="year" value="<?= date('Y') ?>" placeholder="2026"></div>
        </div>
        <div class="fg"><label>رابط البوستر</label><input name="poster" placeholder="https://.../poster.jpg"></div>
        <button class="btn btn-gold btn-block" type="submit">+ إضافة للأحدث</button>
      </form>
      <div class="sep"></div>
      <div class="item-list">
        <?php foreach ($recentList as $rc): ?>
          <div class="item-row">
            <div class="ir-top">
              <span class="ir-title"><?= lydex_h($rc['name']) ?> (<?= lydex_h($rc['year']) ?>)</span>
              <span class="tag <?= $rc['kind']==='series'?'b':'y' ?>"><?= $rc['kind']==='series'?'مسلسل':'فيلم' ?></span>
            </div>
            <div class="ir-top">
              <span style="font-size:11px;color:var(--muted)">ID: <?= lydex_h($rc['stream_id']) ?></span>
              <form method="post"><input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="del_recent"><input type="hidden" name="id" value="<?= (int)$rc['id'] ?>"><button class="btn btn-err btn-sm">حذف</button></form>
            </div>
          </div>
        <?php endforeach; ?>
      </div>
    </div>
  </div>
</div>

<!-- ======================================================================== -->
<!-- MODAL 9: OTA UPDATES -->
<!-- ======================================================================== -->
<div class="modal-bg" id="m-update">
  <div class="modal">
    <div class="m-head"><h3>🚀 التحديث الهوائي للتطبيق (OTA Update)</h3><button class="m-close" onclick="closeModal('m-update')">×</button></div>
    <div class="m-body">
      <form method="post" enctype="multipart/form-data">
        <input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="save_update">
        <div class="grid-2">
          <label class="chk-row"><span>تفعيل إشعار التحديث</span><input type="checkbox" name="upd_enabled" value="1" <?= !empty($cfg['upd_enabled'])?'checked':'' ?>></label>
          <label class="chk-row"><span>تحديث إجباري (force)</span><input type="checkbox" name="upd_force" value="1" <?= !empty($cfg['upd_force'])?'checked':'' ?>></label>
        </div>
        <div class="f-grid">
          <div class="fg"><label>رقم الإصدار (code — الحالي 376)</label><input type="number" name="upd_code" value="<?= lydex_h($cfg['upd_code'] ?? '376') ?>"></div>
          <div class="fg"><label>اسم الإصدار (name)</label><input name="upd_name" value="<?= lydex_h($cfg['upd_name'] ?? '3.6.16') ?>"></div>
        </div>
        <div class="fg"><label>رابط ملف APK المباشر (url)</label><input name="upd_url" value="<?= lydex_h($cfg['upd_url'] ?? '') ?>" placeholder="https://.../VORIX.apk"></div>
        <div class="fg"><label>أو رفع ملف APK مباشرة للوحة</label><input type="file" name="apk_file" accept=".apk"></div>
        <div class="fg"><label>ملاحظات التحديث (notes — سطر لكل ميزة)</label><textarea name="upd_notes"><?= lydex_h($cfg['upd_notes'] ?? '') ?></textarea></div>
        <button class="btn btn-gold btn-block" type="submit">حفظ إعدادات التحديث</button>
      </form>
    </div>
  </div>
</div>

<!-- ======================================================================== -->
<!-- MODAL 10: DEEP ANALYTICS -->
<!-- ======================================================================== -->
<div class="modal-bg" id="m-analytics">
  <div class="modal">
    <div class="m-head"><h3>📊 تحليلات المشاهدة والأجهزة</h3><button class="m-close" onclick="closeModal('m-analytics')">×</button></div>
    <div class="m-body">
      <div class="grid-2" style="margin-bottom:14px">
        <div class="kpi"><div class="kpi-lbl">قنوات مباشرة (Live)</div><div class="kpi-val"><?= $playBreakdown['live'] ?></div></div>
        <div class="kpi"><div class="kpi-lbl">أفلام (VOD)</div><div class="kpi-val"><?= $playBreakdown['vod'] ?></div></div>
        <div class="kpi"><div class="kpi-lbl">مسلسلات (Series)</div><div class="kpi-val"><?= $playBreakdown['series'] ?></div></div>
        <div class="kpi"><div class="kpi-lbl">توكنات الإشعارات (FCM)</div><div class="kpi-val"><?= $statPushTokens ?></div></div>
      </div>

      <div style="font-size:13px;font-weight:800;color:var(--gold2);margin-bottom:8px">🔥 الأكثر مشاهدة</div>
      <div class="item-list">
        <?php if (empty($topWatched)): ?><p style="color:var(--muted);font-size:12.5px">لا توجد بيانات مشاهدة مسجلة بعد.</p><?php endif; ?>
        <?php foreach ($topWatched as $tw): ?>
          <div class="item-row">
            <div class="ir-top">
              <span class="ir-title"><?= lydex_h($tw['item_name']) ?></span>
              <span class="tag y"><?= (int)$tw['c'] ?> تشغيل · <?= lydex_h($tw['kind']) ?></span>
            </div>
          </div>
        <?php endforeach; ?>
      </div>

      <div class="sep"></div>
      <div style="font-size:13px;font-weight:800;color:var(--gold2);margin-bottom:8px">📱 توزيع إصدارات التطبيق</div>
      <div class="grid-2">
        <?php foreach ($verDist as $vd): ?>
          <div class="item-row"><div class="ir-top"><span>v<?= lydex_h($vd['v']) ?></span><span class="tag b"><?= (int)$vd['c'] ?> جهاز</span></div></div>
        <?php endforeach; ?>
      </div>

      <div class="sep"></div>
      <form method="post" onsubmit="return confirm('تصفير جميع إحصائيات المشاهدة؟')">
        <input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="clear_stats">
        <button class="btn btn-err btn-sm">تصفير سجل المشاهدات</button>
      </form>
    </div>
  </div>
</div>

<!-- ======================================================================== -->
<!-- MODAL 11: LIVE API TESTER & KSWEB LINKER -->
<!-- ======================================================================== -->
<div class="modal-bg" id="m-api">
  <div class="modal">
    <div class="m-head"><h3>⚡ روابط الربط وفاحص الـ API المباشر</h3><button class="m-close" onclick="closeModal('m-api')">×</button></div>
    <div class="m-body">
      <div class="fg">
        <label>رابط الإعدادات (نقطة الإعدادات المربوطة بالتطبيق (app_config.php))</label>
        <input readonly value="<?= lydex_h($baseUrl . '/api/tv/app_config.php') ?>" onclick="copyText(this.value)">
      </div>
      <div class="fg">
        <label>رابط الطلبات والإشعارات (نقطة الطلبات والإشعارات (app_requests.php))</label>
        <input readonly value="<?= lydex_h($baseUrl . '/api/app_requests.php') ?>" onclick="copyText(this.value)">
      </div>
      <div class="grid-2" style="margin-top:8px">
        <button class="btn btn-dark btn-sm" onclick="testApi('api/tv/app_config.php?mac=TEST-001&v=3.6.16&m=KSWEB_Test')">اختبار app_config</button>
        <button class="btn btn-dark btn-sm" onclick="testApi('api/tv/radio.php')">اختبار radio.php</button>
        <button class="btn btn-dark btn-sm" onclick="testApi('api/tv/epg.php')">اختبار epg.php</button>
        <button class="btn btn-dark btn-sm" onclick="testApi('api/tv/recent.php')">اختبار recent.php</button>
        <button class="btn btn-dark btn-sm" onclick="testApi('api/tv/app_stats.php?d=TEST&u=vorix_demo&k=live&i=1&n=beIN%20Sports%201')">اختبار app_stats</button>
        <button class="btn btn-dark btn-sm" onclick="testApi('api/app_requests.php?action=auth&username=vorix_demo&password=123')">اختبار app_requests</button>
      </div>
      <pre class="json-out" id="api-out">اضغط على أي زر بالأعلى لمعاينة استجابة JSON الحية...</pre>
    </div>
  </div>
</div>

<!-- ======================================================================== -->
<!-- MODAL 12: SECURITY, TMDB & BACKUP -->
<!-- ======================================================================== -->
<div class="modal-bg" id="m-security">
  <div class="modal">
    <div class="m-head"><h3>🛡️ إعدادات الأمان والنسخ الاحتياطي</h3><button class="m-close" onclick="closeModal('m-security')">×</button></div>
    <div class="m-body">
      <form method="post">
        <input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="form_action" value="save_panel_sec">
        <div class="f-grid">
          <div class="fg"><label>اسم المستخدم الجديد (اختياري)</label><input name="new_admin_user" placeholder="<?= lydex_h($_SESSION['lydex_admin_user'] ?? 'admin') ?>"></div>
          <div class="fg"><label>كلمة المرور الجديدة (اختياري)</label><input type="password" name="new_admin_pass" placeholder="اتركه فارغاً للإبقاء"></div>
        </div>
        <div class="fg"><label>مفتاح TMDB API (لتشغيل cast.php و person.php)</label><input name="tmdb_api_key" value="<?= lydex_h($cfg['tmdb_api_key'] ?? '') ?>" placeholder="أدخل مفتاح TMDB v3 هنا"></div>
        <div class="fg"><label>مفتاح Firebase FCM (اختياري)</label><input name="fcm_server_key" value="<?= lydex_h($cfg['fcm_server_key'] ?? '') ?>"></div>
        <button class="btn btn-gold btn-block" type="submit">حفظ الإعدادات</button>
      </form>
      <div class="sep"></div>
      <?php
      $secLogs = $pdo->query("SELECT * FROM security_logs ORDER BY id DESC LIMIT 12")->fetchAll();
      $bannedIps = $pdo->query("SELECT * FROM ip_blacklist ORDER BY id DESC LIMIT 20")->fetchAll();
      $blockedCnt = (int)$pdo->query("SELECT COUNT(*) FROM security_logs WHERE event_type IN ('DDOS_BAN','WAF_BOT','WAF_PROBE','LOGIN_LOCKOUT','HONEYPOT_TRAP')")->fetchColumn();
      ?>
      <div style="background:rgba(0,168,255,.07);border:1px solid rgba(0,168,255,.25);border-radius:12px;padding:12px;margin-bottom:14px;font-size:13px">
        <div style="font-weight:700;color:#00c2ff;margin-bottom:6px">🛡️ حالة درع الحماية (VORIX SHIELD v3.0)</div>
        <div>• التحقق البشري (Math CAPTCHA) + Honeypot + CSRF: <b style="color:#46d39a">مفعّل</b></div>
        <div>• درع Anti-DDoS (Rate Limiter خارج القاعدة): <b style="color:#46d39a">نشط (65 طلب/د للـ API)</b></div>
        <div>• حماية قاعدة البيانات (SQLite Vault + WAL + chmod 0600): <b style="color:#46d39a">محمية</b></div>
        <div>• الهجمات والمحاولات المحظورة المسجلة: <b style="color:#ff9500"><?= $blockedCnt ?></b></div>
      </div>

      <a class="btn btn-ok btn-block" href="?download_db=1&amp;csrf=<?= lydex_h(lydex_csrf_token()) ?>">⬇ تحميل نسخة احتياطية آمنة من قاعدة البيانات (SQLite Vault)</a>

      <div style="margin-top:16px;padding-top:14px;border-top:1px solid #1e2638">
        <h4 style="color:#ff9500;margin-bottom:8px">🚫 حظر عنوان IP يدوياً (IP Blacklist)</h4>
        <form method="post" style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px">
          <input type="hidden" name="csrf" value="<?= lydex_h(lydex_csrf_token()) ?>">
          <input type="hidden" name="form_action" value="ban_ip">
          <input name="ban_ip_addr" placeholder="مثال: 192.168.1.50" style="flex:1;min-width:140px" required>
          <input name="ban_reason" placeholder="السبب (اختياري)" style="flex:1;min-width:120px">
          <button class="btn btn-err btn-sm" type="submit">حظر IP</button>
        </form>
        <?php if (!empty($bannedIps)): ?>
          <div style="max-height:140px;overflow:auto;font-size:12px">
            <?php foreach ($bannedIps as $b): ?>
              <div style="display:flex;justify-content:space-between;align-items:center;padding:6px 8px;background:#0b1120;border-radius:8px;margin-bottom:4px">
                <span><b><?= lydex_h($b['ip_address']) ?></b> — <?= lydex_h($b['reason']) ?></span>
                <form method="post" style="margin:0"><input type="hidden" name="csrf" value="<?= lydex_h(lydex_csrf_token()) ?>"><input type="hidden" name="form_action" value="unban_ip"><input type="hidden" name="unban_ip_addr" value="<?= lydex_h($b['ip_address']) ?>"><button class="btn btn-dark btn-sm" type="submit">رفع الحظر</button></form>
              </div>
            <?php endforeach; ?>
          </div>
        <?php endif; ?>
      </div>

      <div style="margin-top:14px;padding-top:12px;border-top:1px solid #1e2638">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
          <h4 style="color:#00c2ff">📜 آخر أحداث الحماية والهجمات</h4>
          <form method="post" style="margin:0"><input type="hidden" name="csrf" value="<?= lydex_h(lydex_csrf_token()) ?>"><input type="hidden" name="form_action" value="clear_sec_logs"><button class="btn btn-dark btn-sm" type="submit">مسح السجل</button></form>
        </div>
        <div style="max-height:170px;overflow:auto;font-size:11.5px;background:#070c18;border-radius:10px;padding:8px">
          <?php if (empty($secLogs)): ?>
            <div style="color:#788096;text-align:center;padding:10px">لا توجد أحداث أمنية مسجلة بعد.</div>
          <?php else: foreach ($secLogs as $sl): ?>
            <div style="padding:5px 0;border-bottom:1px solid rgba(255,255,255,.06)">
              <b style="color:#ff9500">[<?= lydex_h($sl['event_type']) ?>]</b>
              <span style="color:#00c2ff"><?= lydex_h($sl['ip_address']) ?></span> —
              <?= lydex_h($sl['detail']) ?>
              <span style="color:#788096;float:left"><?= date('m-d H:i', (int)$sl['created_at']) ?></span>
            </div>
          <?php endforeach; endif; ?>
        </div>
      </div>
    </div>
  </div>
</div>

<script>
function openModal(id){
  var el=document.getElementById(id);
  if(el){el.classList.add('open');document.body.style.overflow='hidden';}
}
function closeModal(id){
  var el=document.getElementById(id);
  if(el){el.classList.remove('open');document.body.style.overflow='';}
}
document.querySelectorAll('.modal-bg').forEach(function(bg){
  bg.addEventListener('click',function(e){if(e.target===bg)closeModal(bg.id);});
});
document.addEventListener('keydown',function(e){
  if(e.key==='Escape'){document.querySelectorAll('.modal-bg.open').forEach(function(m){closeModal(m.id);});}
});
function filterList(listId,q){
  q=(q||'').toLowerCase().trim();
  document.querySelectorAll('#'+listId+' .item-row').forEach(function(row){
    var hay=row.getAttribute('data-search')||'';
    row.style.display=(!q||hay.indexOf(q)!==-1)?'':'none';
  });
}
function copyText(txt){
  if(navigator.clipboard){navigator.clipboard.writeText(txt);}
  alert('تم النسخ: '+txt);
}
function testApi(ep){
  var out=document.getElementById('api-out');
  out.textContent='جاري الاتصال بـ '+ep+' ...';
  fetch(ep).then(function(r){return r.json();}).then(function(j){
    out.textContent=JSON.stringify(j,null,2);
  }).catch(function(err){
    out.textContent='خطأ في الاتصال: '+err;
  });
}
</script>
</body>
</html>
