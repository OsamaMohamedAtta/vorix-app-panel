========================================================================
  VORIX Control Panel v3.0 SHIELD — Production Edition
  المسار الرسمي: https://hlstreem.online/2026
========================================================================

1) خطوات الرفع على الاستضافة (cPanel / LWS):
   - ارفع ملف VORIX_Panel_v3.0_SHIELD_2026.zip داخل مجلد public_html/ (أو htdocs/)
   - فك الضغط لينتج مجلد باسم: 2026/
   - افتح لوحة التحكم من الرابط:
     https://hlstreem.online/2026/admin.php
     + حل سؤال التحقق البشري (رقم + رقم = ؟)
   - مهم جداً: بعد الدخول مباشرة، افتح "الأمان ودرع الحماية" وغيّر كلمة المرور فوراً!

2) طبقات الحماية المدمجة في v3.0 SHIELD:
   - التحقق البشري الحسابي (Math CAPTCHA) + حقل مصيدة روبوتات (Honeypot) + CSRF
   - درع Anti-DDoS بالنافذة المنزلقة (Rate Limiter) يعمل قبل فتح SQLite لمنع قفل القاعدة
   - قفل تلقائي لـ IP لمدة 15 دقيقة بعد 5 محاولات دخول فاشلة
   - جدار حماية WAF لحظر أدوات الفحص (sqlmap, nikto, nmap...) ومحاولات SQLi/XSS
   - حماية قاعدة البيانات: اسم مخفي غير قابل للتخمين (.vorix_vault_7c9e4a1b.sqlite)
     + حماية .htaccess و web.config و index.php + منع تشغيل PHP داخل uploads/
   - نسخ احتياطي آمن لقاعدة البيانات بضغطة زر (محمي بـ CSRF و WAL Checkpoint)
   - إدارة الحظر (IP Blacklist) وسجل الهجمات مباشرة من لوحة الأدمن

3) نقاط الربط للتطبيق (مربوطة تلقائياً في VORIX_src_tv_vorix_tv_PROD_2026.zip):
   - https://hlstreem.online/2026/api/tv/app_config.php
   - https://hlstreem.online/2026/api/tv/app_stats.php
   - https://hlstreem.online/2026/api/tv/radio.php
   - https://hlstreem.online/2026/api/tv/epg.php
   - https://hlstreem.online/2026/api/tv/recent.php
   - https://hlstreem.online/2026/api/app_requests.php
========================================================================
