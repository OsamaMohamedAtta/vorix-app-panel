<?php
/**
 * LYDEX VIP - Activation Endpoint (Disabled — Username & Password Mode Only)
 */
require_once __DIR__ . '/../../config.php';
vorix_shield_check('api');

lydex_json([
    'ok'    => false,
    'error' => 'نظام التفعيل بالأكواد غير مفعّل — يرجى تسجيل الدخول باسم المستخدم وكلمة المرور',
]);
