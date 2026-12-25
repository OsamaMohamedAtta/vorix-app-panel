<?php
/**
 * LYDEX VIP - TMDB Actor Credits Endpoint
 * Matches: Core$actorWorks$2.smali -> person.php?id=<person_id>
 */
require_once __DIR__ . '/../../config.php';
vorix_shield_check('api');

$cfg = lydex_settings();
$apiKey = trim((string)($cfg['tmdb_api_key'] ?? ''));
$id = (int)($_GET['id'] ?? 0);

if ($apiKey === '' || $id <= 0) {
    lydex_json(['ok' => true, 'credits' => []]);
}

$url = "https://api.themoviedb.org/3/person/{$id}/combined_credits?api_key=" . urlencode($apiKey) . "&language=ar";
$res = null;
if (function_exists('curl_init')) {
    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 6, CURLOPT_SSL_VERIFYPEER => false]);
    $res = curl_exec($ch);
    curl_close($ch);
} else {
    $res = @file_get_contents($url);
}
$dec = json_decode((string)$res, true);
$credits = [];
if (!empty($dec['cast']) && is_array($dec['cast'])) {
    foreach (array_slice($dec['cast'], 0, 50) as $item) {
        $mt = ($item['media_type'] ?? 'movie') === 'tv' ? 'tv' : 'movie';
        $date = (string)($item['release_date'] ?? $item['first_air_date'] ?? '');
        $credits[] = [
            'id'    => (string)($item['id'] ?? ''),
            't'     => $mt,
            'title' => (string)($item['title'] ?? $item['name'] ?? ''),
            'orig'  => (string)($item['original_title'] ?? $item['original_name'] ?? ''),
            'ar'    => (string)($item['title'] ?? $item['name'] ?? ''),
            'year'  => strlen($date) >= 4 ? substr($date, 0, 4) : '',
        ];
    }
}

lydex_json(['ok' => true, 'credits' => $credits]);
