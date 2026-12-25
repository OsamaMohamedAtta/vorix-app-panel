<?php
/**
 * LYDEX VIP - TMDB Cast Proxy Endpoint
 * Matches: Core$cast$2.smali -> cast.php?t=movie|tv&q=<title>&y=<year>&id=<tmdb_id>
 */
require_once __DIR__ . '/../../config.php';
vorix_shield_check('api');

$cfg = lydex_settings();
$apiKey = trim((string)($cfg['tmdb_api_key'] ?? ''));

$type  = ($_GET['t'] ?? 'movie') === 'tv' ? 'tv' : 'movie';
$query = trim((string)($_GET['q'] ?? ''));
$year  = trim((string)($_GET['y'] ?? ''));
$id    = (int)($_GET['id'] ?? 0);

if ($apiKey === '' || (!function_exists('curl_init') && !ini_get('allow_url_fopen'))) {
    lydex_json(['ok' => true, 'cast' => []]);
}

function tmdb_get(string $url): ?array
{
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 6,
            CURLOPT_SSL_VERIFYPEER => false,
        ]);
        $res = curl_exec($ch);
        curl_close($ch);
    } else {
        $res = @file_get_contents($url);
    }
    $dec = json_decode((string)$res, true);
    return is_array($dec) ? $dec : null;
}

if ($id <= 0 && $query !== '') {
    $qUrl = "https://api.themoviedb.org/3/search/{$type}?api_key=" . urlencode($apiKey) . "&language=ar&query=" . urlencode($query);
    if ($year !== '') {
        $qUrl .= ($type === 'tv' ? '&first_air_date_year=' : '&year=') . urlencode($year);
    }
    $search = tmdb_get($qUrl);
    if (!empty($search['results'][0]['id'])) {
        $id = (int)$search['results'][0]['id'];
    }
}

$castOut = [];
if ($id > 0) {
    $cr = tmdb_get("https://api.themoviedb.org/3/{$type}/{$id}/credits?api_key=" . urlencode($apiKey) . "&language=ar");
    if (!empty($cr['cast']) && is_array($cr['cast'])) {
        foreach (array_slice($cr['cast'], 0, 18) as $c) {
            $castOut[] = [
                'id'        => (int)($c['id'] ?? 0),
                'name'      => (string)($c['name'] ?? ''),
                'character' => (string)($c['character'] ?? ''),
                'photo'     => !empty($c['profile_path']) ? 'https://image.tmdb.org/t/p/w185' . $c['profile_path'] : '',
            ];
        }
    }
}

lydex_json(['ok' => true, 'id' => $id, 'cast' => $castOut]);
