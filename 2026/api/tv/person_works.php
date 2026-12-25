<?php
/**
 * LYDEX VIP - Actor Works Endpoint
 * Matches: Core$actorWorks$2$rw$1.smali -> person_works.php?id=<person_id>
 */
require_once __DIR__ . '/../../config.php';
vorix_shield_check('api');

lydex_json([
    'ok'     => true,
    'ready'  => false,
    'movies' => [],
    'series' => [],
]);
