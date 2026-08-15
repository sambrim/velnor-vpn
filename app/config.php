<?php
declare(strict_types=1);

/**
 * Configuration. Lives OUTSIDE the web root and should be chmod 640,
 * owned root:www-data — nginx must never be able to serve this file.
 */

return [
    'db' => [
        'host'    => '127.0.0.1',
        'port'    => 3306,
        'name'    => 'velnor',
        'user'    => 'velnor_app',
        'pass'    => 'LMA0DankMeme123Pepe420BlazeIT!!!',
        'charset' => 'utf8mb4',
    ],

    'site' => [
        'name'     => 'Velnor VPN',
	'tagline'  => 'Norwegian VPN',
        'url'      => 'https://velnor.no',
        'timezone' => 'Europe/Oslo',
    ],

    'security' => [
        // Random 32+ byte string, unique to this install. Used to salt the
        // session fingerprint. Generate with: openssl rand -hex 32
        'app_key' => 'REPLACE_WITH_OUTPUT_OF_openssl_rand_hex_32',

        'session_name'           => 'VELNORSESS',
        'session_idle_timeout'   => 1800,   // 30 min of inactivity
        'session_absolute_limit' => 43200,  // 12 h max, even if active

        'password_min_length'    => 12,

        // Lockout: per-account attempts, plus a coarser per-IP ceiling
        // that also catches attacks against usernames that don't exist.
        'max_failed_per_user'    => 5,
        'max_failed_per_ip'      => 20,
        'lockout_seconds'        => 900,    // 15 min account lock
        'ip_window_seconds'      => 900,    // window the IP counter looks back over

        // Only set true if a reverse proxy / CDN (e.g. Cloudflare) sits in
        // front of nginx. If nginx is the edge, leave false — otherwise a
        // client can forge X-Forwarded-For and poison your IP logs.
        'trust_proxy'            => false,

        // Turn off once your accounts exist, if you don't want open signup.
        'registration_open'      => false,
    ],
];
