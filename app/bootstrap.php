<?php
declare(strict_types=1);

/**
 * Single entry point for every public page:
 *   require __DIR__ . '/../app/bootstrap.php';
 */

const APP_ROOT = __DIR__;

$GLOBALS['__velnor_config'] = require APP_ROOT . '/config.php';

/**
 * Dot-path config reader: config('db.host'), config('security.app_key').
 */
function config(string $path, mixed $default = null): mixed
{
    $node = $GLOBALS['__velnor_config'];
    foreach (explode('.', $path) as $segment) {
        if (!is_array($node) || !array_key_exists($segment, $node)) {
            return $default;
        }
        $node = $node[$segment];
    }
    return $node;
}

date_default_timezone_set(config('site.timezone', 'UTC'));

// Never render errors to the browser. Log them instead — PHP-FPM sends
// error_log output to the pool's error log.
ini_set('display_errors', '0');
ini_set('display_startup_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

set_exception_handler(function (Throwable $e): void {
    error_log(sprintf(
        '[velnor] Uncaught %s: %s in %s:%d',
        $e::class, $e->getMessage(), $e->getFile(), $e->getLine()
    ));
    if (!headers_sent()) {
        http_response_code(500);
        header('Content-Type: text/plain; charset=utf-8');
    }
    echo "Something went wrong on our side. Try again in a moment.";
    exit;
});

require APP_ROOT . '/db.php';
require APP_ROOT . '/security.php';
require APP_ROOT . '/auth.php';
require APP_ROOT . '/wireguard.php';

send_security_headers();
session_start_secure();
