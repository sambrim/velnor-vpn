<?php
declare(strict_types=1);

require __DIR__ . '/../../app/bootstrap.php';

require_login();

if (!is_post()) {
    http_response_code(405);
    header('Allow: POST');
    header('Content-Type: text/plain; charset=utf-8');
    exit("Use the download button on the dashboard.\n");
}

csrf_verify();

// The file only exists in this session, put there by the generate step.
// Nothing is read from the request body — there is nothing a caller could
// substitute.
$conf = wg_pending_conf();

if ($conf === null) {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    exit("Nothing to download. Generate a configuration first.\n");
}

wg_clear_pending_conf();

header('Content-Type: text/plain; charset=utf-8');
header('Content-Disposition: attachment; filename="velnor.conf"');
header('Content-Length: ' . strlen($conf));
header('Cache-Control: no-store, no-cache, must-revalidate, private');
header('X-Content-Type-Options: nosniff');

echo $conf;
