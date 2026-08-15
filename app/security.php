<?php
declare(strict_types=1);

/* ------------------------------------------------------------------ */
/* Response headers                                                    */
/* ------------------------------------------------------------------ */

function send_security_headers(): void
{
    header_remove('X-Powered-By');

    // Scripts are same-origin files only — no inline blocks, no CDNs. If you
    // add JavaScript later, put it in /assets/js/ rather than reaching for
    // 'unsafe-inline', which would undo most of this policy.
    header(
        "Content-Security-Policy: default-src 'none'; "
        . "style-src 'self'; img-src 'self'; font-src 'self'; "
        . "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    );
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: same-origin');
    header('X-Frame-Options: DENY');
    header('Cross-Origin-Opener-Policy: same-origin');
    header('Permissions-Policy: geolocation=(), microphone=(), camera=()');

    // Authenticated pages must not sit in a shared cache or the back-forward
    // cache after logout.
    header('Cache-Control: no-store, no-cache, must-revalidate, private');
}

/* ------------------------------------------------------------------ */
/* Sessions                                                            */
/* ------------------------------------------------------------------ */

function session_start_secure(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    // Reject session IDs the server never issued.
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.use_trans_sid', '0');

    session_name((string) config('security.session_name', 'VELNORSESS'));
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'domain'   => '',
        'secure'   => true,      // you already force HTTPS
        'httponly' => true,      // JavaScript can never read it
        'samesite' => 'Lax',
    ]);

    session_start();
    session_enforce_lifetime();
}

/** Ties a session to the browser that created it. */
function session_fingerprint(): string
{
    return hash_hmac(
        'sha256',
        $_SERVER['HTTP_USER_AGENT'] ?? '',
        (string) config('security.app_key')
    );
}

function session_enforce_lifetime(): void
{
    $now = time();

    if (!isset($_SESSION['__created'])) {
        session_stamp_fresh();
        return;
    }

    $idleTimeout  = (int) config('security.session_idle_timeout');
    $absoluteCap  = (int) config('security.session_absolute_limit');

    $expired =
        ($now - (int) $_SESSION['__seen'] > $idleTimeout) ||
        ($now - (int) $_SESSION['__created'] > $absoluteCap) ||
        !hash_equals((string) ($_SESSION['__fp'] ?? ''), session_fingerprint());

    if ($expired) {
        $_SESSION = [];
        session_regenerate_id(true);
        session_stamp_fresh();
        return;
    }

    $_SESSION['__seen'] = $now;
}

function session_stamp_fresh(): void
{
    $_SESSION['__created'] = time();
    $_SESSION['__seen']    = time();
    $_SESSION['__fp']      = session_fingerprint();
}

/* ------------------------------------------------------------------ */
/* CSRF                                                                */
/* ------------------------------------------------------------------ */

function csrf_token(): string
{
    if (empty($_SESSION['__csrf'])) {
        $_SESSION['__csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['__csrf'];
}

function csrf_field(): string
{
    return '<input type="hidden" name="csrf_token" value="' . e(csrf_token()) . '">';
}

/** Call at the top of every POST handler, before touching any input. */
function csrf_verify(): void
{
    $sent = $_POST['csrf_token'] ?? '';

    if (!is_string($sent) || !hash_equals(csrf_token(), $sent)) {
        error_log('[velnor] CSRF token mismatch from ' . client_ip());
        http_response_code(419);
        header('Content-Type: text/plain; charset=utf-8');
        exit('Your session expired. Go back, reload the page and try again.');
    }
}

function is_post(): bool
{
    return ($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST';
}

/* ------------------------------------------------------------------ */
/* Flash messages (survive one redirect)                               */
/* ------------------------------------------------------------------ */

function flash_set(string $type, string $message): void
{
    $_SESSION['__flash'] = ['type' => $type, 'message' => $message];
}

function flash_take(): ?array
{
    $flash = $_SESSION['__flash'] ?? null;
    unset($_SESSION['__flash']);
    return is_array($flash) ? $flash : null;
}

/* ------------------------------------------------------------------ */
/* Output + input helpers                                              */
/* ------------------------------------------------------------------ */

/** Escape for HTML text and quoted attribute contexts. */
function e(?string $value): string
{
    return htmlspecialchars($value ?? '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function post_str(string $key, int $maxLength = 255): string
{
    $value = $_POST[$key] ?? '';
    if (!is_string($value)) {
        return '';
    }
    return substr(trim($value), 0, $maxLength);
}

/** Passwords are not trimmed — leading/trailing spaces are legitimate. */
function post_password(string $key): string
{
    $value = $_POST[$key] ?? '';
    return is_string($value) ? substr($value, 0, 200) : '';
}

function redirect(string $path): never
{
    header('Location: ' . $path, true, 303);
    exit;
}

function client_ip(): string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';

    if (config('security.trust_proxy')) {
        $forwarded = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '';
        if (is_string($forwarded) && $forwarded !== '') {
            $first = trim(explode(',', $forwarded)[0]);
            if (filter_var($first, FILTER_VALIDATE_IP)) {
                $ip = $first;
            }
        }
    }

    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
}

function client_user_agent(): string
{
    $ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
    return is_string($ua) ? substr($ua, 0, 255) : '';
}

function now_sql(): string
{
    return date('Y-m-d H:i:s');
}

function format_when(?string $sqlDatetime): string
{
    if ($sqlDatetime === null || $sqlDatetime === '') {
        return '—';
    }
    $ts = strtotime($sqlDatetime);
    return $ts === false ? '—' : date('d.m.Y H:i', $ts);
}
