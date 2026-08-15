<?php
declare(strict_types=1);

/**
 * Argon2id when the build supports it, bcrypt otherwise.
 */
function password_algo(): string
{
    return defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT;
}

function password_options(): array
{
    if (password_algo() === PASSWORD_DEFAULT) {
        return ['cost' => 12];
    }
    return [
        'memory_cost' => 65536,  // 64 MiB
        'time_cost'   => 4,
        'threads'     => 1,
    ];
}

/**
 * bcrypt silently ignores everything past 72 bytes, so cap the input there
 * when that's the active algorithm. Argon2id has no such limit.
 */
function password_max_length(): int
{
    return password_algo() === PASSWORD_DEFAULT ? 72 : 200;
}

/**
 * A real, valid hash that no password matches. Verifying against it on
 * unknown usernames keeps the response time of "no such user" close to
 * "wrong password", so the form can't be used to enumerate accounts.
 */
const DUMMY_HASH = '$2y$12$usesomesillystringfore7hnbRJHxXVLeakoG8K30M1X2KwYfM1u';

/* ------------------------------------------------------------------ */
/* Audit log                                                           */
/* ------------------------------------------------------------------ */

function auth_log(?int $userId, string $username, string $event): void
{
    db_run(
        'INSERT INTO login_log (user_id, username_attempted, ip, user_agent, event, created_at)
         VALUES (?, ?, ?, ?, ?, ?)',
        [$userId, substr($username, 0, 32), client_ip(), client_user_agent(), $event, now_sql()]
    );
}

/* ------------------------------------------------------------------ */
/* Validation                                                          */
/* ------------------------------------------------------------------ */

function validate_username(string $username): ?string
{
    if ($username === '') {
        return 'Pick a username.';
    }
    if (!preg_match('/^[A-Za-z0-9_]{3,32}$/', $username)) {
        return 'Usernames are 3–32 characters, letters, numbers and underscores only.';
    }
    return null;
}

function validate_password(string $password, string $confirm, string $username): ?string
{
    $min = (int) config('security.password_min_length');
    $max = password_max_length();

    if (strlen($password) < $min) {
        return "Passwords need at least {$min} characters.";
    }
    if (strlen($password) > $max) {
        return "Passwords can be at most {$max} characters.";
    }
    if (!hash_equals($password, $confirm)) {
        return 'The two passwords do not match.';
    }
    if (strcasecmp($password, $username) === 0) {
        return 'The password cannot be the same as the username.';
    }
    return null;
}

/* ------------------------------------------------------------------ */
/* Registration                                                        */
/* ------------------------------------------------------------------ */

/** @return array{0: bool, 1: string} [success, message] */
function auth_register(string $username, string $password, string $confirm): array
{
    if (!config('security.registration_open')) {
        return [false, 'Registration is closed. Ask an administrator for an account.'];
    }

    if ($error = validate_username($username)) {
        return [false, $error];
    }
    if ($error = validate_password($password, $confirm, $username)) {
        return [false, $error];
    }

    // Cap signups per IP so the table can't be flooded.
    $since = date('Y-m-d H:i:s', time() - 3600);
    $recent = (int) db_run(
        "SELECT COUNT(*) FROM login_log WHERE ip = ? AND event = 'register' AND created_at > ?",
        [client_ip(), $since]
    )->fetchColumn();

    if ($recent >= 3) {
        return [false, 'Too many accounts created from this address. Try again later.'];
    }

    // The very first account gets admin, so there is always a way in.
    $isFirstUser = (int) db()->query('SELECT COUNT(*) FROM users')->fetchColumn() === 0;

    $hash = password_hash($password, password_algo(), password_options());

    try {
        db_run(
            'INSERT INTO users (username, password_hash, role, registered_ip, registered_at)
             VALUES (?, ?, ?, ?, ?)',
            [$username, $hash, $isFirstUser ? 'admin' : 'user', client_ip(), now_sql()]
        );
    } catch (PDOException $e) {
        if ($e->getCode() === '23000') {          // duplicate key
            return [false, 'That username is taken.'];
        }
        throw $e;
    }

    auth_log((int) db()->lastInsertId(), $username, 'register');

    return [true, 'Account created. Sign in below.'];
}

/* ------------------------------------------------------------------ */
/* Login                                                               */
/* ------------------------------------------------------------------ */

function ip_recent_failures(string $ip): int
{
    $since = date('Y-m-d H:i:s', time() - (int) config('security.ip_window_seconds'));

    return (int) db_run(
        "SELECT COUNT(*) FROM login_log
         WHERE ip = ? AND event = 'login_failed' AND created_at > ?",
        [$ip, $since]
    )->fetchColumn();
}

/** @return array{0: bool, 1: string} [success, message] */
function auth_attempt_login(string $username, string $password): array
{
    $generic = 'Wrong username or password.';

    if ($username === '' || $password === '') {
        return [false, $generic];
    }

    if (ip_recent_failures(client_ip()) >= (int) config('security.max_failed_per_ip')) {
        auth_log(null, $username, 'login_failed');
        return [false, 'Too many failed attempts from this address. Wait 15 minutes and try again.'];
    }

    $user = db_run('SELECT * FROM users WHERE username = ? LIMIT 1', [$username])->fetch();

    if (!$user) {
        password_verify($password, DUMMY_HASH);   // equalise timing
        auth_log(null, $username, 'login_failed');
        return [false, $generic];
    }

    if ($user['locked_until'] !== null && strtotime($user['locked_until']) > time()) {
        $minutes = max(1, (int) ceil((strtotime($user['locked_until']) - time()) / 60));
        auth_log((int) $user['id'], $username, 'login_failed');
        return [false, "This account is locked for another {$minutes} minute(s) after repeated failed sign-ins."];
    }

    if ((int) $user['is_active'] !== 1) {
        auth_log((int) $user['id'], $username, 'login_failed');
        return [false, 'This account is disabled. Contact an administrator.'];
    }

    if (!password_verify($password, $user['password_hash'])) {
        auth_register_failure($user);
        auth_log((int) $user['id'], $username, 'login_failed');
        return [false, $generic];
    }

    // --- correct credentials from here on ---

    // Upgrade the stored hash if the cost or algorithm has moved on.
    if (password_needs_rehash($user['password_hash'], password_algo(), password_options())) {
        db_run('UPDATE users SET password_hash = ? WHERE id = ?', [
            password_hash($password, password_algo(), password_options()),
            $user['id'],
        ]);
    }

    // Roll last_login into prev_login, then stamp the new one.
    db_run(
        'UPDATE users
         SET prev_login_at   = last_login_at,
             prev_login_ip   = last_login_ip,
             last_login_at   = ?,
             last_login_ip   = ?,
             failed_attempts = 0,
             locked_until    = NULL
         WHERE id = ?',
        [now_sql(), client_ip(), $user['id']]
    );

    auth_establish_session((int) $user['id']);
    auth_log((int) $user['id'], $user['username'], 'login_success');

    return [true, ''];
}

function auth_register_failure(array $user): void
{
    $attempts = (int) $user['failed_attempts'] + 1;
    $max      = (int) config('security.max_failed_per_user');

    if ($attempts >= $max) {
        db_run(
            'UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?',
            [$attempts, date('Y-m-d H:i:s', time() + (int) config('security.lockout_seconds')), $user['id']]
        );
        auth_log((int) $user['id'], $user['username'], 'account_locked');
        return;
    }

    db_run('UPDATE users SET failed_attempts = ? WHERE id = ?', [$attempts, $user['id']]);
}

/** New session ID on privilege change — kills session fixation. */
function auth_establish_session(int $userId): void
{
    session_regenerate_id(true);
    $_SESSION['user_id'] = $userId;
    session_stamp_fresh();
    $_SESSION['__csrf'] = bin2hex(random_bytes(32));
}

/* ------------------------------------------------------------------ */
/* Session state                                                       */
/* ------------------------------------------------------------------ */

function auth_user(): ?array
{
    static $cached = null;

    if (empty($_SESSION['user_id'])) {
        return null;
    }
    if ($cached !== null) {
        return $cached;
    }

    $user = db_run(
        'SELECT id, username, role, is_active, registered_at, registered_ip,
                last_login_at, last_login_ip, prev_login_at, prev_login_ip
         FROM users WHERE id = ? LIMIT 1',
        [$_SESSION['user_id']]
    )->fetch();

    // Deleted or disabled mid-session: the session dies with the account.
    if (!$user || (int) $user['is_active'] !== 1) {
        auth_logout();
        return null;
    }

    return $cached = $user;
}

function auth_check(): bool
{
    return auth_user() !== null;
}

function auth_is_admin(): bool
{
    $user = auth_user();
    return $user !== null && $user['role'] === 'admin';
}

function require_login(): array
{
    $user = auth_user();
    if ($user === null) {
        redirect('/index.php?notice=signin');
    }
    return $user;
}

function require_admin(): array
{
    $user = require_login();
    if ($user['role'] !== 'admin') {
        http_response_code(403);
        header('Content-Type: text/plain; charset=utf-8');
        exit('403 — you do not have access to this page.');
    }
    return $user;
}

function auth_logout(): void
{
    if (!empty($_SESSION['user_id'])) {
        $username = db_run('SELECT username FROM users WHERE id = ?', [$_SESSION['user_id']])
            ->fetchColumn();
        auth_log((int) $_SESSION['user_id'], (string) ($username ?: ''), 'logout');
    }

    $_SESSION = [];

    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(session_name(), '', [
            'expires'  => time() - 42000,
            'path'     => $params['path'],
            'domain'   => $params['domain'],
            'secure'   => $params['secure'],
            'httponly' => $params['httponly'],
            'samesite' => $params['samesite'] ?? 'Lax',
        ]);
    }

    session_destroy();
}

/* ------------------------------------------------------------------ */
/* Administrator actions                                               */
/* ------------------------------------------------------------------ */

function admin_reset_password(int $targetId, string $password, string $confirm): array
{
    $target = db_run('SELECT id, username FROM users WHERE id = ?', [$targetId])->fetch();
    if (!$target) {
        return [false, 'No such user.'];
    }

    if ($error = validate_password($password, $confirm, $target['username'])) {
        return [false, $error];
    }

    db_run(
        'UPDATE users
         SET password_hash = ?, failed_attempts = 0, locked_until = NULL
         WHERE id = ?',
        [password_hash($password, password_algo(), password_options()), $targetId]
    );

    auth_log((int) $target['id'], $target['username'], 'password_reset');

    return [true, 'Password reset for ' . $target['username'] . '.'];
}

function admin_set_active(int $targetId, bool $active, int $actingAdminId): array
{
    if ($targetId === $actingAdminId && !$active) {
        return [false, 'You cannot disable your own account.'];
    }
    db_run('UPDATE users SET is_active = ? WHERE id = ?', [$active ? 1 : 0, $targetId]);
    return [true, $active ? 'Account enabled.' : 'Account disabled.'];
}

function admin_set_role(int $targetId, string $role, int $actingAdminId): array
{
    if (!in_array($role, ['user', 'admin'], true)) {
        return [false, 'Unknown role.'];
    }
    if ($targetId === $actingAdminId && $role !== 'admin') {
        return [false, 'You cannot remove your own administrator role.'];
    }
    db_run('UPDATE users SET role = ? WHERE id = ?', [$role, $targetId]);
    return [true, 'Role updated.'];
}

function admin_unlock(int $targetId): array
{
    db_run('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?', [$targetId]);
    return [true, 'Account unlocked.'];
}

/* ------------------------------------------------------------------ */
/* Admin: Create new user                                              */
/* ------------------------------------------------------------------ */

function admin_create_user(string $username, string $password, string $confirm): array
{
    if ($error = validate_username($username)) {
        return [false, $error];
    }
    if ($error = validate_password($password, $confirm, $username)) {
        return [false, $error];
    }

    $hash = password_hash($password, password_algo(), password_options());

    try {
        db_run(
            'INSERT INTO users (username, password_hash, role, registered_ip, registered_at)
             VALUES (?, ?, ?, ?, ?)',
            [$username, $hash, 'user', client_ip(), now_sql()]
        );
    } catch (PDOException $e) {
        if ($e->getCode() === '23000') {
            return [false, 'That username is already taken.'];
        }
        throw $e;
    }

    $userId = (int) db()->lastInsertId();
    auth_log($userId, $username, 'register');

    return [true, "Account created for $username. Send the temporary password securely."];
}
