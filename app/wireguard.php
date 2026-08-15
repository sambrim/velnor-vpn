<?php
declare(strict_types=1);

/**
 * WireGuard peer management.
 *
 * Design note: this file never stores a client's private key. The key pair
 * is generated, the configuration file is handed to the user once through
 * their session, and only the public key and assigned address are written
 * to the database. A server has no legitimate use for a client's private
 * key, and keeping one turns a database leak into an identity leak.
 */

/* ---- server facts -------------------------------------------------- */

const WG_INTERFACE   = 'wg0';
const WG_POOL_PREFIX = '10.0.0.';
const WG_POOL_START  = 2;    // 10.0.0.1 is the server itself
const WG_POOL_END    = 254;

const WG_SERVER_PUBKEY = 'jJtegcOsDts8eHSr3GUfcuruAWig1kl1kjFbapCnbU4=';
const WG_ENDPOINT      = 'velnor.no';
const WG_LISTEN_PORT   = 51820;

// Full tunnel: all client traffic goes through the VPN. Use '10.0.0.0/24'
// instead if you only want peers to reach each other and not route the
// internet — but then remove WG_DNS too, or name resolution will break.
const WG_ALLOWED_IPS = '0.0.0.0/0, ::/0';
const WG_DNS         = '1.1.1.1, 1.0.0.1';

/** The one command www-data may run as root. See deploy/velnor-wg. */
const WG_HELPER = '/usr/local/bin/velnor-wg';

/* ------------------------------------------------------------------ */
/* Shelling out                                                        */
/* ------------------------------------------------------------------ */

/**
 * Run the privileged helper. Returns [exitCode, output].
 *
 * Exit codes are checked rather than grepping output, which is what the
 * previous version did — string matching silently reported success on
 * several classes of failure.
 *
 * @return array{0: int, 1: string}
 */
function wg_helper(string ...$args): array
{
    $cmd = 'sudo ' . WG_HELPER;
    foreach ($args as $arg) {
        $cmd .= ' ' . escapeshellarg($arg);
    }

    $output   = [];
    $exitCode = 0;
    exec($cmd . ' 2>&1', $output, $exitCode);

    return [$exitCode, implode("\n", $output)];
}

/** Both halves of a fresh key pair: [private, public]. */
function wg_genkey(): array
{
    $private = trim((string) shell_exec('/usr/bin/wg genkey 2>/dev/null'));

    if (!preg_match('#^[A-Za-z0-9+/]{43}=$#', $private)) {
        throw new RuntimeException('wg genkey produced no usable key');
    }

    $public = trim((string) shell_exec(
        'printf %s ' . escapeshellarg($private) . ' | /usr/bin/wg pubkey 2>/dev/null'
    ));

    if (!preg_match('#^[A-Za-z0-9+/]{43}=$#', $public)) {
        throw new RuntimeException('wg pubkey produced no usable key');
    }

    return [$private, $public];
}

/* ------------------------------------------------------------------ */
/* Address pool                                                        */
/* ------------------------------------------------------------------ */

function wg_next_available_ip(): ?string
{
    $taken = db()->query('SELECT assigned_ip FROM wireguard_peers')->fetchAll(PDO::FETCH_COLUMN);
    $taken = array_flip($taken);

    for ($host = WG_POOL_START; $host <= WG_POOL_END; $host++) {
        $ip = WG_POOL_PREFIX . $host;
        if (!isset($taken[$ip])) {
            return $ip;
        }
    }

    return null;
}

/* ------------------------------------------------------------------ */
/* Reads                                                               */
/* ------------------------------------------------------------------ */

function wg_get_user_peer(?int $userId = null): ?array
{
    if ($userId === null) {
        $user = auth_user();
        if ($user === null) {
            return null;
        }
        $userId = (int) $user['id'];
    }

    $row = db_run(
        'SELECT id, user_id, public_key, assigned_ip, created_at
         FROM wireguard_peers WHERE user_id = ?',
        [$userId]
    )->fetch();

    return is_array($row) ? $row : null;
}

function wg_get_all_peers(): array
{
    if (!auth_is_admin()) {
        return [];
    }

    return db()->query(
        'SELECT p.id, p.public_key, p.assigned_ip, p.created_at, u.username
         FROM wireguard_peers p
         JOIN users u ON u.id = p.user_id
         ORDER BY p.created_at DESC'
    )->fetchAll();
}

/* ------------------------------------------------------------------ */
/* Configuration file                                                  */
/* ------------------------------------------------------------------ */

function wg_build_conf(string $privateKey, string $ip): string
{
    return implode("\n", [
        '[Interface]',
        'PrivateKey = ' . $privateKey,
        'Address = ' . $ip . '/32',
        'DNS = ' . WG_DNS,
        '',
        '[Peer]',
        'PublicKey = ' . WG_SERVER_PUBKEY,
        'AllowedIPs = ' . WG_ALLOWED_IPS,
        'Endpoint = ' . WG_ENDPOINT . ':' . WG_LISTEN_PORT,
        'PersistentKeepalive = 25',
        '',
    ]);
}

/**
 * The freshly generated file waits in the session until the user saves it
 * or signs out. It is never written to the database or to disk by us.
 */
function wg_pending_conf(): ?string
{
    $conf = $_SESSION['wg_pending_conf'] ?? null;
    return is_string($conf) && $conf !== '' ? $conf : null;
}

function wg_clear_pending_conf(): void
{
    unset($_SESSION['wg_pending_conf']);
}

/* ------------------------------------------------------------------ */
/* Writes                                                              */
/* ------------------------------------------------------------------ */

/**
 * Issue a new configuration, replacing any existing one.
 *
 * Order matters: the replacement peer is activated and confirmed before
 * the old one is retired. The previous version removed first, so a failure
 * anywhere downstream left the user with no working configuration at all.
 *
 * @return array{0: bool, 1: string}
 */
function wg_generate_config_for_user(): array
{
    $user = auth_user();
    if ($user === null) {
        return [false, 'You are not signed in.'];
    }

    $userId   = (int) $user['id'];
    $existing = wg_get_user_peer($userId);

    try {
        [$privateKey, $publicKey] = wg_genkey();
    } catch (RuntimeException $e) {
        error_log('[wg] ' . $e->getMessage());
        return [false, 'The server could not generate a key pair.'];
    }

    // Keep the same address across a regeneration where possible; wg moves
    // an allowed-ip to whichever peer claimed it most recently.
    $ip = $existing['assigned_ip'] ?? wg_next_available_ip();
    if ($ip === null) {
        return [false, 'The address pool is full. Ask an administrator to free one up.'];
    }

    [$code, $output] = wg_helper('add', $publicKey, $ip . '/32');
    if ($code !== 0) {
        error_log('[wg] add failed (' . $code . '): ' . $output);
        return [false, 'The server could not activate the new peer. Nothing was changed.'];
    }

    // The new peer is live. Only now is it safe to drop the old one.
    if ($existing !== null) {
        [$rmCode, $rmOutput] = wg_helper('remove', $existing['public_key']);
        if ($rmCode !== 0) {
            error_log('[wg] stale peer left behind: ' . $rmOutput);
        }
        db_run('DELETE FROM wireguard_peers WHERE user_id = ?', [$userId]);
    }

    try {
        db_run(
            'INSERT INTO wireguard_peers (user_id, public_key, assigned_ip, created_at)
             VALUES (?, ?, ?, ?)',
            [$userId, $publicKey, $ip, now_sql()]
        );
    } catch (PDOException $e) {
        wg_helper('remove', $publicKey);   // don't leave an unowned peer live
        throw $e;
    }

    $_SESSION['wg_pending_conf'] = wg_build_conf($privateKey, $ip);

    return [true, 'New configuration ready. Save it now — the server keeps no copy.'];
}

function wg_revoke_config_for_user(): array
{
    $user = auth_user();
    if ($user === null) {
        return [false, 'You are not signed in.'];
    }

    $userId = (int) $user['id'];
    $peer   = wg_get_user_peer($userId);

    if ($peer === null) {
        return [false, 'You have no active configuration.'];
    }

    [$code, $output] = wg_helper('remove', $peer['public_key']);
    if ($code !== 0) {
        error_log('[wg] revoke failed (' . $code . '): ' . $output);
        return [false, 'The server could not remove the peer. Your configuration is unchanged.'];
    }

    db_run('DELETE FROM wireguard_peers WHERE user_id = ?', [$userId]);
    wg_clear_pending_conf();

    return [true, 'Configuration revoked. That device can no longer connect.'];
}

function wg_admin_revoke_peer(int $peerId): array
{
    if (!auth_is_admin()) {
        return [false, 'Only administrators can revoke peers.'];
    }

    $peer = db_run('SELECT public_key FROM wireguard_peers WHERE id = ?', [$peerId])->fetch();
    if (!$peer) {
        return [false, 'No such peer.'];
    }

    [$code, $output] = wg_helper('remove', $peer['public_key']);
    if ($code !== 0) {
        error_log('[wg] admin revoke failed (' . $code . '): ' . $output);
        return [false, 'The server could not remove the peer.'];
    }

    db_run('DELETE FROM wireguard_peers WHERE id = ?', [$peerId]);

    return [true, 'Peer revoked.'];
}

/* ------------------------------------------------------------------ */
/* Diagnostics                                                         */
/* ------------------------------------------------------------------ */

function wg_server_status(): ?array
{
    if (!auth_is_admin()) {
        return null;
    }

    [$code, $output] = wg_helper('show');

    $inUse = (int) db()->query('SELECT COUNT(*) FROM wireguard_peers')->fetchColumn();

    return [
        'reachable'  => $code === 0,
        'raw'        => $output,
        'interface'  => WG_INTERFACE,
        'in_use'     => $inUse,
        'pool_size'  => WG_POOL_END - WG_POOL_START + 1,
    ];
}
