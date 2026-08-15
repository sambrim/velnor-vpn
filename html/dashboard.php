<?php
declare(strict_types=1);

require __DIR__ . '/../app/bootstrap.php';

$user = require_login();

if (is_post()) {
    csrf_verify();

    $result = match (post_str('action', 32)) {
        'generate' => wg_generate_config_for_user(),
        'revoke'   => wg_revoke_config_for_user(),
        'dismiss'  => (function (): array {
            wg_clear_pending_conf();
            return [true, 'Configuration cleared from this session.'];
        })(),
        default    => [false, 'Unknown action.'],
    };

    flash_set($result[0] ? 'ok' : 'error', $result[1]);
    redirect('/dashboard.php');
}

$flash   = flash_take();
$peer    = wg_get_user_peer();
$pending = wg_pending_conf();

$pageTitle = 'VPN';
require APP_ROOT . '/views/header.php';
?>

<p class="lede">VPN access</p>

<?php if ($flash !== null): ?>
  <p class="note note--<?= $flash['type'] === 'ok' ? 'ok' : 'error' ?>"><?= e($flash['message']) ?></p>
<?php endif; ?>

<?php if ($pending !== null): ?>
  <section class="panel panel--accent">
    <h2>Your new configuration</h2>
    <p>
      This is shown <strong>once</strong>. The server does not store your private
      key, so if you lose this you will need to generate a replacement.
    </p>

    <pre class="conf"><?= e($pending) ?></pre>

    <div class="inline-actions">
      <form method="post" action="/api/wg-download.php">
        <?= csrf_field() ?>
        <button class="btn" type="submit">Download velnor.conf</button>
      </form>

      <form method="post" action="/dashboard.php">
        <?= csrf_field() ?>
        <input type="hidden" name="action" value="dismiss">
        <button class="btn btn--quiet" type="submit">I have saved it</button>
      </form>
    </div>

    <p class="field__hint">
      Import the file in the WireGuard app, or paste the text into a new tunnel.
    </p>
  </section>
<?php endif; ?>

<?php if ($peer === null): ?>

  <section class="panel">
    <h2>No configuration yet</h2>
    <p>Generate one to connect a device to the VPN.</p>
    <form method="post" action="/dashboard.php">
      <?= csrf_field() ?>
      <input type="hidden" name="action" value="generate">
      <button class="btn" type="submit">Generate configuration</button>
    </form>
  </section>

<?php else: ?>

  <section class="panel">
    <h2>Active configuration</h2>
    <dl class="facts">
      <dt>VPN address</dt>
      <dd><?= e($peer['assigned_ip']) ?></dd>

      <dt>Public key</dt>
      <dd class="wrap"><?= e($peer['public_key']) ?></dd>

      <dt>Issued</dt>
      <dd><?= e(format_when($peer['created_at'])) ?></dd>
    </dl>
  </section>

  <section class="panel">
    <h2>Replace it</h2>
    <p>
      Issues a new key pair and retires the current one. Any device still using
      the old configuration stops connecting immediately.
    </p>
    <form method="post" action="/dashboard.php">
      <?= csrf_field() ?>
      <input type="hidden" name="action" value="generate">
      <button class="btn btn--quiet" type="submit">Generate a replacement</button>
    </form>
  </section>

  <section class="panel">
    <h2>Revoke</h2>
    <p>Removes your peer from the server entirely. You can generate a new one later.</p>
    <form method="post" action="/dashboard.php">
      <?= csrf_field() ?>
      <input type="hidden" name="action" value="revoke">
      <button class="btn btn--danger" type="submit">Revoke my access</button>
    </form>
  </section>

<?php endif; ?>

<?php require APP_ROOT . '/views/footer.php'; ?>
