<?php
declare(strict_types=1);

require __DIR__ . '/../app/bootstrap.php';

$user = require_login();

// The five most recent events on this account.
$events = db_run(
    "SELECT event, ip, created_at
     FROM login_log
     WHERE user_id = ?
     ORDER BY created_at DESC
     LIMIT 5",
    [$user['id']]
)->fetchAll();

$eventLabels = [
    'register'       => 'Account created',
    'login_success'  => 'Signed in',
    'login_failed'   => 'Failed sign-in',
    'logout'         => 'Signed out',
    'password_reset' => 'Password reset',
    'account_locked' => 'Account locked',
];

$pageTitle = 'Profile';
require APP_ROOT . '/views/header.php';
?>

<p class="lede">Your profile</p>

<section class="panel">
  <h2>Account details</h2>
  <dl class="facts">
    <dt>Username</dt>
    <dd><?= e($user['username']) ?></dd>

    <dt>Role</dt>
    <dd><?= e($user['role']) ?></dd>

    <dt>Current address</dt>
    <dd class="mono"><?= e(client_ip()) ?></dd>

    <dt>Registered</dt>
    <dd class="mono"><?= e(format_when($user['registered_at'])) ?></dd>

    <dt>Registered from</dt>
    <dd class="mono"><?= e($user['registered_ip']) ?></dd>

    <dt>Last login</dt>
    <dd class="mono">
      <?= e(format_when($user['prev_login_at'])) ?>
      <?= $user['prev_login_ip'] !== null ? '— ' . e($user['prev_login_ip']) : '' ?>
    </dd>
  </dl>
</section>

<section class="panel">
  <h2>Recent activity</h2>
  <div class="tablewrap">
    <table class="grid">
      <thead>
        <tr><th>When</th><th>Event</th><th>Address</th></tr>
      </thead>
      <tbody>
      <?php foreach ($events as $row): ?>
        <tr>
          <td class="mono"><?= e(format_when($row['created_at'])) ?></td>
          <td><?= e($eventLabels[$row['event']] ?? $row['event']) ?></td>
          <td class="mono"><?= e($row['ip']) ?></td>
        </tr>
      <?php endforeach; ?>
      <?php if (!$events): ?>
        <tr><td colspan="3">Nothing recorded yet.</td></tr>
      <?php endif; ?>
      </tbody>
    </table>
  </div>
</section>

<?php require APP_ROOT . '/views/footer.php'; ?>
