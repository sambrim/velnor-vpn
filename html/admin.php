<?php
declare(strict_types=1);

require __DIR__ . '/../app/bootstrap.php';

$admin = require_admin();

/* ------------------------------------------------------------------ */
/* Actions                                                             */
/* ------------------------------------------------------------------ */

if (is_post()) {
    csrf_verify();

    $action   = post_str('action', 32);
    $targetId = (int) ($_POST['user_id'] ?? 0);

    $result = match ($action) {
        'create_user' => admin_create_user(
            post_str('new_username', 32),
            post_password('new_password'),
            post_password('new_password_confirm')
        ),
        'reset_password' => admin_reset_password(
            $targetId,
            post_password('new_password'),
            post_password('new_password_confirm')
        ),
        'disable' => admin_set_active($targetId, false, (int) $admin['id']),
        'enable'  => admin_set_active($targetId, true, (int) $admin['id']),
        'promote' => admin_set_role($targetId, 'admin', (int) $admin['id']),
        'demote'  => admin_set_role($targetId, 'user', (int) $admin['id']),
        'unlock'  => admin_unlock($targetId),
        default   => [false, 'Unknown action.'],
    };

    flash_set($result[0] ? 'ok' : 'error', $result[1]);
    redirect('/admin.php');
}

/* ------------------------------------------------------------------ */
/* Data                                                                */
/* ------------------------------------------------------------------ */

$flash = flash_take();

$users = db()->query(
    'SELECT id, username, role, is_active, failed_attempts, locked_until,
            registered_at, registered_ip, last_login_at, last_login_ip
     FROM users
     ORDER BY id ASC'
)->fetchAll();

// Sign-in log, optionally filtered by username, paginated.
$perPage = 25;
$page    = max(1, (int) ($_GET['page'] ?? 1));
$offset  = ($page - 1) * $perPage;
$filter  = substr(trim((string) ($_GET['u'] ?? '')), 0, 32);

// Named placeholders only — PDO cannot mix named and positional markers.
$where  = '';
$params = [];
if ($filter !== '') {
    $where  = 'WHERE username_attempted = :username';
    $params = ['username' => $filter];
}

$totalRows = (int) db_run("SELECT COUNT(*) FROM login_log {$where}", $params)->fetchColumn();
$lastPage  = max(1, (int) ceil($totalRows / $perPage));

$logStmt = db()->prepare(
    "SELECT username_attempted, ip, user_agent, event, created_at
     FROM login_log {$where}
     ORDER BY created_at DESC, id DESC
     LIMIT :limit OFFSET :offset"
);
if ($filter !== '') {
    $logStmt->bindValue(':username', $filter, PDO::PARAM_STR);
}
$logStmt->bindValue(':limit', $perPage, PDO::PARAM_INT);
$logStmt->bindValue(':offset', $offset, PDO::PARAM_INT);
$logStmt->execute();
$logRows = $logStmt->fetchAll();

$eventLabels = [
    'register'       => 'Registered',
    'login_success'  => 'Signed in',
    'login_failed'   => 'Failed',
    'logout'         => 'Signed out',
    'password_reset' => 'Password reset',
    'account_locked' => 'Locked',
];

$pageTitle = 'Administration';
require APP_ROOT . '/views/header.php';
?>

<p class="lede">Administration</p>

<?php if ($flash !== null): ?>
  <p class="note note--<?= $flash['type'] === 'ok' ? 'ok' : 'error' ?>"><?= e($flash['message']) ?></p>
<?php endif; ?>

<section class="panel">
  <h2>Create a new account</h2>
  <form method="post" action="/admin.php">
    <?= csrf_field() ?>
    <input type="hidden" name="action" value="create_user">

    <div class="field">
      <label for="new_username">Username</label>
      <input type="text" id="new_username" name="new_username" maxlength="32" required
             pattern="[A-Za-z0-9_]{3,32}"
             autocomplete="off" autocapitalize="none" spellcheck="false">
      <p class="field__hint">3–32 characters. Letters, numbers and underscores.</p>
    </div>

    <div class="field">
      <label for="new_password">Password</label>
      <input type="password" id="new_password" name="new_password" required
             minlength="<?= (int) config('security.password_min_length') ?>"
             maxlength="<?= password_max_length() ?>" autocomplete="new-password">
      <p class="field__hint">At least <?= (int) config('security.password_min_length') ?> characters.</p>
    </div>

    <div class="field">
      <label for="new_password_confirm">Repeat password</label>
      <input type="password" id="new_password_confirm" name="new_password_confirm" required
             maxlength="<?= password_max_length() ?>" autocomplete="new-password">
    </div>

    <button class="btn" type="submit">Create account</button>
    <p class="field__hint">Send the temporary password to the user securely. They should change it on first login.</p>
  </form>
</section>

<section class="panel">
  <h2>Users</h2>
  <div class="tablewrap">
    <table class="grid">
      <thead>
        <tr>
          <th>User</th>
          <th>Registered</th>
          <th>Last login</th>
          <th>State</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody>
      <?php foreach ($users as $row):
          $isLocked = $row['locked_until'] !== null && strtotime($row['locked_until']) > time();
          $isSelf   = (int) $row['id'] === (int) $admin['id'];
      ?>
        <tr>
          <td>
            <strong><?= e($row['username']) ?></strong>
            <?php if ($row['role'] === 'admin'): ?>
              <span class="tag tag--admin">admin</span>
            <?php endif; ?>
          </td>
          <td class="mono">
            <?= e(format_when($row['registered_at'])) ?><br><?= e($row['registered_ip']) ?>
          </td>
          <td class="mono">
            <?= e(format_when($row['last_login_at'])) ?><br><?= e($row['last_login_ip'] ?? '—') ?>
          </td>
          <td>
            <?php if ((int) $row['is_active'] !== 1): ?>
              <span class="tag tag--off">disabled</span>
            <?php elseif ($isLocked): ?>
              <span class="tag tag--fail">locked</span>
            <?php else: ?>
              <span class="tag tag--ok">active</span>
            <?php endif; ?>
          </td>
          <td>
            <div class="inline-actions">
              <?php if ($isLocked): ?>
                <form class="rowform" method="post" action="/admin.php">
                  <?= csrf_field() ?>
                  <input type="hidden" name="user_id" value="<?= (int) $row['id'] ?>">
                  <input type="hidden" name="action" value="unlock">
                  <button class="btn btn--quiet btn--small" type="submit">Unlock</button>
                </form>
              <?php endif; ?>

              <?php if (!$isSelf): ?>
                <form class="rowform" method="post" action="/admin.php">
                  <?= csrf_field() ?>
                  <input type="hidden" name="user_id" value="<?= (int) $row['id'] ?>">
                  <input type="hidden" name="action" value="<?= (int) $row['is_active'] === 1 ? 'disable' : 'enable' ?>">
                  <button class="btn <?= (int) $row['is_active'] === 1 ? 'btn--danger' : 'btn--quiet' ?> btn--small" type="submit">
                    <?= (int) $row['is_active'] === 1 ? 'Disable' : 'Enable' ?>
                  </button>
                </form>

                <form class="rowform" method="post" action="/admin.php">
                  <?= csrf_field() ?>
                  <input type="hidden" name="user_id" value="<?= (int) $row['id'] ?>">
                  <input type="hidden" name="action" value="<?= $row['role'] === 'admin' ? 'demote' : 'promote' ?>">
                  <button class="btn btn--quiet btn--small" type="submit">
                    <?= $row['role'] === 'admin' ? 'Make user' : 'Make admin' ?>
                  </button>
                </form>
              <?php endif; ?>

              <a class="btn btn--quiet btn--small" href="/admin.php?u=<?= urlencode($row['username']) ?>">Log</a>
            </div>
          </td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
</section>

<section class="panel">
  <h2>Reset a password</h2>
  <form method="post" action="/admin.php">
    <?= csrf_field() ?>
    <input type="hidden" name="action" value="reset_password">

    <div class="field">
      <label for="user_id">Account</label>
      <select id="user_id" name="user_id" required>
        <?php foreach ($users as $row): ?>
          <option value="<?= (int) $row['id'] ?>"><?= e($row['username']) ?></option>
        <?php endforeach; ?>
      </select>
    </div>

    <div class="field">
      <label for="new_password">New password</label>
      <input type="password" id="new_password" name="new_password" required
             minlength="<?= (int) config('security.password_min_length') ?>"
             maxlength="<?= password_max_length() ?>" autocomplete="new-password">
    </div>

    <div class="field">
      <label for="new_password_confirm">Repeat new password</label>
      <input type="password" id="new_password_confirm" name="new_password_confirm" required
             maxlength="<?= password_max_length() ?>" autocomplete="new-password">
    </div>

    <button class="btn" type="submit">Reset password</button>
    <p class="field__hint">
      Resetting also clears any lockout. Send the new password to the user over a
      channel you trust, and have them change it.
    </p>
  </form>
</section>

<section class="panel">
  <h2>Sign-in log<?= $filter !== '' ? ' — ' . e($filter) : '' ?></h2>

  <?php if ($filter !== ''): ?>
    <p class="field__hint"><a href="/admin.php">Clear filter</a></p>
  <?php endif; ?>

  <div class="tablewrap">
    <table class="grid">
      <thead>
        <tr><th>When</th><th>Username</th><th>Event</th><th>Address</th><th>Client</th></tr>
      </thead>
      <tbody>
      <?php foreach ($logRows as $row): ?>
        <tr>
          <td class="mono"><?= e(format_when($row['created_at'])) ?></td>
          <td><?= e($row['username_attempted']) ?></td>
          <td>
            <span class="tag <?= in_array($row['event'], ['login_failed', 'account_locked'], true) ? 'tag--fail' : '' ?>">
              <?= e($eventLabels[$row['event']] ?? $row['event']) ?>
            </span>
          </td>
          <td class="mono"><?= e($row['ip']) ?></td>
          <td class="mono"><?= e(substr($row['user_agent'], 0, 60)) ?></td>
        </tr>
      <?php endforeach; ?>
      <?php if (!$logRows): ?>
        <tr><td colspan="5">No entries.</td></tr>
      <?php endif; ?>
      </tbody>
    </table>
  </div>

  <?php if ($lastPage > 1): ?>
    <nav class="pager">
      <?php $base = '/admin.php?' . ($filter !== '' ? 'u=' . urlencode($filter) . '&' : ''); ?>
      <span><?php if ($page > 1): ?><a href="<?= e($base) ?>page=<?= $page - 1 ?>">← Newer</a><?php endif; ?></span>
      <span class="mono">Page <?= $page ?> of <?= $lastPage ?> · <?= $totalRows ?> entries</span>
      <span><?php if ($page < $lastPage): ?><a href="<?= e($base) ?>page=<?= $page + 1 ?>">Older →</a><?php endif; ?></span>
    </nav>
  <?php endif; ?>
</section>

<?php require APP_ROOT . '/views/footer.php'; ?>
