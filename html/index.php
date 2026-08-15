<?php
declare(strict_types=1);

require __DIR__ . '/../app/bootstrap.php';

if (auth_check()) {
    redirect('/dashboard.php');
}

$error  = '';
$notice = '';

if (($_GET['notice'] ?? '') === 'signin') {
    $notice = 'Sign in to continue.';
} elseif (($_GET['notice'] ?? '') === 'registered') {
    $notice = 'Account created. Sign in below.';
} elseif (($_GET['notice'] ?? '') === 'loggedout') {
    $notice = 'You are logged out.';
}

$username = '';

if (is_post()) {
    csrf_verify();

    $username = post_str('username', 32);
    $password = post_password('password');

    [$ok, $message] = auth_attempt_login($username, $password);

    if ($ok) {
        redirect('/dashboard.php');
    }
    $error = $message;
}

$pageTitle = 'Sign in';
$mainClass = 'gate';
require APP_ROOT . '/views/header.php';
?>

<div class="hero">
  <p class="hero__mark">velnor</p>
  <p class="hero__tagline">Norwegian VPN</p>
  <p class="hero__pitch">
    End-to-end encrypted. Secure tunneling with WireGuard. Servers in Norway.
    Your data is yours alone.
  </p>
</div>

<div class="card">
  <h1>Sign in</h1>

  <?php if ($error !== ''): ?>
    <p class="note note--error"><?= e($error) ?></p>
  <?php elseif ($notice !== ''): ?>
    <p class="note"><?= e($notice) ?></p>
  <?php endif; ?>

  <form method="post" action="/index.php" autocomplete="on">
    <?= csrf_field() ?>

    <div class="field">
      <label for="username">Username</label>
      <input type="text" id="username" name="username" maxlength="32" required
             autocomplete="username" autocapitalize="none" spellcheck="false"
             value="<?= e($username) ?>">
    </div>

    <div class="field">
      <label for="password">Password</label>
      <input type="password" id="password" name="password" maxlength="200" required
             autocomplete="current-password">
    </div>

    <button class="btn btn--full" type="submit">Sign in</button>
  </form>
</div>

<section class="features">
  <div class="feature">
    <h3>🔒 End-to-End Encrypted</h3>
    <p>
      All traffic between your device and our servers is encrypted with WireGuard's
      modern cryptography. Nobody in between can see what you're doing.
    </p>
  </div>

  <div class="feature">
    <h3>🛡️ Secure Tunneling</h3>
    <p>
      We use WireGuard, a state-of-the-art VPN protocol built for speed and security.
      Fewer lines of code means fewer vulnerabilities. Simple and strong.
    </p>
  </div>

  <div class="feature">
    <h3>🇳🇴 Norway-Based</h3>
    <p>
      Our servers are hosted in Norway, subject to Norwegian privacy laws and
      GDPR. We keep no logs of your activity. Your data stays private.
    </p>
  </div>

  <div class="feature">
    <h3>🔐 Your Data, Your Control</h3>
    <p>
      We cannot access your traffic, your IP history, or your browsing. What you do
      on the VPN is yours alone. We're built for privacy, not surveillance.
    </p>
  </div>
</section>

<?php require APP_ROOT . '/views/footer.php'; ?>
