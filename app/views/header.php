<?php
declare(strict_types=1);

/**
 * Expects: $pageTitle (string), optionally $mainClass (string).
 * Include with:  require APP_ROOT . '/views/header.php';
 */

$viewUser  = auth_user();
$mainClass = $mainClass ?? 'shell';
?><!DOCTYPE html>
<html lang="nb">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="theme-color" content="#23564a">
<title><?= e($pageTitle ?? '') ?> · Velnor VPN</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="manifest" href="/manifest.json">
<link rel="stylesheet" href="/assets/css/app.css">
</head>
<body>

<?php if ($viewUser !== null): ?>
<header class="topbar">

<a class="wordmark" href="/dashboard.php">
  <span class="wordmark__name">velnor</span>
  <span class="wordmark__tagline"><?= e(config('site.tagline')) ?></span>
</a>

  <!-- tabindex makes the menu reachable by keyboard; CSS opens it on
       :hover and :focus-within, so no JavaScript is involved. -->
  <nav class="usermenu" tabindex="0" aria-label="Account">
    <span class="usermenu__trigger">
      <?= e($viewUser['username']) ?><span class="usermenu__caret" aria-hidden="true">▾</span>
    </span>

    <div class="usermenu__panel">
      <p class="usermenu__meta">
        Signed in as <strong><?= e($viewUser['username']) ?></strong>
      </p>
      <a class="usermenu__item" href="/dashboard.php">Dashboard</a>
      <a class="usermenu__item" href="/profile.php">Profile</a>
      <?php if ($viewUser['role'] === 'admin'): ?>
        <a class="usermenu__item" href="/admin.php">Administration</a>
      <?php endif; ?>
      <form method="post" action="/logout.php">
        <?= csrf_field() ?>
        <button class="usermenu__item usermenu__item--exit" type="submit">Log out</button>
      </form>
    </div>
  </nav>
</header>
<?php endif; ?>

<main class="<?= e($mainClass) ?>">
