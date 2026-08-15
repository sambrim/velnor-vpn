<?php
declare(strict_types=1);

require __DIR__ . '/../app/bootstrap.php';

/**
 * Logging out is a state change, so it goes through POST with a CSRF token.
 * A plain <a href="logout.php"> would let any page on the internet (or a
 * prefetching browser extension) sign the user out.
 */
if (is_post()) {
    csrf_verify();
    auth_logout();
    redirect('/index.php?notice=loggedout');
}

if (!auth_check()) {
    redirect('/index.php');
}

// GET: someone navigated here directly. Ask, don't act.
$pageTitle = 'Log out';
$mainClass = 'gate';
require APP_ROOT . '/views/header.php';
?>

<div class="card">
  <h1>Log out of velnor?</h1>
  <form method="post" action="/logout.php">
    <?= csrf_field() ?>
    <button class="btn btn--full" type="submit">Log out</button>
  </form>
  <p class="card__foot"><a href="/dashboard.php">Back to the dashboard</a></p>
</div>

<?php require APP_ROOT . '/views/footer.php'; ?>
