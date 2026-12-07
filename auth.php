<?php
session_start();
require_once __DIR__ . '/includes/config.php';

$mode = isset($_GET['mode']) && $_GET['mode'] === 'signup' ? 'signup' : 'login';
$error = '';
$notice = '';
$countryCodes = array('+977', '+91', '+1', '+44', '+61', '+81', '+86');

if (isset($_GET['error']) && $_GET['error'] === 'invalid') {
    $error = 'Invalid email or password. Please try again.';
}
if (isset($_GET['registered']) && $_GET['registered'] === '1') {
    $notice = 'Registration successful. Please log in.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $mode = isset($_POST['action']) && $_POST['action'] === 'signup' ? 'signup' : 'login';
    $email = trim($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';

    if ($mode === 'login') {
        $query = $dbh->prepare(
            'SELECT EmailId, Password, FullName FROM tblusers WHERE EmailId = :email'
        );
        $query->bindParam(':email', $email, PDO::PARAM_STR);
        $query->execute();
        $user = $query->fetch(PDO::FETCH_OBJ);
        $legacyPassword = $user && is_string($user->Password)
            && hash_equals($user->Password, md5($password));

        if ($user && is_string($user->Password)
            && (password_verify($password, $user->Password) || $legacyPassword)) {
            if ($legacyPassword) {
                $newPassword = password_hash($password, PASSWORD_DEFAULT);
                $update = $dbh->prepare(
                    'UPDATE tblusers SET Password = :password WHERE EmailId = :email'
                );
                $update->bindParam(':password', $newPassword, PDO::PARAM_STR);
                $update->bindParam(':email', $email, PDO::PARAM_STR);
                $update->execute();
            }

            session_regenerate_id(true);
            $_SESSION['login'] = $user->EmailId;
            $_SESSION['fname'] = $user->FullName;
            header('Location: index.php');
            exit;
        }

        header('Location: auth.php?mode=login&error=invalid');
        exit;
    }

    $fullName = trim($_POST['fullname'] ?? '');
    $mobile = trim($_POST['mobileno'] ?? '');
    $countryCode = $_POST['country_code'] ?? '';

    if (!in_array($countryCode, $countryCodes, true)) {
        $countryCode = '';
    }
    if ($fullName === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)
        || $mobile === '' || strlen($password) < 8) {
        $error = 'Complete all fields with valid information.';
    } else {
        $check = $dbh->prepare('SELECT 1 FROM tblusers WHERE EmailId = :email');
        $check->bindParam(':email', $email, PDO::PARAM_STR);
        $check->execute();

        if ($check->fetchColumn()) {
            $error = 'That email is already registered. Please log in.';
        } else {
            $hashedPassword = password_hash($password, PASSWORD_DEFAULT);
            $contactNumber = $countryCode . $mobile;
            $insert = $dbh->prepare(
                'INSERT INTO tblusers (FullName, EmailId, ContactNo, Password)
                 VALUES (:name, :email, :mobile, :password)'
            );
            $insert->bindParam(':name', $fullName, PDO::PARAM_STR);
            $insert->bindParam(':email', $email, PDO::PARAM_STR);
            $insert->bindParam(':mobile', $contactNumber, PDO::PARAM_STR);
            $insert->bindParam(':password', $hashedPassword, PDO::PARAM_STR);
            $insert->execute();

            header('Location: auth.php?mode=login&registered=1');
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Account | Car Rental Portal</title>
    <style>
        * { box-sizing: border-box; }
        body {
            min-height: 100vh;
            margin: 0;
            padding: 24px;
            display: grid;
            place-items: center;
            font-family: Arial, Helvetica, sans-serif;
            color: #304558;
            background: linear-gradient(135deg, #a5d9ee, #72c6e4);
        }
        .card {
            width: min(100%, 480px);
            padding: 36px;
            border-radius: 16px;
            background: #fff;
            box-shadow: 0 18px 35px rgba(41, 104, 132, .2);
        }
        h1 { margin: 0 0 22px; text-align: center; }
        .tabs {
            display: flex;
            gap: 8px;
            margin-bottom: 22px;
            padding: 4px;
            border-radius: 9px;
            background: #edf4f8;
        }
        .tabs a {
            flex: 1;
            padding: 11px;
            border-radius: 7px;
            color: #315267;
            text-align: center;
            text-decoration: none;
        }
        .tabs a[aria-current="page"] { color: #fff; background: #147ead; }
        label { display: block; margin: 14px 0 6px; font-size: 14px; }
        input, select {
            width: 100%;
            min-height: 46px;
            padding: 10px 12px;
            border: 1px solid #cbd6df;
            border-radius: 7px;
            font: inherit;
        }
        input:focus, select:focus {
            outline: 2px solid rgba(20, 126, 173, .25);
            border-color: #147ead;
        }
        .phone { display: flex; gap: 8px; }
        .phone select { flex: 0 0 125px; }
        .phone input { flex: 1; min-width: 0; }
        .submit {
            width: 100%;
            margin-top: 22px;
            padding: 13px;
            border: 0;
            border-radius: 7px;
            color: #fff;
            background: #147ead;
            font-size: 17px;
            font-weight: 700;
            cursor: pointer;
        }
        .submit:hover { background: #105f89; }
        .message { margin: 0 0 14px; text-align: center; line-height: 1.5; }
        .error { color: #b42318; }
        .notice { color: #167447; }
        .back { display: block; margin-top: 18px; color: #126f9e; text-align: center; }
        @media (max-width: 480px) { .card { padding: 26px 20px; } }
    </style>
</head>
<body>
    <main class="card">
        <h1>Car Rental Portal</h1>
        <nav class="tabs" aria-label="Account options">
            <a href="auth.php?mode=login" <?php echo $mode === 'login' ? 'aria-current="page"' : ''; ?>>Log in</a>
            <a href="auth.php?mode=signup" <?php echo $mode === 'signup' ? 'aria-current="page"' : ''; ?>>Sign up</a>
        </nav>

        <?php if ($error !== ''): ?>
            <p class="message error" role="alert"><?php echo htmlentities($error); ?></p>
        <?php endif; ?>
        <?php if ($notice !== ''): ?>
            <p class="message notice" role="status"><?php echo htmlentities($notice); ?></p>
        <?php endif; ?>

        <?php if ($mode === 'login'): ?>
            <form method="post" action="auth.php?mode=login">
                <input type="hidden" name="action" value="login">
                <label for="login-email">Email</label>
                <input id="login-email" name="email" type="email" autocomplete="email" required>
                <label for="login-password">Password</label>
                <input id="login-password" name="password" type="password"
                       autocomplete="current-password" required>
                <button class="submit" type="submit">Log in</button>
            </form>
        <?php else: ?>
            <form method="post" action="auth.php?mode=signup">
                <input type="hidden" name="action" value="signup">
                <label for="signup-name">Full name</label>
                <input id="signup-name" name="fullname" type="text"
                       autocomplete="name" maxlength="150" required>
                <label for="signup-email">Email</label>
                <input id="signup-email" name="email" type="email"
                       autocomplete="email" maxlength="254" required>
                <label for="signup-phone">Phone number</label>
                <div class="phone">
                    <select name="country_code" aria-label="Country phone code">
                        <option value="+977">NP +977</option>
                        <option value="+91">IN +91</option>
                        <option value="+1">US +1</option>
                        <option value="+44" selected>GB +44</option>
                        <option value="+61">AU +61</option>
                        <option value="+81">JP +81</option>
                        <option value="+86">CN +86</option>
                    </select>
                    <input id="signup-phone" name="mobileno" type="tel"
                           autocomplete="tel-national" inputmode="tel" required>
                </div>
                <label for="signup-password">Password</label>
                <input id="signup-password" name="password" type="password"
                       autocomplete="new-password" minlength="8" required>
                <button class="submit" type="submit">Create account</button>
            </form>
        <?php endif; ?>
        <a class="back" href="index.php">Back to home</a>
    </main>
</body>
</html>
