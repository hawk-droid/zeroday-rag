<?php
require 'config.php';   // defines $ADMIN_TOKEN

if (isset($_POST['token']) && strcmp($_POST['token'], $ADMIN_TOKEN) == 0) {
    $_SESSION['is_admin'] = true;
    header('Location: /admin');
    exit;
}
echo "Access denied";
