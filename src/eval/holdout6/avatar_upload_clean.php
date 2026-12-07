<?php
// Profile picture upload. Files are stored outside the web root and served by avatar.php.
require __DIR__ . '/lib/session.php';
require __DIR__ . '/lib/db.php';

const AVATAR_DIR = '/var/app/storage/avatars';
const MAX_BYTES  = 1048576;
const TYPES = ['image/png' => 'png', 'image/jpeg' => 'jpg', 'image/webp' => 'webp'];

$userId = require_login();
$file = $_FILES['avatar'] ?? null;
if ($file === null || $file['error'] !== UPLOAD_ERR_OK || $file['size'] > MAX_BYTES) {
    http_response_code(400);
    exit('upload failed');
}

$mime = (new finfo(FILEINFO_MIME_TYPE))->file($file['tmp_name']);
if (!isset(TYPES[$mime]) || getimagesize($file['tmp_name']) === false) {
    http_response_code(415);
    exit('only PNG, JPEG or WebP images');
}

$name = bin2hex(random_bytes(16)) . '.' . TYPES[$mime];
if (!move_uploaded_file($file['tmp_name'], AVATAR_DIR . '/' . $name)) {
    http_response_code(500);
    exit('could not store file');
}

$st = db()->prepare('UPDATE users SET avatar = ? WHERE id = ?');
$st->execute([$name, $userId]);
header('Location: /profile');
