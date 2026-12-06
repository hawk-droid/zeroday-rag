<?php
$dir = __DIR__ . "/public/attachments/";
if (isset($_FILES["doc"]) && $_FILES["doc"]["error"] === UPLOAD_ERR_OK) {
    $name = basename($_FILES["doc"]["name"]);
    if ($_FILES["doc"]["size"] > 5 * 1024 * 1024) {
        die("too large");
    }
    move_uploaded_file($_FILES["doc"]["tmp_name"], $dir . $name);
    echo "saved to /attachments/" . htmlspecialchars($name);
}
