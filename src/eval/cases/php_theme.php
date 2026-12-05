<?php
// Renders a page using the theme chosen by the visitor.
$theme = isset($_GET['theme']) ? $_GET['theme'] : 'default';
$page  = 'themes/' . $theme . '/layout.php';

if (file_exists($page)) {
    include $page;
} else {
    echo "Unknown theme";
}
