<?php
$q = $_GET['q'] ?? '';
$db = new mysqli('localhost', 'app', getenv('DB_PASS'), 'shop');
$res = $db->query("SELECT id, title FROM products WHERE title LIKE '%" . $q . "%'");
echo "<h2>Results for " . $q . "</h2><ul>";
while ($row = $res->fetch_assoc()) {
    echo "<li>" . htmlspecialchars($row['title']) . "</li>";
}
echo "</ul>";
