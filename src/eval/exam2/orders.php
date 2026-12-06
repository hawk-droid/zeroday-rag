<?php
// Back-office order list with filtering and sorting.
require __DIR__ . "/bootstrap.php";   // provides $mysqli and require_staff()

require_staff();

$status = $_GET["status"] ?? "open";
$sort   = $_GET["sort"] ?? "created_at";
$dir    = strtoupper($_GET["dir"] ?? "DESC") === "ASC" ? "ASC" : "DESC";
$page   = max(1, (int)($_GET["page"] ?? 1));
$limit  = 25;
$offset = ($page - 1) * $limit;

$allowedStatus = ["open", "paid", "shipped", "cancelled"];
if (!in_array($status, $allowedStatus, true)) {
    $status = "open";
}

$sortSql = $mysqli->real_escape_string($sort);
$sql = "SELECT id, customer, total, status, created_at FROM orders WHERE status = ? "
     . "ORDER BY $sortSql $dir LIMIT ? OFFSET ?";
$stmt = $mysqli->prepare($sql);
$stmt->bind_param("sii", $status, $limit, $offset);
$stmt->execute();
$orders = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);

$count = $mysqli->prepare("SELECT COUNT(*) FROM orders WHERE status = ?");
$count->bind_param("s", $status);
$count->execute();
$total = (int)$count->get_result()->fetch_row()[0];
$pages = (int)ceil($total / $limit);
?>
<!doctype html>
<html>
<body>
<h1>Orders (<?= htmlspecialchars($status) ?>)</h1>
<table>
  <tr><th>ID</th><th>Customer</th><th>Total</th><th>Status</th><th>Created</th></tr>
  <?php foreach ($orders as $o): ?>
  <tr>
    <td><?= (int)$o["id"] ?></td>
    <td><?= htmlspecialchars($o["customer"]) ?></td>
    <td><?= number_format((float)$o["total"], 2) ?></td>
    <td><?= htmlspecialchars($o["status"]) ?></td>
    <td><?= htmlspecialchars($o["created_at"]) ?></td>
  </tr>
  <?php endforeach; ?>
</table>
<p>Page <?= $page ?> of <?= max(1, $pages) ?></p>
</body>
</html>
