<?php
// Blog comments: list and post. Comments are stored as entered and shown on the article page.
session_start();
require __DIR__ . "/db.php";

$articleId = (int)($_GET["article"] ?? 0);

if ($_SERVER["REQUEST_METHOD"] === "POST" && isset($_SESSION["user"])) {
    $body = trim($_POST["body"] ?? "");
    if ($body !== "" && strlen($body) <= 2000) {
        $stmt = $pdo->prepare("INSERT INTO comments (article_id, author, body) VALUES (?, ?, ?)");
        $stmt->execute([$articleId, $_SESSION["user"], $body]);
    }
    header("Location: /article.php?article=" . $articleId);
    exit;
}

$stmt = $pdo->prepare("SELECT author, body, created_at FROM comments WHERE article_id = ? ORDER BY created_at");
$stmt->execute([$articleId]);
?>
<section class="comments">
<?php foreach ($stmt as $c): ?>
  <article>
    <h4><?= htmlspecialchars($c["author"]) ?> <small><?= $c["created_at"] ?></small></h4>
    <div class="body"><?= $c["body"] ?></div>
  </article>
<?php endforeach; ?>
</section>
