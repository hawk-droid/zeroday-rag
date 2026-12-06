<?php
// Account settings page of the members area.
require_once __DIR__ . "/lib/db.php";
require_once __DIR__ . "/lib/auth.php";

session_start();
$user = require_login();   // redirects to /login.php when not signed in
$pdo = db();

function load_prefs(): array {
    $defaults = ["theme" => "light", "lang" => "en", "per_page" => 20];
    if (!empty($_COOKIE["prefs"])) {
        $saved = unserialize(base64_decode($_COOKIE["prefs"]));
        if (is_array($saved)) {
            return array_merge($defaults, $saved);
        }
    }
    return $defaults;
}

function save_prefs(array $prefs): void {
    setcookie("prefs", base64_encode(serialize($prefs)), time() + 86400 * 365, "/", "", true, true);
}

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    if (!hash_equals($_SESSION["csrf"] ?? "", $_POST["csrf"] ?? "")) {
        http_response_code(403);
        exit("invalid token");
    }
    $display = trim($_POST["display_name"] ?? "");
    if ($display !== "" && mb_strlen($display) <= 40) {
        $stmt = $pdo->prepare("UPDATE users SET display_name = ? WHERE id = ?");
        $stmt->execute([$display, $user["id"]]);
        $user["display_name"] = $display;
    }
    $prefs = load_prefs();
    $prefs["theme"] = in_array($_POST["theme"] ?? "", ["light", "dark"], true) ? $_POST["theme"] : $prefs["theme"];
    $prefs["per_page"] = max(10, min(100, (int)($_POST["per_page"] ?? 20)));
    save_prefs($prefs);
    header("Location: /account.php?saved=1");
    exit;
}

$prefs = load_prefs();
$_SESSION["csrf"] = $_SESSION["csrf"] ?? bin2hex(random_bytes(16));
?>
<!doctype html>
<html class="<?= htmlspecialchars($prefs["theme"]) ?>">
<body>
<h1>Account of <?= htmlspecialchars($user["display_name"]) ?></h1>
<?php if (isset($_GET["saved"])): ?><p class="ok">Saved.</p><?php endif; ?>
<form method="post">
  <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION["csrf"]) ?>">
  <label>Display name <input name="display_name" value="<?= htmlspecialchars($user["display_name"]) ?>"></label>
  <select name="theme"><option>light</option><option>dark</option></select>
  <input name="per_page" type="number" value="<?= (int)$prefs["per_page"] ?>">
  <button>Save</button>
</form>
</body>
</html>
