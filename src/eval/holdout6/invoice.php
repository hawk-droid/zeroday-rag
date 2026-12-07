<?php
// Customer area: show an invoice or download its PDF.
require __DIR__ . '/lib/session.php';
require __DIR__ . '/lib/db.php';

const PDF_DIR = '/var/app/storage/invoices';

function find_invoice(PDO $db, int $userId, int $invoiceId): ?array
{
    $st = $db->prepare('SELECT id, number, total_cents, issued_at FROM invoices WHERE id = ? AND customer_id = ?');
    $st->execute([$invoiceId, $userId]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    return $row ?: null;
}

function send_invoice_pdf(PDO $db, int $invoiceId): void
{
    $st = $db->prepare('SELECT number, pdf_file FROM invoices WHERE id = ?');
    $st->execute([$invoiceId]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    if (!$row) {
        http_response_code(404);
        exit('not found');
    }
    $path = PDF_DIR . '/' . basename($row['pdf_file']);
    header('Content-Type: application/pdf');
    header('Content-Disposition: attachment; filename="invoice-' . rawurlencode($row['number']) . '.pdf"');
    readfile($path);
}

$userId = require_login();          // redirects to /login when there is no session
$db = db();
$invoiceId = (int)($_GET['id'] ?? 0);

if (($_GET['format'] ?? 'html') === 'pdf') {
    send_invoice_pdf($db, $invoiceId);
    exit;
}

$invoice = find_invoice($db, $userId, $invoiceId);
if ($invoice === null) {
    http_response_code(404);
    exit('not found');
}
?>
<h1>Invoice <?= htmlspecialchars($invoice['number'], ENT_QUOTES, 'UTF-8') ?></h1>
<p>Issued: <?= htmlspecialchars($invoice['issued_at'], ENT_QUOTES, 'UTF-8') ?></p>
<p>Total: <?= number_format($invoice['total_cents'] / 100, 2) ?> EUR</p>
<a href="?id=<?= (int)$invoice['id'] ?>&amp;format=pdf">Download PDF</a>
