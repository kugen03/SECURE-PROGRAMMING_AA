<?php
// search.php - Secure Patient & Medical Record Search Proxy (Refactored)
declare(strict_types=1);
require_once 'db_config.php'; // must expose $pdo (PDO instance, least-privilege DB user)

$keyword = $_GET['keyword'] ?? '';

// FIX A: Separation of data and command via a PDO prepared statement.
// The query template is compiled once by the DB engine; the keyword is
// bound as a typed parameter and never re-enters the SQL parser as text.
$sql  = "SELECT id, name, illness_history FROM patient_records WHERE name LIKE :kw";
$stmt = $pdo->prepare($sql);
$stmt->bindValue(':kw', '%' . $keyword . '%', PDO::PARAM_STR);
$stmt->execute();

$rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

if (count($rows) > 0) {
    foreach ($rows as $row) {
        // FIX B/C: Context-aware output encoding. htmlspecialchars() converts
        // <, >, &, ", ' into HTML entities so injected markup is rendered as
        // inert text inside the HTML body context, never parsed as tags.
        echo "<div>Result found for keyword: "
           . htmlspecialchars($keyword, ENT_QUOTES, 'UTF-8') . "<br>";
        echo "Patient: " . htmlspecialchars($row['name'], ENT_QUOTES, 'UTF-8')
           . " | History: " . htmlspecialchars($row['illness_history'], ENT_QUOTES, 'UTF-8')
           . "</div><hr>";
    }
} else {
    echo "No records found for: " . htmlspecialchars($keyword, ENT_QUOTES, 'UTF-8');
}
