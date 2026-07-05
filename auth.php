<?php
// auth.php - Secure Staff Key Authentication (Refactored)
declare(strict_types=1);
require_once 'db_config.php'; // must expose $pdo (PDO instance, least-privilege DB user)

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $inputKey = $_POST['auth_key']  ?? '';
    $username = $_POST['username'] ?? '';

    // FIX D: Semantic character-length boundary check (Unicode-aware),
    // not raw byte length. mb_strlen() counts codepoints, so multi-byte
    // payloads cannot smuggle extra logical characters past the bound.
    if (mb_strlen($inputKey, 'UTF-8') > 256) {
        http_response_code(400);
        die(json_encode(["status" => "error", "message" => "Input exceeds maximum allowed length."]));
    }

    // Credential lookup uses a parameterised query (data/command separation),
    // never string concatenation, and returns the stored Argon2id hash.
    $stmt = $pdo->prepare("SELECT auth_key_hash FROM staff_credentials WHERE username = :u");
    $stmt->bindValue(':u', $username, PDO::PARAM_STR);
    $stmt->execute();
    $record = $stmt->fetch(PDO::FETCH_ASSOC);

    // FIX E: password_verify() performs a constant-time comparison and
    // natively understands the Argon2id parameters embedded in the hash.
    if ($record && password_verify($inputKey, $record['auth_key_hash'])) {
        echo json_encode(["status" => "granted"]);
    } else {
        http_response_code(401);
        echo json_encode(["status" => "denied"]);
    }
}

/*
 * Provisioning-time example (run once per credential, e.g. from an admin
 * CLI script — never at login time, since Argon2id is deliberately slow):
 *
 * $hash = password_hash($plainKey, PASSWORD_ARGON2ID, [
 *     'memory_cost' => 65536, // 64 MiB per attempt
 *     'time_cost'   => 4,     // 4 internal iterations
 *     'threads'     => 2,
 * ]);
 * // UPDATE staff_credentials SET auth_key_hash = :hash WHERE username = :u
 */
