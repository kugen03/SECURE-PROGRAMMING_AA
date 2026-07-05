<?php
// crypto_vault.php - AES-256-GCM Authenticated Vault (Refactored)
declare(strict_types=1);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $medical_payload = $_POST['payload'] ?? '';

    // FIX G: secret loaded from environment, never hardcoded in source.
    // Requires MEDVAULT_KEY to be set (see .env.example) — a base64-encoded
    // 32-byte (256-bit) key, e.g. generated with:
    //   php -r "echo base64_encode(random_bytes(32));"
    $secret_key_b64 = getenv('MEDVAULT_KEY');
    if ($secret_key_b64 === false) {
        error_log('MEDVAULT_KEY missing from environment');
        http_response_code(500);
        die(json_encode(["status" => "error", "message" => "Server misconfiguration."]));
    }
    $secret_key = base64_decode($secret_key_b64);

    // FIX F: AES-256-GCM AEAD. A fresh random 12-byte nonce is generated for
    // every call and must NEVER be reused with the same key.
    $iv  = random_bytes(12);
    $tag = '';

    $ciphertext = openssl_encrypt(
        $medical_payload,
        'aes-256-gcm',
        $secret_key,
        OPENSSL_RAW_DATA,
        $iv,
        $tag,
        '',   // no additional authenticated data
        16    // 16-byte (128-bit) authentication tag
    );

    if ($ciphertext === false) {
        http_response_code(500);
        die(json_encode(["status" => "error", "message" => "Encryption failed."]));
    }

    // Serialisation: iv || ciphertext || tag, base64-encoded as one blob so
    // the three components travel together and split back deterministically.
    $packed = base64_encode($iv . $ciphertext . $tag);

    echo json_encode(["status" => "vaulted", "data" => $packed]);
}

/**
 * Decrypts a packed (iv || ciphertext || tag) base64 blob produced above.
 *
 * @throws RuntimeException if the authentication tag fails verification
 *                           (payload tampered with or corrupted).
 */
function decryptVault(string $packedB64, string $secret_key): string
{
    $raw        = base64_decode($packedB64);
    $iv         = substr($raw, 0, 12);
    $tag        = substr($raw, -16);
    $ciphertext = substr($raw, 12, -16);

    $plaintext = openssl_decrypt(
        $ciphertext,
        'aes-256-gcm',
        $secret_key,
        OPENSSL_RAW_DATA,
        $iv,
        $tag
    );

    // Runtime-trap fix: openssl_decrypt() returns false (not an exception)
    // on tag mismatch. Explicitly convert this into a caught exception so a
    // tampered payload yields a controlled error, not an unhandled crash.
    if ($plaintext === false) {
        throw new RuntimeException(
            'Authentication tag verification failed: payload tampered or corrupted.'
        );
    }

    return $plaintext;
}
