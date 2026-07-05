<?php
// tests/CryptoVaultTest.php
// Run with: ./vendor/bin/phpunit tests/CryptoVaultTest.php
declare(strict_types=1);

use PHPUnit\Framework\TestCase;

final class CryptoVaultTest extends TestCase
{
    private string $key;

    protected function setUp(): void
    {
        // Isolated random key per test run — never the real MEDVAULT_KEY.
        $this->key = random_bytes(32);
    }

    public function testEncryptDecryptRoundTripPreservesPlaintext(): void
    {
        $plaintext = 'DIAGNOSIS: Stage-2 Carcinoma.';
        $iv  = random_bytes(12);
        $tag = '';

        $ciphertext = openssl_encrypt(
            $plaintext, 'aes-256-gcm', $this->key,
            OPENSSL_RAW_DATA, $iv, $tag, '', 16
        );

        $decrypted = openssl_decrypt(
            $ciphertext, 'aes-256-gcm', $this->key,
            OPENSSL_RAW_DATA, $iv, $tag
        );

        $this->assertSame($plaintext, $decrypted);
    }

    public function testTamperedCiphertextFailsAeadVerification(): void
    {
        $plaintext = 'DIAGNOSIS: Acute Type-2 Diabetes.';
        $iv  = random_bytes(12);
        $tag = '';

        $ciphertext = openssl_encrypt(
            $plaintext, 'aes-256-gcm', $this->key,
            OPENSSL_RAW_DATA, $iv, $tag, '', 16
        );

        $tampered = $ciphertext;
        $tampered[0] = chr(ord($tampered[0]) ^ 0xFF); // flip a bit

        $result = openssl_decrypt(
            $tampered, 'aes-256-gcm', $this->key,
            OPENSSL_RAW_DATA, $iv, $tag
        );

        $this->assertFalse(
            $result,
            'Tampered ciphertext must fail tag verification, not silently decrypt.'
        );
    }

    public function testCredentialHashIntegrityMatches(): void
    {
        $plainKey = 'testkey123';
        $hash = password_hash($plainKey, PASSWORD_ARGON2ID);

        $this->assertTrue(password_verify($plainKey, $hash));
        $this->assertFalse(password_verify('wrong-guess', $hash));
    }
}
