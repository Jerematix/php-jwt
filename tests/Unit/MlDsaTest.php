<?php

namespace Firebase\JWT;

use DomainException;
use OpenSSLAsymmetricKey;
use PHPUnit\Framework\TestCase;
use UnexpectedValueException;

class MlDsaTest extends TestCase
{
    // PKCS#8 header of an ML-DSA private key that holds only the 32 byte seed
    private const SEED_HEADERS = [
        'ML-DSA-44' => '3034020100300b060960864801650304031104228020',
        'ML-DSA-65' => '3034020100300b060960864801650304031204228020',
        'ML-DSA-87' => '3034020100300b060960864801650304031304228020',
    ];

    private function requireMlDsa(): void
    {
        if (\PHP_VERSION_ID < 80400 || \OPENSSL_VERSION_NUMBER < 0x30500000) {
            $this->markTestSkipped('ML-DSA requires PHP 8.4+ and OpenSSL 3.5+');
        }
    }

    /**
     * @return array{0: OpenSSLAsymmetricKey, 1: array<string, string>} private key and public JWK
     */
    private static function createKeyPair(string $alg, string $kid = 'pq'): array
    {
        $der = hex2bin(self::SEED_HEADERS[$alg]) . random_bytes(32);
        $privateKey = openssl_pkey_get_private(
            "-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PRIVATE KEY-----\n"
        );
        $spki = base64_decode(preg_replace('/-----[A-Z ]+-----|\s/', '', openssl_pkey_get_details($privateKey)['key']));
        $jwk = ['kty' => 'AKP', 'alg' => $alg, 'kid' => $kid, 'pub' => JWT::urlsafeB64Encode(substr($spki, 22))];
        return [$privateKey, $jwk];
    }

    /**
     * @return array{jwk: array<string, string>, jwt: string, jwtSignedWithContext: string}
     */
    private static function vector(): array
    {
        return json_decode(file_get_contents(__DIR__ . '/data/ml-dsa-65-jws.json'), true);
    }

    public function provideAlgorithms(): array
    {
        return [['ML-DSA-44'], ['ML-DSA-65'], ['ML-DSA-87']];
    }

    /**
     * @dataProvider provideAlgorithms
     */
    public function testEncodeDecodeWithJwk(string $alg)
    {
        $this->requireMlDsa();
        [$privateKey, $jwk] = self::createKeyPair($alg);

        $msg = JWT::encode(['sub' => 'alice'], $privateKey, $alg, 'pq');
        $keys = JWK::parseKeySet(['keys' => [$jwk]]);

        $this->assertSame('alice', JWT::decode($msg, $keys)->sub);
    }

    public function testKnownAnswerVector()
    {
        $this->requireMlDsa();
        $vector = self::vector();

        $decoded = JWT::decode($vector['jwt'], JWK::parseKeySet(['keys' => [$vector['jwk']]]));

        $this->assertSame('alice', $decoded->sub);
    }

    public function testSignatureWithContextIsRejected()
    {
        $this->requireMlDsa();
        $vector = self::vector();

        $this->expectException(SignatureInvalidException::class);
        JWT::decode($vector['jwtSignedWithContext'], JWK::parseKeySet(['keys' => [$vector['jwk']]]));
    }

    public function testTamperedPayloadIsRejected()
    {
        $this->requireMlDsa();
        $vector = self::vector();
        [$header, , $signature] = explode('.', $vector['jwt']);
        $msg = $header . '.' . JWT::urlsafeB64Encode('{"sub":"mallory"}') . '.' . $signature;

        $this->expectException(SignatureInvalidException::class);
        JWT::decode($msg, JWK::parseKeySet(['keys' => [$vector['jwk']]]));
    }

    public function testOtherKeyIsRejected()
    {
        $this->requireMlDsa();
        $vector = self::vector();
        [, $otherJwk] = self::createKeyPair('ML-DSA-65', $vector['jwk']['kid']);

        $this->expectException(SignatureInvalidException::class);
        JWT::decode($vector['jwt'], JWK::parseKeySet(['keys' => [$otherJwk]]));
    }

    public function testKeyOfOtherParameterSetIsRejected()
    {
        $this->requireMlDsa();
        [$privateKey] = self::createKeyPair('ML-DSA-44');

        $this->expectException(DomainException::class);
        $this->expectExceptionMessage('Provided key is not an ML-DSA-65 key');
        JWT::encode(['sub' => 'alice'], $privateKey, 'ML-DSA-65');
    }

    public function testRsaKeyIsRejected()
    {
        $this->requireMlDsa();
        $vector = self::vector();
        $rsaPublicKey = file_get_contents(__DIR__ . '/data/rsa1-public.pub');

        $this->expectException(DomainException::class);
        $this->expectExceptionMessage('Provided key is not an ML-DSA-65 key');
        JWT::decode($vector['jwt'], new Key($rsaPublicKey, 'ML-DSA-65'));
    }

    public function testAkpKeyWithoutAlgIsRejected()
    {
        $jwk = self::vector()['jwk'];
        unset($jwk['alg']);

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('AKP keys must contain an "alg" parameter');
        JWK::parseKeySet(['keys' => [$jwk]], 'ML-DSA-65');
    }

    public function testAkpKeyOfUnknownAlgorithmIsIgnored()
    {
        $jwkSet = json_decode(file_get_contents(__DIR__ . '/data/rsa-jwkset.json'), true);
        $expected = array_keys(JWK::parseKeySet($jwkSet));
        $jwkSet['keys'][] = ['kty' => 'AKP', 'alg' => 'SLH-DSA-SHA2-128s', 'kid' => 'future', 'pub' => 'AAAA'];

        $this->assertSame($expected, array_keys(JWK::parseKeySet($jwkSet)));
    }

    public function testAkpPrivateKeyIsRejected()
    {
        $jwk = self::vector()['jwk'] + ['priv' => JWT::urlsafeB64Encode(str_repeat("\x01", 32))];

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Key data must be for a public key');
        JWK::parseKey($jwk);
    }

    public function testAkpPublicKeyOfWrongLengthIsRejected()
    {
        $jwk = ['kty' => 'AKP', 'alg' => 'ML-DSA-65', 'pub' => JWT::urlsafeB64Encode(str_repeat("\x01", 1312))];

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Invalid ML-DSA-65 public key length');
        JWK::parseKey($jwk);
    }
}
