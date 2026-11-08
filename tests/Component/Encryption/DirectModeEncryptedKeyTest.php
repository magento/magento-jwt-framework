<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Encryption;

use Exception;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\Core\Util\JsonConverter;
use ParagonIE\ConstantTime\Base64UrlSafe;

/**
 * The EC key is the one of RFC 7518 appendix C: Bob is the recipient.
 *
 * ECDH-SS, which the upstream test also covers, does not exist in this branch.
 *
 * @internal
 */
final class DirectModeEncryptedKeyTest extends EncryptionTest
{
    private const PAYLOAD = '{"sub":"alice","adm":0}';

    private const FILLING = 'chosen by the token holder';

    private const SHARED_KEY = [
        'kty' => 'oct',
        'k' => 'ZgkktPE6jYsYXALmI9YQf-bTr7PN-yCDJEErHYHTmTE',
    ];

    private const RECIPIENT_KEY = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => 'weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ',
        'y' => 'e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck',
        'd' => 'VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw',
    ];

    /**
     * @dataProvider dataDirectModes
     * @test
     */
    public function aTokenWithAFilledEncryptedKeyIsRejected(string $alg, string $format): void
    {
        $token = $this->issue($alg, $format);

        static::assertSame(self::PAYLOAD, $this->decrypt($alg, $token));
        static::assertNull($this->decrypt($alg, self::withEncryptedKey($token, $format, self::FILLING)));
        static::assertNull($this->decrypt($alg, self::withEncryptedKey($token, $format, "\0")));
    }

    /**
     * @dataProvider dataDirectModesInJson
     * @test
     */
    public function anEncryptedKeyMemberThatDecodesToNothingIsAccepted(string $alg, string $format): void
    {
        $token = self::withEncryptedKey($this->issue($alg, $format), $format, '');

        static::assertSame(self::PAYLOAD, $this->decrypt($alg, $token));
    }

    /**
     * @test
     */
    public function theLoaderRejectsATokenWithAFilledEncryptedKey(): void
    {
        $token = self::withEncryptedKey($this->issue('dir', 'jwe_compact'), 'jwe_compact', self::FILLING);
        $loader = $this->getJWELoaderFactory()
            ->create(['jwe_compact'], ['dir'], ['A256GCM'], ['DEF']);

        $this->expectException(Exception::class);
        $this->expectExceptionMessage('Unable to load and decrypt the token.');

        $loader->loadAndDecryptWithKey($token, new JWK(self::SHARED_KEY), $recipient);
    }

    public function dataDirectModes(): iterable
    {
        foreach (['dir', 'ECDH-ES'] as $alg) {
            foreach (['jwe_compact', 'jwe_json_flattened', 'jwe_json_general'] as $format) {
                yield $alg.', '.$format => [$alg, $format];
            }
        }
    }

    public function dataDirectModesInJson(): iterable
    {
        foreach ($this->dataDirectModes() as $name => list($alg, $format)) {
            if ('jwe_compact' !== $format) {
                yield $name => [$alg, $format];
            }
        }
    }

    private function issue(string $alg, string $format): string
    {
        $jwe = $this->getJWEBuilderFactory()
            ->create([$alg], ['A256GCM'], ['DEF'])
            ->create()
            ->withPayload(self::PAYLOAD)
            ->withSharedProtectedHeader([
                'alg' => $alg,
                'enc' => 'A256GCM',
            ])
            ->addRecipient('dir' === $alg ? new JWK(self::SHARED_KEY) : (new JWK(self::RECIPIENT_KEY))->toPublic())
            ->build()
        ;

        return $this->getJWESerializerManager()->serialize($format, $jwe, 0);
    }

    private static function withEncryptedKey(string $token, string $format, string $encryptedKey): string
    {
        $encoded = Base64UrlSafe::encodeUnpadded($encryptedKey);
        if ('jwe_compact' === $format) {
            $parts = explode('.', $token);
            $parts[1] = $encoded;

            return implode('.', $parts);
        }
        $data = JsonConverter::decode($token);
        if ('jwe_json_general' === $format) {
            $data['recipients'][0]['encrypted_key'] = $encoded;
        } else {
            $data['encrypted_key'] = $encoded;
        }

        return JsonConverter::encode($data);
    }

    private function decrypt(string $alg, string $token): ?string
    {
        $jwe = $this->getJWESerializerManager()->unserialize($token);
        $key = 'dir' === $alg ? new JWK(self::SHARED_KEY) : new JWK(self::RECIPIENT_KEY);
        $decrypted = $this->getJWEDecrypterFactory()
            ->create([$alg], ['A256GCM'], ['DEF'])
            ->decryptUsingKeySet($jwe, new JWKSet([$key]), 0)
        ;

        return $decrypted ? $jwe->getPayload() : null;
    }
}
