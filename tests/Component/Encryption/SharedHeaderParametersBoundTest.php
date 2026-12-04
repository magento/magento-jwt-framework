<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Encryption;

use function array_fill;
use function array_fill_keys;
use function array_map;
use InvalidArgumentException;
use Jose\Component\Checker\HeaderCheckerManager;
use Jose\Component\Checker\TokenTypeSupport;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWT;
use Jose\Component\Core\Util\JsonConverter;
use Jose\Component\Encryption\JWE;
use Jose\Component\Encryption\JWELoader;
use Jose\Component\Encryption\Serializer\JSONFlattenedSerializer;
use Jose\Component\Encryption\Serializer\JSONGeneralSerializer;
use ParagonIE\ConstantTime\Base64UrlSafe;
use function random_bytes;
use function range;
use function sprintf;
use function str_repeat;
use Throwable;

/**
 * The shared headers of a JWE are checked and merged again for each recipient: their parameters count once per
 * recipient against the bound of the JSON decoder.
 *
 * @internal
 */
final class SharedHeaderParametersBoundTest extends EncryptionTest
{
    private const TOO_MANY_SHARED_PARAMETERS = 'The shared headers of the token hold too many parameters for its number of recipients.';

    /**
     * @dataProvider dataTokensBeyondTheBound
     * @test
     */
    public function aTokenWhoseRecipientsShareTooManyHeaderParametersIsRejected(int $protected, int $unprotected, int $recipients): void
    {
        $token = self::createToken($protected, $unprotected, $recipients);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(self::TOO_MANY_SHARED_PARAMETERS);

        (new JSONGeneralSerializer())->unserialize($token);
    }

    /**
     * @dataProvider dataTokensWithinTheBound
     * @test
     */
    public function aTokenWhoseRecipientsShareHeaderParametersWithinTheBoundIsAccepted(int $protected, int $unprotected, int $recipients): void
    {
        $token = self::createToken($protected, $unprotected, $recipients);

        $jwe = (new JSONGeneralSerializer())->unserialize($token);

        static::assertCount($protected, $jwe->getSharedProtectedHeader());
        static::assertCount($unprotected, $jwe->getSharedHeader());
        static::assertSame($recipients, $jwe->countRecipients());
    }

    /**
     * A flattened token has one recipient: its shared headers are only bound by the JSON decoder.
     * @test
     */
    public function aFlattenedTokenIsNotConcerned(): void
    {
        $general = JsonConverter::decode(self::createToken(2000, 2000, 1));
        $flattened = $general;
        unset($flattened['recipients']);
        $flattened['encrypted_key'] = $general['recipients'][0]['encrypted_key'];

        $jwe = (new JSONFlattenedSerializer())->unserialize(JsonConverter::encode($flattened));

        static::assertCount(2000, $jwe->getSharedProtectedHeader());
        static::assertCount(2000, $jwe->getSharedHeader());
        static::assertSame(1, $jwe->countRecipients());
    }

    /**
     * The token is rejected when it is unserialized: the loader reads the headers of none of its recipients.
     * @test
     */
    public function theLoaderProcessesNoRecipientOfATokenBeyondTheBound(): void
    {
        $tokenType = self::createCountingTokenType();
        $loader = $this->createLoader($tokenType);

        try {
            $loader->loadAndDecryptWithKey(self::createToken(400, 10, 10), self::createKey(), $recipient);
            static::fail('The token should have been rejected.');
        } catch (Throwable $e) {
            static::assertSame('Unable to load and decrypt the token.', $e->getMessage());
        }

        static::assertSame(0, $tokenType->calls);
    }

    /**
     * The same loader reads the headers of each recipient of a token within the bound.
     * @test
     */
    public function theLoaderProcessesEachRecipientOfATokenWithinTheBound(): void
    {
        $tokenType = self::createCountingTokenType();
        $loader = $this->createLoader($tokenType);

        try {
            $loader->loadAndDecryptWithKey(self::createToken(400, 9, 10), self::createKey(), $recipient);
            static::fail('No recipient of the token can be decrypted.');
        } catch (Throwable $e) {
            static::assertSame('Unable to load and decrypt the token.', $e->getMessage());
        }

        static::assertSame(10, $tokenType->calls);
    }

    /**
     * Ten shared parameters leave room for 409 recipients.
     * @test
     */
    public function aTokenWithManyRecipientsAndOrdinarySharedHeadersIsDecrypted(): void
    {
        $key = self::createKey();
        $builder = $this->getJWEBuilderFactory()
            ->create(['A128KW'], ['A128GCM'], ['DEF'])
            ->create()
            ->withPayload('{"foo":"bar"}')
            ->withSharedProtectedHeader([
                'alg' => 'A128KW',
                'enc' => 'A128GCM',
                'typ' => 'JWE',
                'cty' => 'json',
                'iss' => 'issuer',
                'aud' => 'audience',
            ])
            ->withSharedHeader([
                'x1' => 1,
                'x2' => 2,
                'x3' => 3,
                'x4' => 4,
            ]);
        for ($i = 0; $i < 408; ++$i) {
            $builder = $builder->addRecipient(self::createKey());
        }
        $token = (new JSONGeneralSerializer())->serialize($builder->addRecipient($key)->build());
        $loader = new JWELoader(
            $this->getJWESerializerManagerFactory()
                ->create(['jwe_json_general']),
            $this->getJWEDecrypterFactory()
                ->create(['A128KW'], ['A128GCM'], ['DEF']),
            null,
            409
        );

        $jwe = $loader->loadAndDecryptWithKey($token, $key, $recipient);

        static::assertSame(409, $jwe->countRecipients());
        static::assertSame(408, $recipient);
        static::assertSame('{"foo":"bar"}', $jwe->getPayload());
    }

    /**
     * @return iterable<string, array{int, int, int}>
     */
    public static function dataTokensBeyondTheBound(): iterable
    {
        yield 'protected header, 2 recipients' => [2049, 0, 2];
        yield 'unprotected header, 2 recipients' => [0, 2049, 2];
        yield 'both headers, 2 recipients' => [1024, 1025, 2];
        yield 'both headers, 10 recipients' => [400, 10, 10];
        yield 'both headers, 450 recipients' => [5, 5, 450];
        yield 'both headers, 1000 recipients' => [3, 2, 1000];
    }

    /**
     * @return iterable<string, array{int, int, int}>
     */
    public static function dataTokensWithinTheBound(): iterable
    {
        yield 'both headers, 1 recipient' => [2000, 2000, 1];
        yield 'protected header, 2 recipients' => [2048, 0, 2];
        yield 'unprotected header, 2 recipients' => [0, 2048, 2];
        yield 'both headers, 10 recipients' => [400, 9, 10];
        yield 'both headers, 409 recipients' => [5, 5, 409];
        yield 'both headers, 1000 recipients' => [2, 2, 1000];
        yield 'no shared header, 2000 recipients' => [0, 0, 2000];
    }

    /**
     * A JWE in the general JSON serialization, made without a key: it is only unserialized, or rejected before a key
     * is used.
     */
    private static function createToken(int $protected, int $unprotected, int $recipients): string
    {
        $parameters = static function (string $prefix, int $count): array {
            if (0 === $count) {
                return [];
            }

            return array_fill_keys(array_map(static function (int $i) use ($prefix): string {
                return sprintf('%s%d', $prefix, $i);
            }, range(1, $count)), 0);
        };
        $token = [
            'iv' => Base64UrlSafe::encodeUnpadded(str_repeat("\0", 12)),
            'ciphertext' => Base64UrlSafe::encodeUnpadded('anything'),
            'tag' => Base64UrlSafe::encodeUnpadded(str_repeat("\0", 16)),
            'recipients' => array_fill(0, $recipients, [
                'encrypted_key' => Base64UrlSafe::encodeUnpadded(str_repeat("\0", 24)),
            ]),
        ];
        if (0 !== $protected) {
            $token['protected'] = Base64UrlSafe::encodeUnpadded(JsonConverter::encode($parameters('p', $protected)));
        }
        if (0 !== $unprotected) {
            $token['unprotected'] = $parameters('u', $unprotected);
        }

        return JsonConverter::encode($token);
    }

    private function createLoader(TokenTypeSupport $tokenType): JWELoader
    {
        return new JWELoader(
            $this->getJWESerializerManagerFactory()
                ->create(['jwe_json_general']),
            $this->getJWEDecrypterFactory()
                ->create(['A128KW'], ['A128GCM'], ['DEF']),
            new HeaderCheckerManager([], [$tokenType])
        );
    }

    /**
     * @return TokenTypeSupport
     */
    private static function createCountingTokenType(): TokenTypeSupport
    {
        return new class() implements TokenTypeSupport {
            /**
             * @var int
             */
            public $calls = 0;

            public function supports(JWT $jwt): bool
            {
                return $jwt instanceof JWE;
            }

            public function retrieveTokenHeaders(JWT $jwt, int $index, array &$protectedHeader, array &$unprotectedHeader): void
            {
                ++$this->calls;
            }
        };
    }

    private static function createKey(): JWK
    {
        return new JWK([
            'kty' => 'oct',
            'k' => Base64UrlSafe::encodeUnpadded(random_bytes(16)),
        ]);
    }
}
