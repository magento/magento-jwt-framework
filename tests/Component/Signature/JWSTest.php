<?php

declare(strict_types=1);

/*
 * The MIT License (MIT)
 *
 * Copyright (c) 2014-2020 Spomky-Labs
 *
 * This software may be modified and distributed under the terms
 * of the MIT license.  See the LICENSE file for details.
 */

namespace Jose\Tests\Component\Signature;

use ParagonIE\ConstantTime\Base64UrlSafe;
use InvalidArgumentException;
use Jose\Component\Signature\JWS;
use Jose\Component\Signature\Signature;
use LogicException;

/**
 * @group JWS
 * @group unit
 *
 * @internal
 */
class JWSTest extends SignatureTest
{
    /**
     * @test
     */
    public function jWS(): void
    {
        $claims = [
            'nbf' => time(),
            'iat' => time(),
            'exp' => time() + 3600,
            'iss' => 'Me',
            'aud' => 'You',
            'sub' => 'My friend',
        ];
        $header = ['alg' => 'none'];
        $jws = new JWS(json_encode($claims), json_encode($claims));
        $jws = $jws->addSignature('', $header, Base64UrlSafe::encodeUnpadded(json_encode($header)));

        static::assertEquals(json_encode($claims), $jws->getPayload());
        static::assertEquals(1, $jws->countSignatures());
        static::assertTrue($jws->getSignature(0)->hasProtectedHeaderParameter('alg'));
        static::assertEquals($header, $jws->getSignature(0)->getProtectedHeader());
        static::assertEquals('none', $jws->getSignature(0)->getProtectedHeaderParameter('alg'));
        static::assertEquals([], $jws->getSignature(0)->getHeader());
    }

    /**
     * @test
     */
    public function toCompactJSONFailed(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The signature does not exist.');

        $claims = [
            'nbf' => time(),
            'iat' => time(),
            'exp' => time() + 3600,
            'iss' => 'Me',
            'aud' => 'You',
            'sub' => 'My friend',
        ];
        $jws = new JWS(json_encode($claims), json_encode($claims));
        $this->getJWSSerializerManager()->serialize('jws_compact', $jws, 0);
    }

    /**
     * @test
     */
    public function toFlattenedJSONFailed(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The signature does not exist.');

        $claims = [
            'nbf' => time(),
            'iat' => time(),
            'exp' => time() + 3600,
            'iss' => 'Me',
            'aud' => 'You',
            'sub' => 'My friend',
        ];
        $jws = new JWS(json_encode($claims), json_encode($claims));
        $this->getJWSSerializerManager()->serialize('jws_json_flattened', $jws, 0);
    }

    /**
     * @test
     */
    public function toJSONFailed(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('No signature.');

        $claims = [
            'nbf' => time(),
            'iat' => time(),
            'exp' => time() + 3600,
            'iss' => 'Me',
            'aud' => 'You',
            'sub' => 'My friend',
        ];
        $jws = new JWS(json_encode($claims), json_encode($claims));
        $this->getJWSSerializerManager()->serialize('jws_json_general', $jws, 0);
    }

    /**
     * @test
     */
    public function signatureContainsUnprotectedHeader(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('The signature contains unprotected header parameters and cannot be converted into compact JSON');

        $claims = [
            'nbf' => time(),
            'iat' => time(),
            'exp' => time() + 3600,
            'iss' => 'Me',
            'aud' => 'You',
            'sub' => 'My friend',
        ];
        $header = ['alg' => 'none'];
        $jws = new JWS(json_encode($claims), json_encode($claims));
        $jws = $jws->addSignature('', $header, Base64UrlSafe::encodeUnpadded(json_encode($header)), ['foo' => 'bar']);

        $this->getJWSSerializerManager()->serialize('jws_compact', $jws, 0);
    }

    /**
     * @test
     */
    public function signatureDoesNotContainHeader(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The header "foo" does not exist');

        $claims = [
            'nbf' => time(),
            'iat' => time(),
            'exp' => time() + 3600,
            'iss' => 'Me',
            'aud' => 'You',
            'sub' => 'My friend',
        ];
        $header = ['alg' => 'none'];
        $jws = new JWS(json_encode($claims), json_encode($claims));
        $jws = $jws->addSignature('', $header, Base64UrlSafe::encodeUnpadded(json_encode($header)));
        $jws->getSignature(0)->getHeaderParameter('foo');
    }

    /**
     * @test
     */
    public function signatureDoesNotContainProtectedHeader(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The protected header "foo" does not exist');

        $claims = [
            'nbf' => time(),
            'iat' => time(),
            'exp' => time() + 3600,
            'iss' => 'Me',
            'aud' => 'You',
            'sub' => 'My friend',
        ];
        $header = ['alg' => 'none'];
        $jws = new JWS(json_encode($claims), json_encode($claims));
        $jws = $jws->addSignature('', $header, Base64UrlSafe::encodeUnpadded(json_encode($header)));
        $jws->getSignature(0)->getProtectedHeaderParameter('foo');
    }

    /**
     * @test
     */
    public function theSignaturesCanBeGivenToTheConstructor(): void
    {
        $first = new Signature('first', [
            'alg' => 'HS256',
        ], 'eyJhbGciOiJIUzI1NiJ9', []);
        $second = new Signature('second', [], null, [
            'alg' => 'none',
        ]);

        $jws = new JWS('payload', 'cGF5bG9hZA', false, [
            3 => $first,
            7 => $second,
        ]);

        static::assertSame(2, $jws->countSignatures());
        static::assertSame([$first, $second], $jws->getSignatures());
        static::assertSame($first, $jws->getSignature(0));
        static::assertSame($second, $jws->getSignature(1));
    }

    /**
     * @test
     */
    public function aSignatureAddedToATokenBuiltWithItsSignaturesLeavesThatTokenUnchanged(): void
    {
        $first = new Signature('first', [], null, [
            'alg' => 'none',
        ]);
        $jws = new JWS('payload', 'cGF5bG9hZA', false, [$first]);

        $withSecond = $jws->addSignature('second', [], null, [
            'alg' => 'none',
        ]);

        static::assertSame([$first], $jws->getSignatures());
        static::assertSame(2, $withSecond->countSignatures());
        static::assertSame($first, $withSecond->getSignature(0));
        static::assertSame('second', $withSecond->getSignature(1)->getSignature());
    }

    /**
     * @dataProvider invalidSignatureLists
     * @test
     */
    public function theSignaturesGivenToTheConstructorMustBeSignatureObjects($signatures): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The signatures must be a list of Signature objects.');

        new JWS('payload', 'cGF5bG9hZA', false, $signatures);
    }

    public static function invalidSignatureLists(): iterable
    {
        yield 'null' => [null];
        yield 'a string' => ['signature'];
        yield 'a list holding something else than a signature' => [
            [new Signature('first', [], null, [
                'alg' => 'none',
            ]), 'second'],
        ];
    }
}
