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

namespace Jose\Component\Core\Util;

use function array_key_exists;
use function chr;
use function count;
use function extension_loaded;
use InvalidArgumentException;
use function is_string;
use Jose\Component\Core\JWK;
use function ltrim;
use const OPENSSL_NO_PADDING;
use function ord;
use ParagonIE\ConstantTime\Base64UrlSafe;
use RuntimeException;
use function sprintf;
use function str_pad;
use const STR_PAD_LEFT;
use function strlen;

/**
 * @internal
 */
class RSAKey
{
    /**
     * The limits of OpenSSL, in bytes: a modulus of 16384 bits at most, and a public exponent no longer than the
     * modulus and of 64 bits at most above 3072 bits. RSA-PSS and RSAES compute the public operation in PHP, at a cost
     * set by these lengths.
     */
    private const MAX_MODULUS_LENGTH = 2048;

    private const SMALL_MODULUS_LENGTH = 384;

    private const MAX_PUBLIC_EXPONENT_LENGTH = 8;

    /**
     * The members of a private key, as openssl_pkey_new() names them.
     */
    private const OPENSSL_MEMBERS = [
        'n' => 'n',
        'e' => 'e',
        'd' => 'd',
    ];

    /**
     * The CRT members, handed to OpenSSL only when all of them are present, as exponentiate() uses them.
     */
    private const OPENSSL_CRT_MEMBERS = [
        'p' => 'p',
        'q' => 'q',
        'dp' => 'dmp1',
        'dq' => 'dmq1',
        'qi' => 'iqmp',
    ];

    /**
     * @var null|string
     */
    private $sequence;

    /**
     * @var bool
     */
    private $private;

    /**
     * @var array
     */
    private $values;

    /**
     * @var null|BigInteger
     */
    private $modulus;

    /**
     * @var int
     */
    private $modulus_length;

    /**
     * @var null|BigInteger
     */
    private $public_exponent;

    /**
     * @var bool
     */
    private $private_big_integers_populated = false;

    /**
     * @var null|BigInteger
     */
    private $private_exponent;

    /**
     * @var BigInteger[]
     */
    private $primes = [];

    /**
     * @var BigInteger[]
     */
    private $exponents = [];

    /**
     * @var null|BigInteger
     */
    private $coefficient;

    private function __construct(JWK $data)
    {
        $this->values = $data->all();
        $modulusLength = $this->getMemberLength('n');
        if ($modulusLength > self::MAX_MODULUS_LENGTH) {
            throw new InvalidArgumentException('The key parameter "n" is too long.');
        }
        $limit = $modulusLength > self::SMALL_MODULUS_LENGTH ? self::MAX_PUBLIC_EXPONENT_LENGTH : $modulusLength;
        if ($this->getMemberLength('e') > $limit) {
            throw new InvalidArgumentException('The key parameter "e" is too long.');
        }
        $this->modulus_length = $modulusLength;
        $this->private = array_key_exists('d', $this->values);
    }

    /**
     * @return RSAKey
     */
    public static function createFromJWK(JWK $jwk): self
    {
        return new self($jwk);
    }

    public function getModulus(): BigInteger
    {
        if (null === $this->modulus) {
            $this->modulus = $this->convertBase64StringToBigInteger($this->values['n']);
        }

        return $this->modulus;
    }

    public function getModulusLength(): int
    {
        return $this->modulus_length;
    }

    public function getExponent(): BigInteger
    {
        $d = $this->getPrivateExponent();
        if (null !== $d) {
            return $d;
        }

        return $this->getPublicExponent();
    }

    public function getPublicExponent(): BigInteger
    {
        if (null === $this->public_exponent) {
            $this->public_exponent = $this->convertBase64StringToBigInteger($this->values['e']);
        }

        return $this->public_exponent;
    }

    public function getPrivateExponent(): ?BigInteger
    {
        $this->populatePrivateBigIntegers();

        return $this->private_exponent;
    }

    /**
     * @return BigInteger[]
     */
    public function getPrimes(): array
    {
        $this->populatePrivateBigIntegers();

        return $this->primes;
    }

    /**
     * @return BigInteger[]
     */
    public function getExponents(): array
    {
        $this->populatePrivateBigIntegers();

        return $this->exponents;
    }

    public function getCoefficient(): ?BigInteger
    {
        $this->populatePrivateBigIntegers();

        return $this->coefficient;
    }

    public function isPublic(): bool
    {
        return !array_key_exists('d', $this->values);
    }

    /**
     * @param RSAKey $private
     *
     * @return RSAKey
     */
    public static function toPublic(self $private): self
    {
        $data = $private->toArray();
        $keys = ['p', 'd', 'q', 'dp', 'dq', 'qi'];
        foreach ($keys as $key) {
            if (array_key_exists($key, $data)) {
                unset($data[$key]);
            }
        }

        return new self(new JWK($data));
    }

    public function toArray(): array
    {
        return $this->values;
    }

    public function toPEM(): string
    {
        if (null === $this->sequence) {
            $this->sequence = array_key_exists('d', $this->values) ? $this->getPrivateKeyDER() : $this->getPublicKeyDER();
        }
        $result = '-----BEGIN '.($this->private ? 'RSA PRIVATE' : 'PUBLIC').' KEY-----'.PHP_EOL;
        $result .= chunk_split(base64_encode($this->sequence), 64, PHP_EOL);
        $result .= '-----END '.($this->private ? 'RSA PRIVATE' : 'PUBLIC').' KEY-----'.PHP_EOL;

        return $result;
    }

    /**
     * Computes input^e mod n (RSAEP, RSAVP1) on big-endian strings as long as the modulus. OpenSSL computes it when the
     * extension is loaded, so that the cost does not depend on the big integer calculator.
     *
     * @param RSAKey $key
     *
     * @throws RuntimeException if the input is not a representative or if OpenSSL refuses the key
     */
    public static function applyPublicKey(self $key, string $input): string
    {
        $public = self::toPublic($key);
        if (strlen($input) !== $public->getModulusLength()) {
            throw new RuntimeException('The input must be as long as the modulus.');
        }
        if (!extension_loaded('openssl')) {
            $output = self::exponentiate($public, BigInteger::createFromBinaryString($input))->toBytes();

            return str_pad($output, $public->getModulusLength(), "\0", STR_PAD_LEFT);
        }
        $output = '';
        if (!openssl_public_encrypt($input, $output, $public->toPEM(), OPENSSL_NO_PADDING) || !is_string($output)) {
            throw new RuntimeException('Unable to apply the public key.');
        }

        return $output;
    }

    /**
     * Computes input^d mod n (RSADP, RSASP1) on big-endian strings as long as the modulus. OpenSSL computes it, blinded,
     * when the extension is loaded, so that the cost does not depend on the big integer calculator: without GMP, the
     * private key operation took minutes in pure PHP, for every token the sender of which chooses the input. The key is
     * handed to OpenSSL by its members, so a key without its CRT members is accepted as before.
     *
     * @param RSAKey $key
     *
     * @throws RuntimeException if the input is not a representative or if OpenSSL refuses the key
     */
    public static function applyPrivateKey(self $key, string $input): string
    {
        if (strlen($input) !== $key->getModulusLength()) {
            throw new RuntimeException('The input must be as long as the modulus.');
        }
        if (!extension_loaded('openssl')) {
            $output = self::exponentiate($key, BigInteger::createFromBinaryString($input))->toBytes();

            return str_pad($output, $key->getModulusLength(), "\0", STR_PAD_LEFT);
        }
        $privateKey = openssl_pkey_new([
            'rsa' => $key->toOpenSSLMembers(),
        ]);
        $output = '';
        if (false === $privateKey || !openssl_private_decrypt($input, $output, $privateKey, OPENSSL_NO_PADDING) || !is_string($output)) {
            throw new RuntimeException('Unable to apply the private key.');
        }

        return $output;
    }

    /**
     * Exponentiate with or without Chinese Remainder Theorem.
     * Operation with primes 'p' and 'q' is appox. 2x faster.
     *
     * The input must lie between 0 and n - 1, as RFC 8017 requires of the representatives given to RSAEP, RSADP,
     * RSASP1 and RSAVP1 (sections 5.1 and 5.2). The modulus itself is rejected: it is congruent to 0.
     *
     * Private key operations are blinded. The private key is applied to c * r^e mod n, where r is a fresh random
     * number coprime to n, and the result is multiplied by r^-1 mod n. The integers handled by the exponentiation and
     * by the CRT recombination are thus unrelated to c, which the sender of a token chooses, and so is the time they
     * take. Without it, the time needed to reject a token tells on which side of the prime q its plaintext lies.
     *
     * @param RSAKey $key
     *
     * @throws RuntimeException if the exponentiation cannot be achieved
     */
    public static function exponentiate(self $key, BigInteger $c): BigInteger
    {
        if ($c->compare(BigInteger::createFromDecimal(0)) < 0 || $c->compare($key->getModulus()) >= 0) {
            throw new RuntimeException();
        }
        if ($key->isPublic()) {
            return $c->modPow($key->getExponent(), $key->getModulus());
        }

        $n = $key->getModulus();
        $r = self::blindingFactor($n);
        $blinded = $c->multiply($r->modPow($key->getPublicExponent(), $n))->mod($n);

        return self::exponentiateWithPrivateKey($key, $blinded)->multiply($r->modInverse($n))->mod($n);
    }

    /**
     * Draws the blinding factor: a uniformly random number in [1, n - 1] that is coprime to n.
     */
    private static function blindingFactor(BigInteger $n): BigInteger
    {
        $one = BigInteger::createFromDecimal(1);
        do {
            $r = BigInteger::random($n->subtract($one));
        } while (!$r->gcd($n)->equals($one));

        return $r;
    }

    private static function exponentiateWithPrivateKey(self $key, BigInteger $c): BigInteger
    {
        if (null === $key->getCoefficient() || 0 === count($key->getPrimes()) || 0 === count($key->getExponents())) {
            return $c->modPow($key->getExponent(), $key->getModulus());
        }

        $p = $key->getPrimes()[0];
        $q = $key->getPrimes()[1];
        $dP = $key->getExponents()[0];
        $dQ = $key->getExponents()[1];
        $qInv = $key->getCoefficient();

        $m1 = $c->modPow($dP, $p);
        $m2 = $c->modPow($dQ, $q);
        $h = $qInv->multiply($m1->subtract($m2)->add($p))->mod($p);

        return $m2->add($h->multiply($q));
    }

    private function populatePrivateBigIntegers(): void
    {
        if ($this->private_big_integers_populated || $this->isPublic()) {
            return;
        }
        $this->private_exponent = $this->convertBase64StringToBigInteger($this->values['d']);

        if (array_key_exists('p', $this->values) && array_key_exists('q', $this->values)) {
            $this->primes = [
                $this->convertBase64StringToBigInteger($this->values['p']),
                $this->convertBase64StringToBigInteger($this->values['q']),
            ];
            if (array_key_exists('dp', $this->values) && array_key_exists('dq', $this->values) && array_key_exists('qi', $this->values)) {
                $this->exponents = [
                    $this->convertBase64StringToBigInteger($this->values['dp']),
                    $this->convertBase64StringToBigInteger($this->values['dq']),
                ];
                $this->coefficient = $this->convertBase64StringToBigInteger($this->values['qi']);
            }
        }
        $this->private_big_integers_populated = true;
    }

    /**
     * @return array<string, string>
     */
    private function toOpenSSLMembers(): array
    {
        $members = $this->decodeMembers(self::OPENSSL_MEMBERS);
        $crtMembers = $this->decodeMembers(self::OPENSSL_CRT_MEMBERS);
        if (count($crtMembers) === count(self::OPENSSL_CRT_MEMBERS)) {
            $members += $crtMembers;
        }

        return $members;
    }

    /**
     * @param array<string, string> $names
     *
     * @return array<string, string>
     */
    private function decodeMembers(array $names): array
    {
        $members = [];
        foreach ($names as $member => $name) {
            $value = $this->values[$member] ?? null;
            if (is_string($value)) {
                $members[$name] = Base64UrlSafe::decode($value);
            }
        }

        return $members;
    }

    private function getMemberLength(string $member): int
    {
        $value = Base64UrlSafe::decode($this->values[$member]);
        if ('' === $value) {
            throw new InvalidArgumentException(sprintf('The key parameter "%s" is invalid.', $member));
        }

        return strlen(ltrim($value, "\0"));
    }

    private function convertBase64StringToBigInteger(string $value): BigInteger
    {
        return BigInteger::createFromBinaryString(Base64UrlSafe::decode($value));
    }

    private function getPublicKeyDER(): string
    {
        return self::derSequence(
            self::rsaEncryptionAlgorithmIdentifier()
            .self::derElement("\x03", "\0".self::derSequence(
                $this->fromBase64ToInteger($this->values['n'])
                .$this->fromBase64ToInteger($this->values['e'])
            ))
        );
    }

    private function getPrivateKeyDER(): string
    {
        $zero = "\x02\x01\x00";

        return self::derSequence(
            $zero
            .self::rsaEncryptionAlgorithmIdentifier()
            .self::derElement("\x04", self::derSequence(
                $zero
                .$this->fromBase64ToInteger($this->values['n'])
                .$this->fromBase64ToInteger($this->values['e'])
                .$this->fromBase64ToInteger($this->values['d'])
                .$this->fromBase64ToInteger($this->values['p'])
                .$this->fromBase64ToInteger($this->values['q'])
                .(array_key_exists('dp', $this->values) ? $this->fromBase64ToInteger($this->values['dp']) : $zero)
                .(array_key_exists('dq', $this->values) ? $this->fromBase64ToInteger($this->values['dq']) : $zero)
                .(array_key_exists('qi', $this->values) ? $this->fromBase64ToInteger($this->values['qi']) : $zero)
            ))
        );
    }

    /**
     * The rsaEncryption object identifier (1.2.840.113549.1.1.1) with NULL parameters.
     */
    private static function rsaEncryptionAlgorithmIdentifier(): string
    {
        return self::derSequence("\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01\x05\x00");
    }

    private static function derSequence(string $content): string
    {
        return self::derElement("\x30", $content);
    }

    private static function derElement(string $tag, string $content): string
    {
        $length = strlen($content);
        if ($length < 0x80) {
            return $tag.chr($length).$content;
        }
        $bytes = '';
        for (; $length > 0; $length >>= 8) {
            $bytes = chr($length & 0xFF).$bytes;
        }

        return $tag.chr(0x80 | strlen($bytes)).$bytes.$content;
    }

    /**
     * Writes the DER integer from the bytes of the member, without converting it into a big integer.
     */
    private function fromBase64ToInteger(string $value): string
    {
        $value = Base64UrlSafe::decode($value);
        if ('' === $value) {
            throw new InvalidArgumentException('Unable to get the private key');
        }
        $value = ltrim($value, "\0");
        if ('' === $value || ord($value[0]) > 0x7F) {
            $value = "\0".$value;
        }

        return self::derElement("\x02", $value);
    }
}
