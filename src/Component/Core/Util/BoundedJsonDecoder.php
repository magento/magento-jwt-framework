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

use InvalidArgumentException;
use function preg_replace;
use function str_replace;
use function substr_count;

/**
 * Decodes the JSON documents of one token, which together may hold at most MAX_VALUES values. json_decode() only
 * limits the depth: a document of brackets decodes to a hundred times its size, and colliding member names make it
 * quadratic.
 *
 * @internal
 */
final class BoundedJsonDecoder
{
    public const MAX_VALUES = 4096;

    /**
     * @var int
     */
    private $remainingValues = self::MAX_VALUES;

    /**
     * @return mixed
     */
    public function decode(string $json)
    {
        $this->remainingValues -= self::countValues($json);
        if ($this->remainingValues < 0) {
            throw new InvalidArgumentException('Unsupported input.');
        }

        return JsonConverter::decode($json);
    }

    /**
     * Counts the brackets, braces and commas found outside the string literals.
     */
    private static function countValues(string $json): int
    {
        $structure = preg_replace('/"[^"]*+"/', '', str_replace(['\\\\', '\\"'], '', $json)) ?? $json;

        return substr_count($structure, '[') + substr_count($structure, '{') + substr_count($structure, ',');
    }
}
