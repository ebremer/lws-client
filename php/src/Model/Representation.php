<?php
// SPDX-License-Identifier: MIT
declare(strict_types=1);

namespace Ebremer\Lws\Model;

use Ebremer\Lws\Internal\JsonAccess;

/** A representation of a data resource, as a container listing describes it (lws10-core, #277). */
final class Representation implements \Stringable
{
    /**
     * @param string $format the media type
     * @param ?int $size the size in bytes, when given as a non-negative integer
     * @param array<array-key, mixed> $raw the representation object (the item itself for a member of the earlier drafts)
     */
    public function __construct(
        public readonly string $format,
        public readonly ?int $size = null,
        public readonly array $raw = [],
    ) {
    }

    /**
     * The representations of a listed item, in order: its `representations` (a single object counts as a list of
     * one; an entry that is not an object or has no string `format` is skipped), else one of the item's own `format`
     * (the drafts before 23 November 2026), else none.
     *
     * @param array<array-key, mixed> $item the item object
     * @return list<self>
     */
    public static function listOf(array $item): array
    {
        if (($item['representations'] ?? null) === null) {
            $format = JsonAccess::str($item, 'format');
            return $format === null ? [] : [new self($format, self::size($item), $item)];
        }
        $out = [];
        foreach (JsonAccess::objects($item, 'representations') as $o) {
            $format = JsonAccess::str($o, 'format');
            if ($format !== null) {
                $out[] = new self($format, self::size($o), $o);
            }
        }
        return $out;
    }

    /** @param array<array-key, mixed> $o */
    private static function size(array $o): ?int
    {
        $size = JsonAccess::int($o, 'size');
        return $size !== null && $size >= 0 ? $size : null;
    }

    public function __toString(): string
    {
        return $this->format;
    }
}
