<?php
// SPDX-License-Identifier: MIT
declare(strict_types=1);

namespace Ebremer\Lws\Model;

use Ebremer\Lws\Exception\ProtocolException;
use Ebremer\Lws\Internal\Dates;
use Ebremer\Lws\Internal\JsonAccess;
use Ebremer\Lws\Internal\Url;
use Ebremer\Lws\ResourceType;
use Ebremer\Lws\Vocabulary;

/** A member of a container listing (or a search result). */
final class ContainedResource implements \Stringable
{
    /** When {@see $modifiedRaw} is a date-time (an unparseable value is null here, not an error). */
    public readonly ?\DateTimeImmutable $modified;

    /** @var list<Representation> the representations the listing describes, in order (none for a container) */
    public readonly array $representations;

    /**
     * @param string $id the resource (absolute)
     * @param list<string> $types the `type` values as received
     * @param ?string $format the media type of the first representation (present for data resources)
     * @param ?int $size the size in bytes of the first representation
     * @param ?string $modifiedRaw the `modified` value as received
     * @param array<array-key, mixed> $raw the item object
     * @param ?list<Representation> $representations the representations (null: one of `format` and `size`, when
     *     there is a `format`); `format` and `size` should be the first one's
     */
    public function __construct(
        public readonly string $id,
        public readonly array $types = [],
        public readonly ?string $format = null,
        public readonly ?int $size = null,
        public readonly ?string $modifiedRaw = null,
        public readonly array $raw = [],
        ?array $representations = null,
    ) {
        $this->modified = Dates::parseRfc3339($modifiedRaw);
        $this->representations = $representations ?? ($format === null ? [] : [new Representation($format, $size)]);
    }

    /**
     * Parses an item object; its `id` is resolved against `base`.
     *
     * @throws ProtocolException without an `id`
     */
    public static function parse(mixed $json, ?string $base): self
    {
        $o = JsonAccess::object($json, 'A contained resource description');
        $idText = JsonAccess::str($o, 'id') ?? throw new ProtocolException('A contained resource description has no id');
        $id = Url::resolve($idText, $base) ?? throw new ProtocolException("Invalid contained resource id: $idText");
        $representations = Representation::listOf($o);
        $first = $representations[0] ?? null;
        return new self($id, JsonAccess::types($o), $first?->format, $first?->size, JsonAccess::str($o, 'modified'), $o,
            $representations);
    }

    public function isContainer(): bool
    {
        return $this->hasType(ResourceType::CONTAINER);
    }

    public function isDataResource(): bool
    {
        return $this->hasType(ResourceType::DATA_RESOURCE);
    }

    public function hasType(string $type): bool
    {
        return Vocabulary::hasType($this->types, $type);
    }

    public function __toString(): string
    {
        return $this->id;
    }
}
