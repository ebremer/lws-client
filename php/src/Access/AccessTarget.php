<?php
// SPDX-License-Identifier: MIT
declare(strict_types=1);

namespace Ebremer\Lws\Access;

use Ebremer\Lws\Internal\JsonAccess;
use Ebremer\Lws\Internal\Url;
use Ebremer\Lws\Json\Json;
use Ebremer\Lws\ResourceType;
use Ebremer\Lws\Vocabulary;

/**
 * What a permission applies to (the LWS ODRL Access Profile): one Storage Resource, written as its URI (a container
 * as a single resource does not cover its members), or the asset collection of a container, written
 * `{"type": "AssetCollection", "source": …, "refinement": […]}`: the container and everything in it that satisfies
 * every refinement.
 *
 * ```php
 * AccessTarget::resource('https://storage.example/root/notes/note1');
 * AccessTarget::collection('https://storage.example/root/photos/', Constraint::formatAnyOf('image/jpeg', 'image/png'));
 * ```
 */
final class AccessTarget
{
    /**
     * @param ?string $resource the single Storage Resource (absolute), or null for an asset collection
     * @param ?string $source the container of an asset collection (absolute), or null for a single resource
     * @param list<Constraint> $refinements the refinements of an asset collection
     * @throws \InvalidArgumentException unless exactly one of `resource` and `source` is an absolute IRI
     */
    public function __construct(
        public readonly ?string $resource = null,
        public readonly ?string $source = null,
        public readonly array $refinements = [],
    ) {
        if (($resource === null) === ($source === null)) {
            throw new \InvalidArgumentException('An access target is either a resource or the source container of an asset collection');
        }
        $uri = $resource ?? (string) $source;
        if (!Url::hasScheme($uri)) {
            throw new \InvalidArgumentException("An access target must be an absolute IRI: $uri");
        }
        if ($resource !== null && $refinements !== []) {
            throw new \InvalidArgumentException('Only an asset collection has refinements');
        }
    }

    /** A single Storage Resource. */
    public static function resource(string $uri): self
    {
        return new self(resource: $uri);
    }

    /** The asset collection of a container: the container and everything in it that satisfies every refinement. */
    public static function collection(string $container, Constraint ...$refinements): self
    {
        return new self(source: $container, refinements: array_values($refinements));
    }

    /** Whether this is an asset collection. */
    public function isCollection(): bool
    {
        return $this->source !== null;
    }

    /** @return string|array<string, mixed> the URI of a resource, or the object of an asset collection */
    public function toJson(): string|array
    {
        if ($this->source === null) {
            return (string) $this->resource;
        }
        $o = ['type' => ResourceType::ASSET_COLLECTION, 'source' => $this->source];
        if ($this->refinements !== []) {
            $o['refinement'] = array_map(static fn (Constraint $c): array => $c->toJson(), $this->refinements);
        }
        return $o;
    }

    /**
     * The targets of a permission's `target`: a URI or an object, or a list of them (entries that are neither are
     * skipped).
     *
     * @return list<self>
     * @internal
     */
    public static function parseAll(mixed $value): array
    {
        $items = Json::isList($value) ? $value : ($value === null ? [] : [$value]);
        $out = [];
        foreach ($items as $item) {
            try {
                if (is_string($item)) {
                    $out[] = self::resource($item);
                    continue;
                }
                $o = Json::members($item);
                $source = $o === null ? null : JsonAccess::str($o, 'source');
                if ($o === null || $source === null || !self::isAssetCollection(JsonAccess::types($o))) {
                    continue;
                }
                $refinements = Json::isList($o['refinement'] ?? null) ? array_values(array_map(Constraint::parse(...), $o['refinement'])) : [];
                $out[] = self::collection($source, ...$refinements);
            } catch (\InvalidArgumentException) {
                continue;
            }
        }
        return $out;
    }

    /** @param list<string> $types */
    private static function isAssetCollection(array $types): bool
    {
        foreach ($types as $t) {
            if ($t === ResourceType::ASSET_COLLECTION || $t === 'odrl:' . ResourceType::ASSET_COLLECTION
                || $t === Vocabulary::ODRL_NS . ResourceType::ASSET_COLLECTION) {
                return true;
            }
        }
        return false;
    }
}
