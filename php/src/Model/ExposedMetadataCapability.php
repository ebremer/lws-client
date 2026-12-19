<?php
// SPDX-License-Identifier: MIT
declare(strict_types=1);

namespace Ebremer\Lws\Model;

use Ebremer\Lws\Json\Json;

/**
 * The `ExposedMetadata` capability of a storage description (lws10-core "Storage Capabilities", #323): the storage's
 * container listings carry, for each member, the values of these properties in the member's description resource
 * (see {@see ContainedResource::$properties}).
 */
final class ExposedMetadataCapability
{
    /**
     * @param list<string> $properties the exposed properties' IRIs, as the description has them
     * @param array<array-key, mixed> $raw the capability object
     * @param list<string> $conformsTo the URIs of the specifications it follows: its own, or the `StorageRoot` service's
     *     when it names none
     */
    public function __construct(
        public readonly array $properties = [],
        public readonly array $raw = [],
        public readonly array $conformsTo = [],
    ) {
    }

    /**
     * The exposed metadata capability a capability describes. `properties` is a set of IRIs: a single string counts
     * as a list of one, a node object with a string `@id` (or `id`) as that string, and any other entry is skipped;
     * the list is empty when the member is absent.
     *
     * @param ?list<string> $conformsTo the specifications it follows; the capability's own when null
     */
    public static function of(Capability $capability, ?array $conformsTo = null): self
    {
        $raw = $capability->raw;
        $value = $raw['properties'] ?? null;
        $entries = is_array($value) && array_is_list($value) ? $value : ($value === null ? [] : [$value]);
        $properties = [];
        foreach ($entries as $entry) {
            $iri = self::iriOf($entry);
            if ($iri !== null) {
                $properties[] = $iri;
            }
        }
        return new self($properties, $raw, $conformsTo ?? $capability->conformsTo());
    }

    /** Whether listings may carry the property `$iri` (compared exactly). */
    public function exposes(string $iri): bool
    {
        return in_array($iri, $this->properties, true);
    }

    private static function iriOf(mixed $entry): ?string
    {
        if (is_string($entry)) {
            return $entry;
        }
        $members = Json::members($entry);
        if ($members === null) {
            return null;
        }
        $id = $members['@id'] ?? $members['id'] ?? null;
        return is_string($id) ? $id : null;
    }
}
