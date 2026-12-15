<?php
// SPDX-License-Identifier: MIT
declare(strict_types=1);

namespace Ebremer\Lws\Access;

use Ebremer\Lws\Exception\ProtocolException;
use Ebremer\Lws\Internal\JsonAccess;
use Ebremer\Lws\Json\Json;
use Ebremer\Lws\ResourceType;
use Ebremer\Lws\Vocabulary;

/**
 * An access policy of the LWS ODRL Access Profile (lws10-odrl-profile, an ODRL profile since 15 December 2026): an
 * ODRL `Request` in an access request, an `Agreement` in a grant, made of permissions.
 *
 * A policy of the drafts before (`type` `AccessPolicy`, with its own `action`, `assignee`, `target` and `constraint`)
 * is read as a policy of one permission, whose targets are its `target.value` URIs (single resources) and whose
 * profile is null; written again, it takes the new shape.
 *
 * ```php
 * new AccessPolicy([new Permission(['read'], $me, [AccessTarget::collection($folder)], [Constraint::purpose($why)])]);
 * ```
 */
final class AccessPolicy
{
    /**
     * @param list<Permission> $permissions at least one
     * @param ?string $uid the policy's identifier
     * @param ?string $profile the ODRL profile ({@see Vocabulary::ODRL_PROFILE}; null for a policy of the earlier drafts)
     * @param list<string> $types the policy types (empty: `Request` or `Agreement`, after the document)
     * @throws \InvalidArgumentException without permissions
     */
    public function __construct(
        public readonly array $permissions,
        public readonly ?string $uid = null,
        public readonly ?string $profile = Vocabulary::ODRL_PROFILE,
        public readonly array $types = [],
    ) {
        if ($permissions === []) {
            throw new \InvalidArgumentException('An access policy needs at least one permission');
        }
    }

    /**
     * The policy as written in a document of the given type: typed `Request` (in a request) or `Agreement` (in a
     * grant), the `AccessPolicy` type of the earlier drafts left out, with the profile.
     *
     * @return array<string, mixed>
     */
    public function toJson(string $documentType = ResourceType::ACCESS_REQUEST): array
    {
        $type = $documentType === ResourceType::ACCESS_GRANT ? ResourceType::AGREEMENT : ResourceType::REQUEST;
        $types = array_values(array_filter($this->types, static fn (string $t): bool => !Vocabulary::typeMatches($t, ResourceType::ACCESS_POLICY)));
        if (!in_array($type, $types, true)) {
            array_unshift($types, $type);
        }
        $o = ['type' => $types];
        if ($this->uid !== null) {
            $o['uid'] = $this->uid;
        }
        $o['profile'] = $this->profile ?? Vocabulary::ODRL_PROFILE;
        $o['permission'] = array_map(static fn (Permission $p): array => $p->toJson(), $this->permissions);
        return $o;
    }

    /**
     * @throws ProtocolException when it is not a valid policy
     * @internal
     */
    public static function parse(mixed $json): self
    {
        $o = JsonAccess::object($json, 'The access policy');
        $types = JsonAccess::types($o);
        try {
            if (array_key_exists('permission', $o)) {
                $permissions = array_map(Permission::parse(...), JsonAccess::objects($o, 'permission'));
                return new self(array_values($permissions), JsonAccess::str($o, 'uid'), JsonAccess::str($o, 'profile'), $types);
            }
            // The drafts before 15 December 2026: one policy with its own action, assignee, target and constraint.
            $assignee = JsonAccess::str($o, 'assignee') ?? throw new ProtocolException('The access policy has no assignee');
            $constraints = Json::isList($o['constraint'] ?? null) ? array_values(array_map(Constraint::parse(...), $o['constraint'])) : [];
            $target = Json::members($o['target'] ?? null);
            $targets = [];
            foreach ($target === null ? [] : JsonAccess::strings($target, 'value') as $uri) {
                $targets[] = AccessTarget::resource($uri);
            }
            return new self([new Permission(JsonAccess::strings($o, 'action'), $assignee, $targets, $constraints)], null, null, $types);
        } catch (\InvalidArgumentException $e) {
            throw new ProtocolException($e->getMessage(), 0, $e);
        }
    }
}
