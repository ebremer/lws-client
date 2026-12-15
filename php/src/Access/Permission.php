<?php
// SPDX-License-Identifier: MIT
declare(strict_types=1);

namespace Ebremer\Lws\Access;

use Ebremer\Lws\Exception\ProtocolException;
use Ebremer\Lws\Internal\JsonAccess;
use Ebremer\Lws\Internal\Url;
use Ebremer\Lws\Json\Json;

/**
 * An ODRL permission of an access policy: the actions an assignee may take on its targets, under constraints. In an
 * access grant every permission names its assigner, the party granting the access.
 */
final class Permission
{
    /**
     * @param list<string> $actions `read`, `modify`, `create`, `delete` (see {@see \Ebremer\Lws\AccessAction})
     * @param string $assignee the agent requesting or receiving access (an absolute IRI, or {@see \Ebremer\Lws\Vocabulary::PUBLIC_AGENT})
     * @param list<AccessTarget> $targets what the permission applies to (at least one, when the document is built here)
     * @param list<Constraint> $constraints
     * @param ?string $assigner the party granting the access (required in a grant built here)
     * @throws \InvalidArgumentException without actions, or with an assignee or assigner that is not an absolute IRI
     */
    public function __construct(
        public readonly array $actions,
        public readonly string $assignee,
        public readonly array $targets = [],
        public readonly array $constraints = [],
        public readonly ?string $assigner = null,
    ) {
        if ($actions === []) {
            throw new \InvalidArgumentException('A permission needs at least one action');
        }
        if (!Url::hasScheme($assignee)) {
            throw new \InvalidArgumentException("The assignee must be an absolute IRI: $assignee");
        }
        if ($assigner !== null && !Url::hasScheme($assigner)) {
            throw new \InvalidArgumentException("The assigner must be an absolute IRI: $assigner");
        }
    }

    /** @return array<string, mixed> */
    public function toJson(): array
    {
        $o = ['action' => $this->actions];
        if ($this->assigner !== null) {
            $o['assigner'] = $this->assigner;
        }
        $o['assignee'] = $this->assignee;
        $targets = array_map(static fn (AccessTarget $t): string|array => $t->toJson(), $this->targets);
        if ($targets !== []) {
            $o['target'] = count($targets) === 1 ? $targets[0] : $targets;
        }
        if ($this->constraints !== []) {
            $o['constraint'] = array_map(static fn (Constraint $c): array => $c->toJson(), $this->constraints);
        }
        return $o;
    }

    /**
     * @throws ProtocolException when it is not a valid permission
     * @internal
     */
    public static function parse(mixed $json): self
    {
        $o = JsonAccess::object($json, 'The permission');
        $assignee = JsonAccess::str($o, 'assignee') ?? throw new ProtocolException('The permission has no assignee');
        $constraints = Json::isList($o['constraint'] ?? null) ? array_values(array_map(Constraint::parse(...), $o['constraint'])) : [];
        try {
            return new self(JsonAccess::strings($o, 'action'), $assignee, AccessTarget::parseAll($o['target'] ?? null), $constraints,
                JsonAccess::str($o, 'assigner'));
        } catch (\InvalidArgumentException $e) {
            throw new ProtocolException($e->getMessage(), 0, $e);
        }
    }
}
