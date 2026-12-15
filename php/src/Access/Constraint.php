<?php
// SPDX-License-Identifier: MIT
declare(strict_types=1);

namespace Ebremer\Lws\Access;

use Ebremer\Lws\ConstraintOperand;
use Ebremer\Lws\ConstraintOperator;
use Ebremer\Lws\Exception\ProtocolException;
use Ebremer\Lws\Internal\Dates;
use Ebremer\Lws\Internal\JsonAccess;
use Ebremer\Lws\Json\Json;
use Ebremer\Lws\Vocabulary;

/**
 * A constraint of a permission (the ODRL constraint model), or a refinement of an asset collection, which has the
 * same shape: `{leftOperand, operator, rightOperand}`. A `rightOperand` that is a URI is a node object `{"id": …}`, a
 * plain string an `xsd:string`, and other values value objects `{"@value": …, "type": …}`; it is kept as received.
 */
final class Constraint
{
    /** @param mixed $rightOperand a JSON value: a string, a node object, a value object, or a list of them */
    public function __construct(public readonly string $leftOperand, public readonly string $operator, public readonly mixed $rightOperand)
    {
    }

    /** The intended use of the access (`purpose eq`, the purpose as a node object). */
    public static function purpose(string $purpose): self
    {
        return new self(ConstraintOperand::PURPOSE, ConstraintOperator::EQ, self::node($purpose));
    }

    /** Any of several intended uses. */
    public static function purposeAnyOf(string ...$purposes): self
    {
        return new self(ConstraintOperand::PURPOSE, ConstraintOperator::IS_ANY_OF, array_values(array_map(self::node(...), $purposes)));
    }

    /** Use by one client application, by the client identifier in the agent's credential (a string). */
    public static function client(string $clientId): self
    {
        return new self(ConstraintOperand::CLIENT, ConstraintOperator::EQ, $clientId);
    }

    /** A refinement of an asset collection: members of one media type. */
    public static function format(string $mediaType): self
    {
        return new self(ConstraintOperand::FORMAT, ConstraintOperator::EQ, $mediaType);
    }

    /** A refinement: members of any of several media types. */
    public static function formatAnyOf(string ...$mediaTypes): self
    {
        return new self(ConstraintOperand::FORMAT, ConstraintOperator::IS_ANY_OF, array_values($mediaTypes));
    }

    /** A refinement: members of one type (their `rel="type"` links), as a node object. */
    public static function type(string $type): self
    {
        return new self(ConstraintOperand::TYPE, ConstraintOperator::EQ, self::node($type));
    }

    /** A refinement: members of any of several types. */
    public static function typeAnyOf(string ...$types): self
    {
        return new self(ConstraintOperand::TYPE, ConstraintOperator::IS_ANY_OF, array_values(array_map(self::node(...), $types)));
    }

    /** Not before an instant (`dateTime gteq`, an `xsd:dateTime` value object); a string is kept as written. */
    public static function notBefore(\DateTimeInterface|string $instant): self
    {
        return new self(ConstraintOperand::DATE_TIME, ConstraintOperator::GTEQ, self::instant($instant));
    }

    /** Not after an instant (`dateTime lteq`, an `xsd:dateTime` value object); a string is kept as written. */
    public static function notAfter(\DateTimeInterface|string $instant): self
    {
        return new self(ConstraintOperand::DATE_TIME, ConstraintOperator::LTEQ, self::instant($instant));
    }

    /** @return array{id: string} */
    private static function node(string $uri): array
    {
        return ['id' => $uri];
    }

    /** @return array{'@value': string, type: string} */
    private static function instant(\DateTimeInterface|string $instant): array
    {
        if (is_string($instant)) {
            if (Dates::parseRfc3339($instant) === null) {
                throw new \InvalidArgumentException("Not an RFC 3339 date-time: $instant");
            }
            return ['@value' => $instant, 'type' => Vocabulary::XSD_DATE_TIME];
        }
        return ['@value' => Dates::formatRfc3339($instant), 'type' => Vocabulary::XSD_DATE_TIME];
    }

    /** @return array<string, mixed> */
    public function toJson(): array
    {
        return ['leftOperand' => $this->leftOperand, 'operator' => $this->operator, 'rightOperand' => $this->rightOperand];
    }

    /** @internal */
    public static function parse(mixed $json): self
    {
        $o = Json::members($json) ?? [];
        $left = JsonAccess::str($o, 'leftOperand');
        $op = JsonAccess::str($o, 'operator');
        if ($left === null || $op === null || !array_key_exists('rightOperand', $o)) {
            throw new ProtocolException('Incomplete constraint');
        }
        return new self($left, $op, $o['rightOperand']);
    }
}
