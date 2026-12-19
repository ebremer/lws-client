<?php
// SPDX-License-Identifier: MIT
declare(strict_types=1);

namespace Ebremer\Lws;

/**
 * LWS namespaces and contexts, OAuth and access profile identifiers, and type matching.
 *
 * JSON documents use short terms (`Container`), compact IRIs (`lws:Container`) and full IRIs
 * (`https://www.w3.org/ns/lws#Container`) interchangeably; {@see typeMatches()} treats them as equal.
 */
final class Vocabulary
{
    public const LWS_NS = 'https://www.w3.org/ns/lws#';
    public const LWS_CONTEXT = 'https://www.w3.org/ns/lws/v1';
    /** The LWS profile, the `profile` of JSON-LD and other RDF media types in which LWS documents are represented. */
    public const LWS_PROFILE = 'https://www.w3.org/ns/lws/v1';
    public const CID_CONTEXT = 'https://www.w3.org/ns/cid/v1';
    public const ACTIVITYSTREAMS_CONTEXT = 'https://www.w3.org/ns/activitystreams';
    public const GRANT_TYPE_TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    public const WELL_KNOWN_LWS_CONFIGURATION = '/.well-known/lws-configuration';
    public const WELL_KNOWN_OAUTH_PROTECTED_RESOURCE = '/.well-known/oauth-protected-resource';
    public const OPENID_PROVIDER_SERVICE = 'https://www.w3.org/ns/lws#OpenIdProvider';
    /**
     * The URI of lws10-core, in the `conformsTo` of a storage description's `StorageRoot` service (lws10-core
     * "Specification Versions"). A later version of the specification has another URI.
     */
    public const SPEC_CORE = 'https://www.w3.org/TR/lws10-core/';
    /** The URI of the webhook notification suite, in the `conformsTo` of a `NotificationService` that supports `WebhookSubscription`. */
    public const SPEC_WEBHOOK = 'https://www.w3.org/TR/lws10-notifications-webhook/';
    /** The LWS ODRL Access Profile (lws10-odrl-profile): a policy's `profile`, and the access services' `conformsTo`. */
    public const ODRL_PROFILE = 'https://www.w3.org/TR/lws10-odrl-profile/';
    /** The JSON-LD context of the LWS ODRL Access Profile. */
    public const ODRL_CONTEXT = 'https://www.w3.org/ns/lws/odrl/v1';
    /** The ODRL vocabulary's namespace. */
    public const ODRL_NS = 'http://www.w3.org/ns/odrl/2/';
    /** The datatype of a `dateTime` constraint's right operand. */
    public const XSD_DATE_TIME = 'xsd:dateTime';
    /**
     * The access profile of the drafts before 15 December 2026, still recognised.
     *
     * @deprecated use {@see ODRL_PROFILE}
     */
    public const ACCESS_PROFILE = 'https://www.w3.org/ns/lws#AccessProfile';
    public const PUBLIC_AGENT = 'http://xmlns.com/foaf/0.1/Agent';

    private function __construct()
    {
    }

    /** The full IRI of a type: `Container` and `lws:Container` become `https://www.w3.org/ns/lws#Container`. */
    public static function expandType(string $type): string
    {
        if (str_starts_with($type, 'lws:')) {
            return self::LWS_NS . substr($type, 4);
        }
        return str_contains($type, ':') ? $type : self::LWS_NS . $type;
    }

    /** Whether two type values name the same type (short term, `lws:` compact IRI or full IRI). */
    public static function typeMatches(string $a, string $b): bool
    {
        return $a === $b || self::expandType($a) === self::expandType($b);
    }

    /** @param iterable<string> $types */
    public static function hasType(iterable $types, string $type): bool
    {
        foreach ($types as $t) {
            if (self::typeMatches($t, $type)) {
                return true;
            }
        }
        return false;
    }
}
