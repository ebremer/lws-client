// SPDX-License-Identifier: MIT
package com.ebremer.lws.kotlin

/**
 * LWS namespaces and contexts, OAuth and access profile identifiers, and type matching.
 *
 * JSON documents use short terms (`Container`), compact IRIs (`lws:Container`) and full IRIs
 * (`https://www.w3.org/ns/lws#Container`) interchangeably; [typeMatches] treats them as equal.
 */
public object Vocabulary {
    public const val LWS_NS: String = "https://www.w3.org/ns/lws#"
    public const val LWS_CONTEXT: String = "https://www.w3.org/ns/lws/v1"

    /** The LWS profile: the `profile` parameter of an RDF media type whose representation is the LWS one. */
    public const val LWS_PROFILE: String = "https://www.w3.org/ns/lws/v1"

    public const val CID_CONTEXT: String = "https://www.w3.org/ns/cid/v1"
    public const val ACTIVITYSTREAMS_CONTEXT: String = "https://www.w3.org/ns/activitystreams"
    public const val GRANT_TYPE_TOKEN_EXCHANGE: String = "urn:ietf:params:oauth:grant-type:token-exchange"
    public const val WELL_KNOWN_LWS_CONFIGURATION: String = "/.well-known/lws-configuration"
    public const val WELL_KNOWN_OAUTH_PROTECTED_RESOURCE: String = "/.well-known/oauth-protected-resource"
    public const val OPENID_PROVIDER_SERVICE: String = "https://www.w3.org/ns/lws#OpenIdProvider"

    /**
     * The URI of lws10-core, in the `conformsTo` of a storage description's `StorageRoot` service (lws10-core
     * "Specification Versions"). A later version of the specification has another URI.
     */
    public const val SPEC_CORE: String = "https://www.w3.org/TR/lws10-core/"

    /** The URI of the webhook notification suite, in the `conformsTo` of a `NotificationService` that supports `WebhookSubscription`. */
    public const val SPEC_WEBHOOK: String = "https://www.w3.org/TR/lws10-notifications-webhook/"

    /** The LWS ODRL Access Profile (lws10-odrl-profile): a policy's `profile`, and the access services' `conformsTo`. */
    public const val ODRL_PROFILE: String = "https://www.w3.org/TR/lws10-odrl-profile/"

    /** The JSON-LD context of the LWS ODRL Access Profile. */
    public const val ODRL_CONTEXT: String = "https://www.w3.org/ns/lws/odrl/v1"

    /** The access profile of the drafts before 15 December 2026, still recognised. */
    @Deprecated("The access profile is the ODRL profile since 15 December 2026", ReplaceWith("Vocabulary.ODRL_PROFILE"))
    public const val ACCESS_PROFILE: String = "https://www.w3.org/ns/lws#AccessProfile"

    /** The datatype of a `dateTime` constraint's right operand. */
    public const val XSD_DATE_TIME: String = "xsd:dateTime"
    public const val PUBLIC_AGENT: String = "http://xmlns.com/foaf/0.1/Agent"

    /** The full IRI of a type value: `Container` and `lws:Container` become `https://www.w3.org/ns/lws#Container`. */
    public fun expandType(type: String): String = when {
        type.startsWith("lws:") -> LWS_NS + type.substring(4)
        ':' in type -> type
        else -> LWS_NS + type
    }

    /** Whether two type values name the same type (short term, `lws:` compact IRI or full IRI). */
    public fun typeMatches(a: String, b: String): Boolean = a == b || expandType(a) == expandType(b)

    /** Whether [types] holds [type], in any of its forms. */
    public fun hasType(types: Iterable<String>, type: String): Boolean = types.any { typeMatches(it, type) }
}

/** Link relation types. */
public object LinkRelation {
    public const val STORAGE: String = "https://www.w3.org/ns/lws#storage"
    public const val LINKSET: String = "linkset"

    /** The resource's auxiliary description resource (lws10-core "Metadata", #323). */
    public const val DESCRIBEDBY: String = "describedby"
    public const val UP: String = "up"
    public const val TYPE: String = "type"
    public const val FIRST: String = "first"
    public const val NEXT: String = "next"
    public const val PREV: String = "prev"
    public const val LAST: String = "last"
}

/**
 * Resource and document types. The three resource types are full IRIs (short terms are equivalent, see
 * [Vocabulary.typeMatches]).
 */
public object ResourceType {
    public const val CONTAINER: String = "https://www.w3.org/ns/lws#Container"
    public const val DATA_RESOURCE: String = "https://www.w3.org/ns/lws#DataResource"
    public const val STORAGE_RESOURCE: String = "https://www.w3.org/ns/lws#StorageResource"
    public const val STORAGE: String = "Storage"
    public const val NOTIFICATION: String = "Notification"
    public const val CONTAINER_PAGE: String = "ContainerPage"
    public const val TYPE_INDEX: String = "TypeIndex"
    public const val ACCESS_REQUEST: String = "AccessRequest"
    public const val ACCESS_GRANT: String = "AccessGrant"

    /** An ODRL policy in an access request. */
    public const val ODRL_REQUEST: String = "Request"

    /** An ODRL policy in an access grant. */
    public const val AGREEMENT: String = "Agreement"

    /** A container target with its members. */
    public const val ASSET_COLLECTION: String = "AssetCollection"

    /** The policy type of the drafts before 15 December 2026, still read. */
    @Deprecated("Policies are ODRL Request and Agreement policies since 15 December 2026")
    public const val ACCESS_POLICY: String = "AccessPolicy"
}

/** Media types. */
public object MediaType {
    /**
     * JSON-LD in the LWS profile, `application/ld+json; profile="https://www.w3.org/ns/lws/v1"`: containers,
     * subscriptions, webhook deliveries, access requests and grants, index pages (lws10-core since 23 November 2026).
     */
    public const val LWS_JSONLD: String = "application/ld+json; profile=\"${Vocabulary.LWS_PROFILE}\""

    /** A controlled identifier document (CID 1.0), the media type of a storage description. */
    public const val CID: String = "application/cid"

    /**
     * The LWS JSON media type of the drafts before 23 November 2026, replaced by [LWS_JSONLD]. Deprecated: the client
     * still reads it, and asks for it after [LWS_JSONLD].
     */
    public const val LWS_JSON: String = "application/lws+json"

    /**
     * The storage description media type of the drafts before 23 November 2026, replaced by [CID]. Deprecated: the
     * client still reads it, and asks for it after [CID].
     */
    public const val LWS_CID: String = "application/lws+cid"
    public const val LINKSET_JSON: String = "application/linkset+json"

    /** Turtle, the media type every description resource is available in (lws10-core since 14 December 2026). */
    public const val TURTLE: String = "text/turtle"
    public const val JSON_PATCH: String = "application/json-patch+json"
    public const val LWS_QUERY_JSON: String = "application/lws-query+json"
    public const val LD_JSON: String = "application/ld+json"
    public const val JSON: String = "application/json"
    public const val PROBLEM_JSON: String = "application/problem+json"
    public const val FORM: String = "application/x-www-form-urlencoded"
}

/** Service types of a storage description (`service[].type`). */
public object ServiceType {
    public const val STORAGE_ROOT: String = "StorageRoot"
    public const val NOTIFICATION: String = "NotificationService"
    public const val ACCESS_REQUEST: String = "AccessRequestService"
    public const val ACCESS_GRANT: String = "AccessGrantService"
    public const val TYPE_INDEX: String = "TypeIndexService"
    public const val TYPE_SEARCH: String = "TypeSearchService"
}

/** Capability types of a storage description (`capability[].type`). */
public object CapabilityType {
    public const val MOVE_RESOURCE: String = "MoveResource"

    /** The storage's container listings carry properties from members' description resources (lws10-core, #323). */
    public const val EXPOSED_METADATA: String = "ExposedMetadata"
}

/** Notification subscription types. */
public object SubscriptionType {
    public const val WEBHOOK: String = "WebhookSubscription"
}

/** OAuth 2.0 token type URIs (RFC 8693) of the LWS authentication suites. */
public object TokenType {
    public const val ID_TOKEN: String = "urn:ietf:params:oauth:token-type:id_token"
    public const val SAML2: String = "urn:ietf:params:oauth:token-type:saml2"
    public const val JWT: String = "urn:ietf:params:oauth:token-type:jwt"
    public const val ACCESS_TOKEN: String = "urn:ietf:params:oauth:token-type:access_token"
}

/** Access profile actions. */
public object AccessAction {
    public const val READ: String = "read"
    public const val MODIFY: String = "modify"
    public const val CREATE: String = "create"
    public const val DELETE: String = "delete"
}

/** Access policy constraint left operands. */
public object ConstraintOperand {
    public const val CLIENT: String = "client"
    public const val FORMAT: String = "format"
    public const val TYPE: String = "type"
    public const val PURPOSE: String = "purpose"
    public const val DATE_TIME: String = "dateTime"
}

/** Access policy constraint operators. */
public object ConstraintOperator {
    public const val EQ: String = "eq"
    public const val IS_ANY_OF: String = "isAnyOf"
    public const val GTEQ: String = "gteq"
    public const val LTEQ: String = "lteq"
}

/** `Prefer` header values. */
public object Prefer {
    public const val SET_LINKSET: String = "set-linkset"
    public const val LINK_RELATIONS: String = "https://www.w3.org/ns/lws#PreferLinkRelations"
}

/** Notification activity types. */
public object ActivityType {
    public const val CREATE: String = "Create"
    public const val UPDATE: String = "Update"
    public const val DELETE: String = "Delete"
    public const val MOVE: String = "Move"
}
