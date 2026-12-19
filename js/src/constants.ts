// SPDX-License-Identifier: MIT
/**
 * Shared constants of the W3C Linked Web Storage protocol family
 * (lws10-core, the LWS OAuth Profile, auth suites, webhook notifications, type index/search).
 *
 * @module
 */

/** Package version. */
export const VERSION = "0.1.0";

/** The LWS vocabulary namespace. */
export const LWS_NS = "https://www.w3.org/ns/lws#";
/** The LWS JSON-LD context. */
export const LWS_CONTEXT = "https://www.w3.org/ns/lws/v1";
/** The LWS profile: the `profile` parameter of an RDF media type (`application/ld+json; profile="…"`, …). */
export const LWS_PROFILE = "https://www.w3.org/ns/lws/v1";
/** The W3C Controlled Identifiers v1 JSON-LD context. */
export const CID_CONTEXT = "https://www.w3.org/ns/cid/v1";
/** The Activity Streams 2.0 JSON-LD context. */
export const ACTIVITYSTREAMS_CONTEXT = "https://www.w3.org/ns/activitystreams";
/** The Activity Streams 2.0 namespace. */
export const ACTIVITYSTREAMS_NS = "https://www.w3.org/ns/activitystreams#";

/** Link relation types used by LWS. */
export const Rel = {
  STORAGE: "https://www.w3.org/ns/lws#storage",
  LINKSET: "linkset",
  /** The resource's auxiliary description resource (lws10-core "Metadata", #323). */
  DESCRIBEDBY: "describedby",
  UP: "up",
  TYPE: "type",
  FIRST: "first",
  NEXT: "next",
  PREV: "prev",
  LAST: "last",
} as const;

/** LWS resource types (full IRIs). */
export const LwsType = {
  CONTAINER: "https://www.w3.org/ns/lws#Container",
  DATA_RESOURCE: "https://www.w3.org/ns/lws#DataResource",
  STORAGE_RESOURCE: "https://www.w3.org/ns/lws#StorageResource",
} as const;

/** Media types used by LWS. */
export const MediaType = {
  /** JSON-LD in the LWS profile: containers, subscriptions, access documents, index pages, request bodies. */
  LWS_JSONLD: 'application/ld+json; profile="https://www.w3.org/ns/lws/v1"',
  /** A controlled identifier document (CID 1.0): the storage description. */
  CID: "application/cid",
  /**
   * The container media type of the drafts before 23 November 2026, still read.
   * @deprecated Use {@link MediaType.LWS_JSONLD}.
   */
  LWS_JSON: "application/lws+json",
  /**
   * The storage description media type of the drafts before 23 November 2026, still read.
   * @deprecated Use {@link MediaType.CID}.
   */
  LWS_CID: "application/lws+cid",
  LINKSET_JSON: "application/linkset+json",
  /** Turtle: the media type every description resource is available in. */
  TURTLE: "text/turtle",
  JSON_PATCH: "application/json-patch+json",
  LWS_QUERY_JSON: "application/lws-query+json",
  LD_JSON: "application/ld+json",
  JSON: "application/json",
  PROBLEM_JSON: "application/problem+json",
  FORM: "application/x-www-form-urlencoded",
} as const;

/**
 * The `Accept` of a read of a JSON-LD document in the LWS profile (a container page, a subscription,
 * an access request or grant, an index page): the profile first, `application/lws+json` of the
 * earlier drafts after it.
 */
export const LWS_JSONLD_ACCEPT = `${MediaType.LWS_JSONLD}, application/lws+json;q=0.9`;

/** Service types found in a storage description's `service` array. */
export const ServiceType = {
  STORAGE_ROOT: "StorageRoot",
  NOTIFICATION: "NotificationService",
  ACCESS_REQUEST: "AccessRequestService",
  ACCESS_GRANT: "AccessGrantService",
  TYPE_INDEX: "TypeIndexService",
  TYPE_SEARCH: "TypeSearchService",
} as const;

/** Capability types found in a storage description's `capability` array. */
export const CapabilityType = {
  /** The storage lets clients move resources by changing their `up` link (lws10-core "Moving Resources"). */
  MOVE_RESOURCE: "MoveResource",
  /** The storage's container listings carry properties from members' description resources (lws10-core, #323). */
  EXPOSED_METADATA: "ExposedMetadata",
} as const;

/** The webhook notification suite's subscription type. */
export const SUBSCRIPTION_WEBHOOK = "WebhookSubscription";

/** OAuth 2.0 Token Exchange grant type (RFC 8693). */
export const GRANT_TYPE_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";

/** Subject token types of the LWS authentication suites. */
export const TokenType = {
  /** OpenID Connect suite (lws10-authn-openid). */
  ID_TOKEN: "urn:ietf:params:oauth:token-type:id_token",
  /** SAML 2.0 suite (lws10-authn-saml). */
  SAML2: "urn:ietf:params:oauth:token-type:saml2",
  /** Self-signed suites (lws10-authn-ssi-cid, did:key). */
  JWT: "urn:ietf:params:oauth:token-type:jwt",
  ACCESS_TOKEN: "urn:ietf:params:oauth:token-type:access_token",
} as const;

/** Path of the LWS authorization server metadata document. */
export const WELL_KNOWN_LWS_CONFIGURATION = "/.well-known/lws-configuration";
/** Path prefix of protected resource metadata documents (RFC 9728). */
export const WELL_KNOWN_OAUTH_PROTECTED_RESOURCE = "/.well-known/oauth-protected-resource";
/** CID service type pointing at an agent's OpenID provider. */
export const OPENID_PROVIDER_SERVICE = "https://www.w3.org/ns/lws#OpenIdProvider";

/**
 * The URI of lws10-core, in the `conformsTo` of a storage description's `StorageRoot` service
 * (lws10-core "Specification Versions"). A later version of the specification has another URI.
 */
export const SPEC_CORE = "https://www.w3.org/TR/lws10-core/";
/** The URI of the webhook notification suite, in the `conformsTo` of a `NotificationService` that supports `WebhookSubscription`. */
export const SPEC_WEBHOOK = "https://www.w3.org/TR/lws10-notifications-webhook/";
/** The LWS ODRL Access Profile (lws10-odrl-profile): a policy's `profile`, and the access services' `conformsTo`. */
export const ODRL_PROFILE = "https://www.w3.org/TR/lws10-odrl-profile/";
/** The JSON-LD context of the LWS ODRL Access Profile. */
export const ODRL_CONTEXT = "https://www.w3.org/ns/lws/odrl/v1";
/**
 * The access profile of the drafts before 15 December 2026.
 * @deprecated Use {@link ODRL_PROFILE}.
 */
export const ACCESS_PROFILE = "https://www.w3.org/ns/lws#AccessProfile";

/** Document types of access requests and grants, and of their policies and targets. */
export const AccessType = {
  REQUEST: "AccessRequest",
  GRANT: "AccessGrant",
  /** An ODRL policy in an access request. */
  ODRL_REQUEST: "Request",
  /** An ODRL policy in an access grant. */
  AGREEMENT: "Agreement",
  /** A container target with its members. */
  ASSET_COLLECTION: "AssetCollection",
  /**
   * The policy type of the drafts before 15 December 2026, still read.
   * @deprecated Policies are now ODRL `Request` and `Agreement` policies.
   */
  POLICY: "AccessPolicy",
} as const;

/** The datatype of a `dateTime` constraint's right operand. */
export const XSD_DATE_TIME = "xsd:dateTime";

/** Access actions. */
export const Action = {
  READ: "read",
  MODIFY: "modify",
  CREATE: "create",
  DELETE: "delete",
} as const;

/** Constraint left operands supported by the LWS access profile. */
export const Operand = {
  CLIENT: "client",
  FORMAT: "format",
  TYPE: "type",
  PURPOSE: "purpose",
  DATE_TIME: "dateTime",
} as const;

/** Constraint operators. */
export const Operator = {
  EQ: "eq",
  IS_ANY_OF: "isAnyOf",
  GTEQ: "gteq",
  LTEQ: "lteq",
} as const;

/** The FOAF Agent class, used as assignee for public access. */
export const PUBLIC_AGENT = "http://xmlns.com/foaf/0.1/Agent";

/** `Prefer` header values. */
export const Prefer = {
  SET_LINKSET: "set-linkset",
  LINK_RELATIONS: "https://www.w3.org/ns/lws#PreferLinkRelations",
} as const;

/** Activity Streams activity types used in notifications. */
export const ActivityType = {
  CREATE: "Create",
  UPDATE: "Update",
  DELETE: "Delete",
  MOVE: "Move",
} as const;
