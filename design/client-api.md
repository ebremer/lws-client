# LWS Client — Cross-Language API Contract

Status: v0.1.0 design contract for all ten clients (Java, JavaScript/TypeScript, C++, Rust, Go, Python, C#, Swift, PHP, Kotlin),
and for the WebAssembly component built from the Rust one (section 13).

Every client in this repository implements the **same capabilities** described here, using the
**same conceptual names**, while expressing them in the idioms of its language (naming case,
error handling, async model, iteration, builders/options). Where this document and a language's
idioms conflict, the idiom wins — but the capability, the wire behaviour, and the concept names
must stay recognisable across languages.

## 1. Specification baseline

The clients target the W3C Linked Web Storage (LWS) Working Group specifications as they stood on
**2026-12-18** (`w3c/lws-protocol` commit `e72696c`): the core protocol's editor's draft of 18 December 2026
(the Working Draft of 3 December with #323, #325's one-word change and #317), the OpenID Connect suite's Working
Draft of 3 December 2026, the SAML 2.0 and Controlled Identifier suites' Working Drafts of 16 November 2026, and
the editor's drafts of the LWS OAuth Profile, the LWS Access Requests and Grants, the LWS ODRL Access Profile,
the Webhooks notification suite and the index services. Since the previous baseline (2026-12-15, `c7e94f0`)
one change is normative, and it changes what a client reads:

* **A storage says which specifications it implements** (#317, `lws10-core` "Specification Versions" and
  `lws10-notifications-webhook`; resolves #291). A service or a capability of a storage description may have a
  `conformsTo`, a set of URIs, each naming one version of one specification; a W3C specification is named by the
  URI of its latest version, and a later version of it by another URI, listed beside the earlier one. The
  `StorageRoot` service's is REQUIRED and MUST contain `https://www.w3.org/TR/lws10-core/`; every other service
  SHOULD have one, and a capability MAY. A `NotificationService` lists the notification suites it implements, each
  of which defines its URI: the webhook suite's is `https://www.w3.org/TR/lws10-notifications-webhook/`. A
  capability without a `conformsTo` follows the specification that defines its type, which for a capability core
  defines is the version the `StorageRoot` service lists. A client MUST process the values as URIs, and MUST ignore
  URIs, services and capabilities it does not recognise. `conformsTo` was only on the access services until now
  (the access profiles they take). Section 5.1.

**Decision:** the clients report what a description says and refuse nothing for it: not a `StorageRoot` without a
`conformsTo`, as a server of the earlier drafts sends, nor one that names only versions the client does not know.
Whether to go on is the application's to decide, with `service(StorageRoot).conformsTo`. The values are the strings
as received, in order, and a URI is compared character by character (RFC 3986 section 6.2.1), as RDF compares IRIs:
`https://www.w3.org/TR/lws10-core` without its slash is not the core's URI.

**Decision:** a service whose `serviceEndpoint` is not a URI string is left out of `services`, whatever its type, and
does not fail the description. Core requires a URI there, but a storage description is a controlled identifier
document, where CID 1.0 also allows a map or a set, and a service of a type the client does not recognise MUST be
ignored. A `StorageRoot` without one counts as missing.

The mock server follows #317: its `StorageRoot` names core, its `NotificationService` the webhook suite and its
access services, as before, the ODRL access profile. Its type index and search services name none, as in core's
example, since `lws10-index` defines no URI of its own; nor do its two capabilities, which are core's.

The baseline before, 2026-12-15 (`c7e94f0`), brought two normative changes over 2026-12-14 (`dee55cc`), and both
changed what a client sends and reads:

* **The OAuth Profile no longer depends on core** (#325, `lws10-oauth`; resolves #311). A `401`'s conforming
  challenge MUST carry, beside `resource_metadata`, a `realm` (RFC 9110 section 11.5) whose value is an
  absolute URI, the *realm URI* of the requested resource; an access token is audience-restricted to it. The
  `Link` to the storage is no longer part of the challenge, and the client check that the storage's root is on
  the requested origin is gone. The token request's `resource` (RFC 8707) is now the URL that drew the `401`;
  the authorization server maps it to its realm, puts the realm URI in `aud`, and refuses (`invalid_target`) a
  resource outside every realm it issues tokens for. After receiving a token, a client MUST check that its
  `aud` includes the realm URI of the challenge, and MUST NOT present it otherwise ("Realm Binding": the
  authorization server's mapping and the client's audience check together keep a malicious server from
  having a client fetch a token for another server; neither alone does). The profile speaks of a *resource
  server* where it said *storage server*, and core now requires an LWS Server to meet its resource server
  requirements. Section 6.2.
* **The access profile is an ODRL profile** (#324, `lws10-odrl-profile` and `lws10-access`; see #303). Each
  item of an access request's or grant's `access` is an ODRL Policy: `type` `Request` (in a request) or
  `Agreement` (in a grant), an optional `uid`, a REQUIRED `profile` `https://www.w3.org/TR/lws10-odrl-profile/`,
  and a REQUIRED `permission` list. Each permission has its `action`, `assignee`, an `assigner` (REQUIRED in a
  grant), a `target` and its `constraint`. A target is the URI of one Storage Resource (a container target no
  longer covers its members), or an `AssetCollection` whose `source` is a container, covering it and everything
  in it, narrowed by `refinement`s. `format` and `type` move from constraints to refinements; constraints keep
  `client`, `purpose` and `dateTime`. A `rightOperand` that is a URI is a node object `{"id": …}`, any other
  non-string value a value object `{"@value": …, "type": …}` (`xsd:dateTime` for times). Documents add the
  context `https://www.w3.org/ns/lws/odrl/v1`, and the services' `conformsTo` names the profile's URL in place
  of `https://www.w3.org/ns/lws#AccessProfile`; the vocabulary drops `AccessProfile` and `AccessPolicy`.
  Section 8.

**Decision:** the clients keep working with servers of the earlier drafts. A `Bearer` challenge with
`resource_metadata` and no `realm` is followed as the drafts from 19 October to 14 December had it (the
storage `Link`, the storage root check, `resource` the storage), and the `as_uri` and `realm` challenge of the
drafts before 19 October as before (section 6.2). A token obtained through a realm is never reused for
another URL's `401` without a new token request, since the authorization server's mapping of that URL is half
of the realm binding. An access policy of the earlier shape (`type` `AccessPolicy`, with its own `action`,
`assignee`, `target` and `constraint`) is still read, as a policy of one permission whose targets are its
`target.value` URIs; the earlier profile did not say whether a container target covered its members, so they
are read as single resources. Documents the clients build are in the new shape only.

The mock server follows both changes. Its `401` carries `realm="{base}/"` (the storage's URI) with `resource_metadata`
(and still the storage `Link`, which core asks of every response to a `GET` or `HEAD`). Its token endpoint maps
any URL of its origin, the storage's URI included, to that realm and refuses anything else with
`invalid_target`. Its access services take policies of the new shape, and of the earlier one, and its storage
description's access services conform to the profile's URL.

The baseline before, 2026-12-14 (`dee55cc`), brought one normative change over 2026-12-03 (`c301ba4`):
**#323 gives metadata a section of its own** (core's Metadata, after Containers, where Operations had a
"Resource metadata" subsection; Operations and every section after it are numbered one higher, so LWS Media
Type is 11). It changes what a client reads:

* **The linkset resource** (section 5.6). Every container and data resource has one, created and deleted
  with it, available as `application/linkset+json`, where every link context object MUST have an explicit
  `anchor`. Its links are *server-managed* or *user-defined*, by relation type. Three are read-only, exactly
  one each, anchored at the resource: `linkset` (the linkset resource itself), `describedby` (the resource's
  description resource) and `https://www.w3.org/ns/lws#storage` (the storage description); a server MUST
  reject any attempt to modify them. Two are server-managed but modifiable: `type`, with one target that is
  `https://www.w3.org/ns/lws#Container` or `https://www.w3.org/ns/lws#DataResource` and further targets that
  are the client's, and `up`, exactly one except on the storage root, which has none (a move changes it,
  section 5.7). Every other relation is user-defined, and its links MAY have anchors other than the resource.
  The old text's requirements that a linkset resource advertise `GET` and `PATCH` in `Allow` and JSON Patch in
  `Accept-Patch`, and its list of `title` and `creator` as core metadata, are gone; JSON Patch is still the
  `PATCH` format every server supports (Update Resource).
* **`Link` headers carry the whole linkset** (sections 3.1 and 5.2). A response to a read MUST include every
  link of the resource's linkset as a `Link` header. A link anchored at the resource MAY leave out `anchor`;
  the others carry one. A link whose `anchor` names another resource says nothing about this one, so
  `link(rel)`, `links(rel)` and the accessors built on them (`linkset`, `parent`, `storage`, `describedBy`,
  `types`, a page's `first`/`next`/`prev`/`last`) only take the resource's own links. The `Prefer` preference
  `https://www.w3.org/ns/lws#PreferLinkRelations` moved to Read Resource, unchanged.
* **The auxiliary description resource** (section 5.6) replaces the *metadata resource* that the drafts had
  left "TBD". Every container and data resource has one, created and deleted with it and found through its
  `describedby` link. It holds arbitrary RDF about the resource and is available as `text/turtle` (MUST), and
  in other media types through content negotiation. A server MAY make a data resource its own description
  when that resource always has a `text/turtle` representation. New: the `describedBy` accessor,
  `descriptionUrl` and `readDescription`.
* **Exposed metadata** (sections 5.1 and 5.2). A server MAY copy into a container's listing the triples of a
  member's description whose subject is the member and whose predicate is one of its *exposed properties*:
  each predicate becomes a member named by its full IRI, and each object is written as JSON-LD that yields the
  same RDF term. A server that does this MUST describe an `ExposedMetadata` capability, whose `properties`
  (REQUIRED) is a set of IRIs. New: `exposedMetadataCapability()`, `ContainedResource.properties` and
  `property(iri)`.
* Server-side only: a create initialises the resource's linkset and description resources (and any other
  auxiliary resources); *auxiliary resource* joins *container* and *data resource* among the kinds of
  resource; and *No orphans* applies to containers and data resources.

**Decision:** the description resource's link is the registered relation type `describedby` (IANA), which
the draft misspells `decribedBy`. Like every registered relation it is compared case-insensitively, so
`describedBy` matches it and the misspelling does not. The vocabulary gives `properties` the range `xsd:boolean`, which contradicts the core text's
"set of IRIs"; the clients follow the core text. The clients still read a linkset context that has no
`anchor` (as the drafts before allowed, and as `move` always has); a caller gives `Linkset.add` the anchor. Update Resource's example still `PUT`s a `describedby` pointing at a schema, and lws10-index's
example still filters on `describedby`, but both now name a read-only link. The fixtures, the interop scenario
and the adapter check use `license` and `http://www.w3.org/ns/ldp#constrainedBy` as user-defined relations
instead. `updateLinkset` sends the linkset the caller gives: a caller who reads the linkset, changes the copy
and `PUT`s it back sends the read-only links unchanged, and a caller who builds one from nothing leaves them
out and depends on how the server treats a replacement without them.

The mock server follows #323. Each resource's linkset lists its `linkset`, `describedby` and storage links,
its `type` and its `up`, then the user's links, whose contexts may have other anchors. A `PUT` that changes a
read-only link, or a `PATCH` that removes or changes one, is refused with `409` (a `PUT` that leaves one out
keeps it). Every read answers with the whole linkset as `Link` headers. Each resource has a `text/turtle`
description resource at its path plus `.desc`, which can be replaced with `PUT`. The storage describes an
`ExposedMetadata` capability for `http://purl.org/dc/terms/title` and `http://www.w3.org/ns/dcat#keyword`,
and container listings carry those properties from members' descriptions.

The baseline before that, 2026-12-03 (`c301ba4`), brought three normative changes over 2026-11-30 (`81768d3`),
and none changed what a client sends or reads:

* **Access requests and grants leave core** (#310): core's Access Requests and Grants section, its three
  terms and its security and privacy considerations move into two editor's drafts, the **LWS Access Requests
  and Grants** (`lws10-access`: discovery, the request and grant documents, their JSON-LD, the endpoints,
  notifications) and the **LWS ODRL Access Profile** (`lws10-odrl-profile`: a policy's type, actions,
  assignee, target and constraints). The text moved unchanged: the same service types, the same access
  profile `https://www.w3.org/ns/lws#AccessProfile`, the same documents in JSON-LD in the LWS profile, and
  endpoints that are LWS containers and MUST conform to core's rules. Section 8 cites the two documents.
  Core's sections after Notifications are numbered one lower (LWS Media Type is 10).
* **An ID token's `aud` includes the client** (#315, `lws10-authn-openid`): the `aud` claim MUST include
  the client identifier, where it SHOULD, as OpenID Connect Core 1.0 section 3.1.3.7 has it. This binds the
  OpenID provider that issues the token; the clients pass on the ID token they are given as it is
  (section 6.3).
* **Subject identifier types** (#312, `lws10-oauth`): the values of the authorization server metadata's
  `subject_identifier_types_supported` are URI scheme names (`"https"`, where the text suggested `"https:"`)
  or `did:` and a method name; an authorization server MUST support the `https` type, and the member, when
  present, MUST include `"https"`. This binds the authorization server; the clients read the member
  (`AuthorizationServerMetadata`) but choose nothing by it.

The mock server's authorization server follows both: it refuses an ID token whose `aud` leaves out its `azp`,
and it lists `"https"` among its subject identifier types, as it already did.

The baseline before, 2026-11-30 (`81768d3`, the core Working Draft of 23 November 2026), brought four
changes over 2026-11-09 (`db64f56`): JSON-LD in the LWS profile, `application/ld+json;
profile="https://www.w3.org/ns/lws/v1"`, replaced `application/lws+json` for containers, subscriptions,
webhook deliveries, access requests and grants and the index services' pages, and a server MUST name the
profile in `Content-Type` (#307, sections 5.2, 7, 8 and 9); `application/cid`, CID 1.0's media type,
replaced `application/lws+cid` for the storage description (#306, section 5.1); a data resource in a
listing describes its `representations`, each with a `format` (MUST) and a `size` (SHOULD), instead of a
`format` and `size` of its own (#277, section 5.2); and core's Authentication and Authorization sections
moved, unchanged, into the LWS OAuth Profile (#299, section 6). #301 and #293 were editorial.
**Decision:** the clients still read what a server of the earlier drafts sends: an `application/lws+json`
container, an `application/lws+cid` storage description, a member with its own `format` and `size`. They
ask for the earlier media types after the current ones, at a lower quality, so that such a server still
answers. Request bodies go in the current media type only: a server that refuses one with `415` is an error
the caller sees (section 10), as for any other `415`.

The baseline before, 2026-11-09 (`db64f56`), brought one normative change over 2026-10-19, #263 (core
Working Draft of 23 October 2026): a create in a container that does not exist is the *Target Not Found* outcome, `404`;
the status table maps *Unknown Requester*, *Not Permitted* and *Target Not Found* to `401`, `403` and
`404`, each with optional RFC 9457 details; a server MAY answer `404` for `403` so as not to reveal that
a resource exists; and a create adds one resource to one existing container. The clients already behaved
so (sections 5.3 and 10 record it); `driver/adapters/check.mjs` checks the core's example through every
adapter. The rest (#281 section references, #298 the SAML example's XML) is editorial.

The baseline of 2026-10-19 (`9a08ff6`) brought three changes over 2026-10-05 (`ef02548`): a `401`
leads to the authorization server through OAuth 2.0 Protected Resource Metadata (RFC 9728, #256), with
three checks a client must make before it asks for a token (section 6.2); only `application/lws+json`
was a required container media type (#253, section 5.2); and resources move between containers by a
change of their `up` link (#237, sections 5.1, 5.7 and 7).

| Document | Status (2026-12-18) | Client coverage |
|---|---|---|
| Linked Web Storage Protocol 1.0 (`lws10-core`) | Editor's Draft 2026-12-18 (WD 2026-12-03 with #323: Metadata, the description resource, exposed metadata; and #317: Specification Versions) | full |
| LWS OAuth Profile (`lws10-oauth`) | Editor's Draft (no longer depends on core: the `realm` of a `401` is the token's audience) | the token flow (section 6.2) |
| LWS Access Requests and Grants (`lws10-access`) | Editor's Draft (the ODRL profile's context and URL) | requests, grants and their services (section 8) |
| LWS ODRL Access Profile (`lws10-odrl-profile`) | Editor's Draft (an ODRL profile: `Request` and `Agreement` policies with permissions) | access policies, their permissions, targets, constraints and refinements (section 8) |
| LWS Vocabulary (`lws10-vocab`) | Group Note Draft | constants |
| Authentication Suite: OpenID Connect (`lws10-authn-openid`) | WD 2026-12-03 (`aud` MUST include the client) | credential provider |
| Authentication Suite: SAML 2.0 (`lws10-authn-saml`) | WD 2026-11-16 | credential provider |
| Authentication Suite: Self-signed Identity using Controlled Identifiers (`lws10-authn-ssi-cid`) | WD 2026-11-16 | credential provider + key helpers |
| Authentication Suite: Self-signed Identity using did:key (`lws10-authn-ssi-did-key`) | Discontinued (subsumed by ssi-cid) | did:key subjects via the CID provider |
| Notification Suite: Webhooks (`lws10-notifications-webhook`) | Editor's Draft (defines its `conformsTo` URI) | subscribe/manage + signed-delivery verifier |
| Search and Type Index Services (`lws10-index`) | Editor's Draft | type index + type search (HTTP QUERY) |

Where the spec is silent or ambiguous, this contract records the decision (look for **Decision:**).

## 2. Shared constants

Every client exposes these values as named constants (grouped idiomatically: Java `final class`
constants, TS `const` objects, Python module constants/`StrEnum`, Rust `pub const` in modules,
Go `const` blocks, C++ `inline constexpr std::string_view` in namespaces, C# `const` members of nested
static classes, Swift `static let` members of caseless enums such as `LinkRelation`, `MediaType`, `ResourceType`, PHP class
constants of final classes of the same names, `MediaType::LWS_JSONLD`, Kotlin `const val` members of objects of the same
names, `MediaType.LWS_JSONLD`).

```
# Namespaces / contexts
LWS_NS                    https://www.w3.org/ns/lws#
LWS_CONTEXT               https://www.w3.org/ns/lws/v1
LWS_PROFILE               https://www.w3.org/ns/lws/v1        (the "LWS profile": media type parameter profile="…")
CID_CONTEXT               https://www.w3.org/ns/cid/v1
ACTIVITYSTREAMS_CONTEXT   https://www.w3.org/ns/activitystreams

# Link relations
REL_STORAGE               https://www.w3.org/ns/lws#storage
REL_LINKSET               linkset
REL_DESCRIBEDBY           describedby                  (the auxiliary description resource, lws10-core Metadata)
REL_UP                    up
REL_TYPE                  type
REL_FIRST / REL_NEXT / REL_PREV / REL_LAST    first / next / prev / last

# Resource types (full IRIs; short terms "Container", "DataResource", "StorageResource" are equivalent)
TYPE_CONTAINER            https://www.w3.org/ns/lws#Container
TYPE_DATA_RESOURCE        https://www.w3.org/ns/lws#DataResource
TYPE_STORAGE_RESOURCE     https://www.w3.org/ns/lws#StorageResource

# Media types
MEDIA_LWS_JSONLD          application/ld+json; profile="https://www.w3.org/ns/lws/v1"   (JSON-LD in the LWS profile)
MEDIA_CID                 application/cid                (a controlled identifier document: the storage description)
MEDIA_LWS_JSON            application/lws+json           (the drafts before 23 November 2026; deprecated, still read)
MEDIA_LWS_CID             application/lws+cid            (the drafts before 23 November 2026; deprecated, still read)
MEDIA_LINKSET_JSON        application/linkset+json
MEDIA_TURTLE              text/turtle                  (the description resource's required media type)
MEDIA_JSON_PATCH          application/json-patch+json
MEDIA_LWS_QUERY_JSON      application/lws-query+json
MEDIA_LD_JSON             application/ld+json
MEDIA_JSON                application/json
MEDIA_PROBLEM_JSON        application/problem+json
MEDIA_FORM                application/x-www-form-urlencoded

# Service types (storage description "service[].type")
SERVICE_STORAGE_ROOT      StorageRoot
SERVICE_NOTIFICATION      NotificationService
SERVICE_ACCESS_REQUEST    AccessRequestService
SERVICE_ACCESS_GRANT      AccessGrantService
SERVICE_TYPE_INDEX        TypeIndexService
SERVICE_TYPE_SEARCH       TypeSearchService
SUBSCRIPTION_WEBHOOK      WebhookSubscription

# Capability types (storage description "capability[].type")
CAPABILITY_MOVE_RESOURCE  MoveResource
CAPABILITY_EXPOSED_METADATA  ExposedMetadata

# Specifications (a service's or capability's "conformsTo"; lws10-core "Specification Versions")
SPEC_CORE                 https://www.w3.org/TR/lws10-core/                    (the StorageRoot service's)
SPEC_WEBHOOK              https://www.w3.org/TR/lws10-notifications-webhook/   (a NotificationService's, for WebhookSubscription)
                          (the access services' is ODRL_PROFILE, below)

# OAuth / auth suites
GRANT_TYPE_TOKEN_EXCHANGE urn:ietf:params:oauth:grant-type:token-exchange
TOKEN_TYPE_ID_TOKEN       urn:ietf:params:oauth:token-type:id_token      (OpenID Connect suite)
TOKEN_TYPE_SAML2          urn:ietf:params:oauth:token-type:saml2         (SAML 2.0 suite)
TOKEN_TYPE_JWT            urn:ietf:params:oauth:token-type:jwt           (self-signed CID / did:key suites)
TOKEN_TYPE_ACCESS_TOKEN   urn:ietf:params:oauth:token-type:access_token
WELL_KNOWN_LWS_CONFIGURATION  /.well-known/lws-configuration
WELL_KNOWN_OAUTH_PROTECTED_RESOURCE  /.well-known/oauth-protected-resource     (RFC 9728)
OPENID_PROVIDER_SERVICE   https://www.w3.org/ns/lws#OpenIdProvider

# Access requests / grants (lws10-access), with the ODRL-based Access Profile (lws10-odrl-profile)
ODRL_PROFILE              https://www.w3.org/TR/lws10-odrl-profile/   (a policy's profile; the services' conformsTo)
ODRL_CONTEXT              https://www.w3.org/ns/lws/odrl/v1           (the profile's JSON-LD context)
ACCESS_PROFILE            https://www.w3.org/ns/lws#AccessProfile      (the drafts before 15 December 2026; deprecated, still recognised)
TYPE_ACCESS_REQUEST       AccessRequest
TYPE_ACCESS_GRANT         AccessGrant
TYPE_REQUEST              Request                                      (an ODRL policy in a request)
TYPE_AGREEMENT            Agreement                                    (an ODRL policy in a grant)
TYPE_ASSET_COLLECTION     AssetCollection                              (a container target with its members)
TYPE_ACCESS_POLICY        AccessPolicy                                 (the drafts before 15 December 2026; deprecated, still read)
XSD_DATE_TIME             xsd:dateTime                                 (the type of a dateTime rightOperand)
ACTION_READ / ACTION_MODIFY / ACTION_CREATE / ACTION_DELETE        read / modify / create / delete
OPERAND_CLIENT / _FORMAT / _TYPE / _PURPOSE / _DATE_TIME           client / format / type / purpose / dateTime
OPERATOR_EQ / _IS_ANY_OF / _GTEQ / _LTEQ                           eq / isAnyOf / gteq / lteq
PUBLIC_AGENT              http://xmlns.com/foaf/0.1/Agent

# Prefer
PREFER_SET_LINKSET        set-linkset
PREFER_LINK_RELATIONS     https://www.w3.org/ns/lws#PreferLinkRelations

# Notifications
ACTIVITY_CREATE / ACTIVITY_UPDATE / ACTIVITY_DELETE / ACTIVITY_MOVE    Create / Update / Delete / Move
```

### Type matching

JSON documents use short terms (`"Container"`), compact IRIs (`"lws:Container"`) and full IRIs
(`"https://www.w3.org/ns/lws#Container"`) interchangeably. Models keep the **raw** `type` values
exactly as received (lossless round-trip) and every model with types offers a `hasType(t)`
helper (plus `isContainer()` / `isDataResource()` where relevant) that treats `Term`,
`lws:Term` and `https://www.w3.org/ns/lws#Term` as equal. A `type` that is a single string is
normalised to a one-element list.

## 3. HTTP primitives (internal but exported where useful)

All clients include small, well-tested parsers. They are exported (publicly usable) because
applications commonly need them.

### 3.1 Link header (RFC 8288)
* Parse any number of `Link` header field lines, each possibly holding several comma-separated
  link-values. Commas inside `<...>` and inside quoted strings must not split.
* Parameters: `name=token`, `name="quoted \"string\""`, and valueless `name`. Names are
  case-insensitive (lower-case them). `title*` (RFC 8187 ext-value) may be decoded when present.
* `rel` may contain several space-separated relation types — each produces a separate logical
  link. Relation types are compared case-insensitively for registered names; extension relation
  URIs are compared exactly.
* Targets are resolved against the request URL (the base URI), never against `anchor` (RFC 8288
  section 3.1). `anchor`, when present, is resolved against the same base; it names the link's context,
  which is otherwise the request URL (section 3.2).
* Model: `Link { href: absolute URI, rel: string, params: map<string,string> }` with helpers
  `type()` (the `type` param), `anchor()`.
* **The resource's own links.** lws10-core (#323) makes a read return every link of the resource's linkset
  as a `Link` header, and a user-defined link may be anchored elsewhere (another resource, or a fragment such
  as `#address`). A link is the resource's own when it has no `anchor`, or when its `anchor` resolves to the
  resource (compared as in section 5.7: scheme and host case-insensitively, default ports dropped; a
  fragment makes it another resource). The resource is the response URL, except for a `201 Created` with a
  `Location`: its links describe the created resource (lws10-core's create examples), so the resource is the
  `Location`, resolved against the response URL, and a link anchored at the container is the container's. `ResourceMetadata.links` keeps every link as received; lookups by
  relation take only the resource's own (section 5.2). The cases are
  `conformance/fixtures/responses/resource-metadata.json`.
* Serialisation (for request headers): `<href>; rel="rel"; name="value"` with `"` and `\` escaped.

### 3.2 WWW-Authenticate (RFC 9110 §11.6.1)
Parse all challenges, including several challenges in one field value
(`Bearer resource_metadata="…", error="invalid_token", DPoP algs="ES256"`). Model:
`AuthChallenge { scheme (case-insensitive), params: map (lower-cased keys), token68?: string }`
with accessors `resourceMetadata()`, `realm()` (the realm URI of the LWS OAuth Profile since 15 December 2026,
and the realm of the challenge before 19 October 2026), `error()`, `errorDescription()`, and `asUri()` for
the challenge of the drafts before 19 October 2026.

### 3.3 Structured Fields (RFC 8941 / RFC 9651) — dictionary subset
Needed for `Signature-Input`, `Signature` and `Content-Digest`. Parse dictionaries whose members
are items or inner lists with parameters; bare items: integer, decimal, string, token, byte
sequence (`:base64:`), boolean (`?1`/`?0`). Serialise inner lists canonically
(`("a" "b");created=1;keyid="x"`) — this is how `@signature-params` is reproduced.

### 3.4 Problem details (RFC 9457)
If an error response has a `+json` body with `type`/`title`/`status`/`detail`/`instance`, parse it
into `ProblemDetails` (with extension members preserved) and attach it to the error.

### 3.5 JSON Patch (RFC 6902) and JSON Pointer (RFC 6901)
* `JsonPatch` builder: `add(path, value)`, `remove(path)`, `replace(path, value)`,
  `move(from, path)`, `copy(from, path)`, `test(path, value)`; serialises to a JSON array.
* Optional: `apply(document)` applies the patch atomically (RFC 6902 §4, §5), returning the patched
  copy or failing as a whole. The PHP client has it, for servers; the cases are
  `conformance/fixtures/json-patch-apply.json`.
* `JsonPointer.escape(segment)` (`~` → `~0`, `/` → `~1`) and a builder from segments —
  necessary for linkset relation keys that are URIs, e.g.
  `/linkset/0/https:~1~1example.org~1rel/-`.

### 3.6 Slug (identity hint)
**Decision:** the core spec defines an optional *identity hint* input for create but does not
(yet) bind it to a header. Clients send it as the `Slug` header (RFC 5023 §9.7, the Solid
Protocol precedent). Non-ASCII and `%` characters are percent-encoded as UTF-8.

## 4. Client construction and configuration

The entry point is **`LwsClient`** (Go: `lws.Client`, Rust: `lws_client::Client`, C++:
`lws::Client`, Swift: `LWSClient`, after the Swift API Design Guidelines' upper-case acronyms, PHP: `Ebremer\Lws\LwsClient`, Kotlin: `com.ebremer.lws.kotlin.LwsClient`, built with named arguments). It is immutable after construction and safe to share between threads/tasks.

Configuration (builder / options object / functional options, idiomatically):

| Option | Meaning | Default |
|---|---|---|
| HTTP engine | language-native HTTP client (injectable for testing/customisation) | native default |
| `authenticator` | pluggable `Authenticator` (see §6) | none (anonymous) |
| `userAgent` | `User-Agent` header | `lws-client-<lang>/0.1.0` |
| `defaultHeaders` | extra headers on every request | none |
| `timeout` | per-request timeout | language default / 30 s |

## 5. Operations

Names below are the canonical concept names. Languages apply their own case
(`readContainer` / `read_container` / `ReadContainer`). Every operation accepts an
optional per-call options value with at least `headers` (extra request headers) and, where
the language has a cancellation idiom (Go `context.Context`, C# `CancellationToken`, JS `AbortSignal`, Rust future
drop, Python asyncio cancellation, Swift task cancellation), support for it. PHP calls are synchronous; each
takes its options as named arguments (`slug:`, `ifMatch:`, `headers:`, `timeout:`). Kotlin operations are `suspend`
functions, cancelled with their coroutine, with the options as named arguments (`slug =`, `ifMatch =`, `headers =`,
`timeout =`).

URLs supplied by the caller may be relative only where the language's URL type allows it;
**every URL returned to the caller is absolute** (resolved against the response URL). This
matters: servers legitimately return relative `id`s (`"/alice/notes/"`), relative `Location`
headers and relative `Link` targets.

### 5.1 Discovery

| Operation | HTTP | Result |
|---|---|---|
| `discoverStorage(resourceUrl)` | `HEAD resourceUrl` (on 405/501 fall back to `GET`); find `Link rel="https://www.w3.org/ns/lws#storage"`; then `getStorageDescription(target)` | `StorageDescription` |
| `getStorageDescription(storageUrl)` | `GET` with `Accept: application/cid, application/lws+cid;q=0.9, application/ld+json;q=0.8, application/json;q=0.7` | `StorageDescription` |

A storage description is a CID document, `application/cid` (#306; `application/lws+cid` in the drafts before
23 November 2026, which the `Accept` still names, after it). The response is read as JSON whatever its JSON
content type (`application/cid`, `application/lws+cid`, `application/ld+json`, `application/json`); a client
does not refuse a description for its media type.

`StorageDescription` (a Controlled Identifier document specialisation):
* `id` (absolute URI), `types` (list), `services: List<Service>`, `capabilities: List<Capability>`,
  `verificationMethods: List<VerificationMethod>`, `authentication: List<string|VerificationMethod>`,
  raw JSON.
* `Service { id?, types, serviceEndpoint (absolute URI), conformsTo: List<string>, raw/extra props (e.g.
  subscriptionType) }`; `Capability { id?, types, conformsTo: List<string>, raw/extra props }`;
  `VerificationMethod { id, type, controller, publicKeyJwk (JSON object), raw }`.
* Helpers: `storageRoot()` (required — throw/err `ProtocolError` if missing), `service(type)`
  (first match or none), `services(type)`, `capability(type)`, `notificationService()`,
  `accessRequestService()`, `accessGrantService()`, `typeIndexService()`, `typeSearchService()`,
  `verificationMethod(idOrFragment)`, `moveCapability()`, `exposedMetadataCapability()`.
* Validation: `type` must include `Storage`; otherwise `ProtocolError`.

`moveCapability()` is the storage's `MoveResource` capability (lws10-core "Storage Description
Capabilities"), or none when it describes none: then the `up` link is not modifiable, and a client
MUST NOT assume it is. `MoveCapability { appliesTo: List<string>, preservesIdentifier?: bool, conformsTo, raw }`:
`appliesTo` is the property's values as received (a single string normalised to a list), and
`["DataResource"]` when the property is absent, which lws10-core makes mean data resources only;
`preservesIdentifier` is absent when the property is, and then a client MUST NOT assume identifiers
are kept. Helpers `movesDataResources()` and `movesContainers()` match `appliesTo` as in Type
matching (section 2). The cases are `conformance/fixtures/responses/storage-description.json`.

`conformsTo` (lws10-core "Specification Versions", #317) is the URIs of the specifications a service or a capability
implements, as received and in order: a single string is a list of one, an entry that is not a string is skipped, and
the list is empty when the member is absent or null. `MoveCapability` and `ExposedMetadataCapability`, whose types core
defines, have a `conformsTo` too, the one to read them by: the capability's own, or, when it has none (absent or null,
not empty), the first `StorageRoot` service's; empty when that has none either, or there is no such service. Any other
capability keeps to its own, since the specification that defines its type says what its absence means. (In JavaScript
`capability(type)` returns these two classes for their types, so there it has the same value.) No value fails the
description, and neither does a service or capability of an unknown type. A service whose `serviceEndpoint` is not a
string is left out (**Decision**, section 1). The cases are `specificationVersions` in `storage-description.json`, and
`expected.conformsTo` for its body.

`exposedMetadataCapability()` is the storage's `ExposedMetadata` capability (lws10-core "Storage
Capabilities", #323), or none when it describes none: then its container listings carry no properties
from description resources. `ExposedMetadataCapability { properties: List<string>, conformsTo, raw }`: `properties` is
the set of IRIs whose triples a listing may carry (section 5.2), in order as received. A single string counts
as a list of one, an object with a string `@id` (or `id`) counts as that string, and any other entry is
skipped. The list is empty when the REQUIRED member is absent, and no entry fails the description. The
helper `exposes(iri)` compares exactly. The cases are `exposedMetadataCapabilities` in
`storage-description.json`.

### 5.2 Reading

| Operation | HTTP | Result |
|---|---|---|
| `head(url)` | `HEAD` | `ResourceMetadata` |
| `read(url, opts)` | `GET` (opts: `accept`, `range` (`bytes=` start/end), `ifNoneMatch`, `ifModifiedSince`, `prefer`) | `Resource` |
| `readContainer(url, opts)` | `GET` with `Accept: application/ld+json; profile="https://www.w3.org/ns/lws/v1", application/lws+json;q=0.9` (the *LWS JSON-LD `Accept`*) | `ContainerPage` |
| `listContainer(url)` | follows `rel="next"` from `readContainer` lazily | lazy sequence of `ContainedResource` (Java `Stream`/`Iterable`, JS `AsyncIterable`, Python generator / async generator, Rust `Stream`, Go `iter.Seq2`, C++ input range, C# `IAsyncEnumerable`, Swift `AsyncSequence`, PHP `IteratorAggregate` for `foreach`, Kotlin cold `Flow`) |

`ResourceMetadata` (parsed response headers):
`url` (final URL), `status`, `etag` (raw, including quotes / `W/` — echo it verbatim in
`If-Match`), `lastModified`, `contentType`, `contentLength?`, `links: List<Link>` (every link, as
received), `linkset?` (rel=linkset), `describedBy?` (rel=describedby: the description resource),
`parent?` (rel=up), `storage?` (rel=lws#storage), `types` (targets of rel=type),
`isContainer()` / `isDataResource()`, `allow: List<string>`, `acceptPatch: List<string>`,
`headers` (raw multimap), `link(rel)` / `links(rel)` helpers. `link(rel)`, `links(rel)` and every accessor
by relation take only the resource's own links (section 3.1): a `rel="type"` link anchored at `#address`
types the address, not the resource.

`Resource` = `ResourceMetadata` + body (PHP: `ReadResult`, since `resource` is a reserved word there). Body access idiomatic: bytes, text (charset from
Content-Type, default UTF-8), JSON, and streaming where the language/HTTP stack supports it.
A `304 Not Modified` (conditional read) is **not an error**: it is returned as a result whose
`notModified` flag is true and whose body is empty. `206 Partial Content` is a normal success
(expose `Content-Range`).

`ContainerPage`: `id` (absolute), `types`, `totalItems?` (integer; MAY be approximate),
`items: List<ContainedResource>`, pagination `first? / next? / prev? / last?` (absolute URIs
from the container's own Link headers), `metadata: ResourceMetadata` (etag etc.), raw JSON.
`readContainer` asks for JSON-LD in the LWS profile, the one container media type lws10-core requires a
server to honour (#307; `application/lws+json` from #253 until then), and for `application/lws+json`
after it. It accepts response content types `application/ld+json`, `application/lws+json` and
`application/json` (ignore parameters), reading each as a JSON-LD document in the LWS profile, compacted
with the LWS context; anything else → `ProtocolError`.
**Decision:** only JSON-LD in the LWS profile is a container representation now; the clients keep reading
`application/lws+json` and `application/json` as one, a leniency towards servers of earlier drafts, which
fails with a `ProtocolError` where the document does not have the container's shape. A representation in
the LWS profile in RDF (an RDF media type with `profile="https://www.w3.org/ns/lws/v1"`, RDF isomorphic to
the JSON-LD one) is available through `read(url, accept)`; the clients do not parse RDF.
Every other GET of a JSON-LD document in the LWS profile (a subscription, an access request or grant, an
index page) sends the same LWS JSON-LD `Accept` and accepts the same three content types.
If the response's rel=type links / body `type` show it is not a `Container`, → `ProtocolError`.

`ContainedResource`: `id` (absolute), `types`, `representations: List<Representation>`, `format?` and
`size?` (the first representation's), `modified?` (date-time; keep raw string too; an unparseable date
MUST NOT fail the listing), `properties` (exposed metadata, below), `property(iri)`, `isContainer()`,
`isDataResource()`, `hasType(t)`, raw JSON.
`properties` is the item's members whose names are absolute IRIs (a scheme, then `:`), in order, each with
its JSON value as received: lws10-core (#323) lets a server that describes an `ExposedMetadata` capability
(section 5.1) copy the triples of a member's description resource into its listing, under the predicate's
full IRI, with objects in JSON-LD (`"Shopping list"`, `{"@value": "liste", "@language": "fr"}`,
`{"@id": "https://…"}`, or an array of them). The clients do not interpret RDF, so a value stays JSON.
`property(iri)` is the value of the member named `iri`, or none. Names that are LWS terms (`id`, `type`,
`representations`, `modified`, …) and JSON-LD keywords are not IRIs, so they are not in `properties`; a
compact IRI such as `dcterms:title` looks like one and is kept, as received. (C++ and Rust: nlohmann::json and serde_json,
without `preserve_order`, keep an object's members sorted by name, so there `properties` come in name order
rather than in document order.)
`Representation { format (media type), size? (bytes), raw }`, one per member of the item's
`representations` (MUST for a data resource since #277), in order: a `null` member counts as absent (JSON-LD
drops null values), a single object counts as a list of one,
and an entry that is not an object or has no string `format` is skipped (like a date, it MUST NOT fail the
listing); `size` is absent unless it is a non-negative integer. An item with no `representations` but a
string `format` of its own (the drafts before 23 November 2026) has one representation, of that `format`
and `size`. A container has none.
**Decision:** `format` and `size` are the first representation's. lws10-core says one of the
representations is in the media type the resource was last created or replaced with, but not which one;
servers list that one first, or only it, and a caller that cares about another looks through the list.
The cases are `conformance/fixtures/responses/container-page.json`.

### 5.3 Creating

| Operation | HTTP | Result |
|---|---|---|
| `create(containerUrl, body, contentType, opts)` | `POST containerUrl`, `Content-Type`, optional `Slug`, optional user `Link` headers (opts: `slug`, `links: List<Link>`, `types: List<URI>` → extra `Link: <t>; rel="type"`) | `CreateResult` |
| `createContainer(parentUrl, opts)` | `POST parentUrl` with `Link: <https://www.w3.org/ns/lws#Container>; rel="type"`, empty body (`Content-Length: 0`), optional `Slug`/links | `CreateResult` |

`CreateResult`: `location` (absolute; `201` without `Location` → `ProtocolError`),
`metadata: ResourceMetadata` (links from the 201: linkset, up, type), optional body.
Dynamic languages also provide convenience `createJson(containerUrl, value, opts)` /
`createText(...)` where idiomatic.

A container that does not exist is the *Target Not Found* outcome, `404` → `NotFoundError` (#263);
nothing is created. **Decision:** a create adds one resource to one existing container, so there is
no create-with-parents: to make `a/b/c/`, a caller creates `a/`, then `b/` in it, then `c/` in that,
each with its own `createContainer` (the core does not define creating several levels at once, and a
server that does so on `PUT` is going beyond it).

POST is **not** idempotent: never auto-retry a POST except for the single authentication retry
in §6 (which happens only after a `401`, i.e. when nothing was created).

### 5.4 Updating

| Operation | HTTP | Result |
|---|---|---|
| `update(url, body, contentType, opts)` | `PUT` full replacement (opts: `ifMatch`, `ifNoneMatch`, `links`, `setLinkset` → adds `Prefer: set-linkset` and sends `links` as `Link` headers) | `UpdateResult` |
| `patch(url, patch, opts)` | `PATCH`; `patch` is a `JsonPatch` (`Content-Type: application/json-patch+json`) **or** raw bytes + explicit content type (e.g. `application/sparql-update` when advertised in `Accept-Patch`) (opts: `ifMatch`, `links` + `setLinkset`) | `UpdateResult` |

`UpdateResult`: `status` (200/204), `etag?`, `metadata`, optional body.
**Decision:** the baseline patch format is JSON Patch (RFC 6902) — the 2026-10-05 change; JSON
Merge Patch is not a baseline format.

### 5.5 Deleting

| Operation | HTTP | Result |
|---|---|---|
| `delete(url, opts)` | `DELETE` (opts: `ifMatch`, `recursive` → `Depth: infinity`) | nothing (204) |

A non-empty container without `recursive` yields `409` → `ConflictError`.

### 5.6 Metadata (linksets, RFC 9264)

| Operation | HTTP | Result |
|---|---|---|
| `linksetUrl(resourceUrl)` | `HEAD`, rel=linkset | absolute URI (→ `ProtocolError` if absent) |
| `readLinkset(resourceUrl)` | discover via `HEAD`, then `GET linkset` with `Accept: application/linkset+json` | `LinksetDocument` |
| `updateLinkset(linksetUrl, linkset, opts{ifMatch})` | `PUT` `application/linkset+json` (only works if `Allow` lists PUT; otherwise surfaces `405`) | `UpdateResult` |
| `patchLinkset(linksetUrl, JsonPatch, opts{ifMatch})` | `PATCH` `application/json-patch+json` | `UpdateResult` |
| `descriptionUrl(resourceUrl)` | `HEAD`, rel=describedby | absolute URI (→ `ProtocolError` if absent) |
| `readDescription(resourceUrl, opts)` | discover via `HEAD`, then `GET` the description resource with `Accept: text/turtle` (opts: `accept` replaces it, `headers`) | `Resource` |

lws10-core's Metadata (#323) gives every container and data resource two auxiliary resources, created and
deleted with it: its **linkset resource** (`rel="linkset"`) and its **description resource**
(`rel="describedby"`). The linkset's `linkset`, `describedby` and `https://www.w3.org/ns/lws#storage` links
are read-only (a server rejects a change to them); `type` keeps its LWS type and `up` changes only by a move
(section 5.7); every other relation is the user's, with any anchor. A read returns the whole linkset as `Link`
headers (section 3.1). The description resource holds arbitrary RDF about the resource, as `text/turtle` at
least. `readDescription` returns it as it is (the clients do not parse RDF). It is replaced by
`update(descriptionUrl, turtle, "text/turtle", {ifMatch})`, which works when the server allows `PUT` there;
lws10-core says how a client attaches metadata to a description resource no more than that (issue #322).

`Linkset` model (`application/linkset+json`):
`{"linkset":[{"anchor":"…","<rel>":[{"href":"…","type":"…","title":"…", …}]}]}`
* `Linkset { contexts: List<LinkContext> }`, `LinkContext { anchor, relations: ordered map rel →
  List<LinkTarget{ href, attributes: map<string, JSON> }> }`.
* Helpers: `links()` (flattened `Link`s), `targets(rel)` / `targets(anchor, rel)`, mutating or
  copy-on-write builders `add(anchor, rel, href, attrs)`, `remove(anchor, rel, href?)`, JSON
  round-trip that preserves unknown members. lws10-core requires an explicit `anchor` in every link
  context object, so give `add` one; a context read without one (the drafts before #323) keeps having
  none.
* Relative references. RFC 9264 recommends absolute anchors and targets and names no base for relative
  ones; RFC 8288 never resolves a target against its anchor. Where a client resolves the flattened links,
  it resolves anchors and targets against the linkset's own URL (`LinksetDocument.url`) and never against an
  anchor. Without that URL, it keeps a relative reference as written.
* `LinksetDocument { url (of the linkset resource), etag, linkset, allow, acceptPatch }`.

### 5.7 Moving resources

| Operation | HTTP | Result |
|---|---|---|
| `move(resourceUrl, destinationUrl, opts)` | `readLinkset(resourceUrl)`, then `PATCH` the linkset with `application/json-patch+json` and `If-Match: <the linkset's ETag>` (opts: `ifMatch` overrides it, `headers`) | `MoveResult` |

lws10-core defines no method for a move: a client changes the `up` link in the resource's linkset to
the destination container, and the server moves the resource (and, for a container, everything in
it) atomically. `move` reads the linkset first, as JSON Patch addresses the `up` link by its position
and the conditional request needs the linkset's ETag:

1. The link context is the first whose `anchor` resolves (against the linkset's URL) to `resourceUrl`
   (scheme and host compared case-insensitively, default ports dropped), or the only context when it
   has no `anchor`. Its `up` link is its first `up` target with a string `href`. Without either →
   `ProtocolError`, and nothing is sent. A client MAY pass over a context of the resource that has no
   `up` link for the next one that has (the Rust client does): a linkset can have several with one anchor.
2. The patch is two operations: `test` that `/linkset/{i}/up/{j}/href` still holds the `href` as read
   (the raw string), and `replace` it with `destinationUrl` (absolute). The cases are
   `conformance/fixtures/move.json` (`patches`).
3. `PATCH` the linkset with it, conditional on the linkset's ETag when it had one (lws10-core: clients
   SHOULD make the request conditional). When the request carries no `If-Match`, a client MAY put a `test`
   that `/linkset/{i}/anchor` still holds the anchor as read before the two operations (the Rust client
   does), since another context can have taken that position.

`MoveResult { status, location (absolute URL of the resource after the move), linkset (absolute URL
of its linkset after the move), identifierPreserved (location == resourceUrl), etag?, metadata,
document? (the linkset in a 200's body) }`. A storage that keeps identifiers answers `204` (or `200`
with the linkset): `location` is `resourceUrl`. One that does not answers `200` with the updated
linkset, whose `anchor` is the new identifier, and `Content-Location`, the linkset's new URL:
`location` is the anchor of the body's first context with an `up` link, resolved against
`Content-Location` (else the linkset URL), and `linkset` is `Content-Location`. Without a
`preservesIdentifier: true`, a client MUST rely on this answer for the identifier (the cases are
`move.json`, `responses`).

`move` does not read the storage description: whether the storage allows moves is
`moveCapability()` (section 5.1), which an application checks first. A storage that does not refuses
the patch with a `4xx` (`409` → `ConflictError`), as it does a destination that is not an existing
container, or a container moved into itself or its own descendant. Moving needs delete on the resource
and create in the destination (`403` → `ForbiddenError`).

## 6. Authentication & authorization (OAuth 2.0 token exchange)

### 6.1 Pluggable `Authenticator`

```
Authenticator
  authorize(request)                         // before sending: may add Authorization
  handleChallenge(request, response) -> bool // on 401: obtain credentials; true = retry once
```
The one retry after a handled `401` may need credentials that `authorize` would not send, because the
request URL lies outside the token's scope (section 6.2, step 14). Each language gives the retry its own
hook: `authorizeRetry(request)`, which defaults to `authorize` (C++, Rust, Kotlin, Swift), headers that
`handleChallenge` sets being carried onto the retry (Java, C#), or the challenge handler handing the retry
its credentials (JavaScript's per-request context, Go's request context, Python's `challenge_flow` result,
PHP's authenticator state). Custom authenticators need not use it.

Provided implementations:
* `BearerTokenAuthenticator(token | tokenSupplier)` — send a known access token (optionally only to
  URLs inside a given realm).
* `TokenExchangeAuthenticator(credentialProvider, options)` — the LWS flow below.
Users may implement their own (cookies, DPoP, mTLS…).

### 6.2 LWS flow (`TokenExchangeAuthenticator`)

Since the LWS OAuth Profile of 15 December 2026 (#325) a `401` names the requested resource's protected
resource metadata (RFC 9728), which names the authorization servers, and its *realm URI*, the protection space
the resource belongs to and the audience of a token for it. Before it asks for a token a client MUST check what
the `401` told it against the URL that drew it, and after it has the token it MUST check the token's audience
(LWS OAuth Profile, "Discovery Validation by a Client"): a malicious server could otherwise have it get a token
for another server, and replay it there. The *request URL* below is the URL of the request the `401` answered
(after redirects, the last hop's).

1. A request returns `401`. Pick the first `Bearer` challenge with a `resource_metadata` parameter. If it has
   a `realm`, follow the **realm flow** (steps R1–R8). If it has none, follow the **storage flow** of the
   drafts from 19 October to 14 December 2026 (steps 2–16). If no challenge has `resource_metadata`, but a
   `Bearer` challenge has both `as_uri` and `realm`, follow the **challenge of the drafts before 19 October
   2026** (below). If there is none of these → surface `UnauthorizedError` (with parsed challenges).

**The realm flow** (the LWS OAuth Profile since 15 December 2026). The cases are the `realm-*` cases of
`conformance/fixtures/discovery.json`.

- R1. **Realm:** the `realm` value is an absolute URI (it has a scheme), else `AuthenticationError`. It is
  taken as written, not resolved.
- R2. **Metadata origin, protected resource metadata, metadata resource:** steps 2, 4 and 5 below, unchanged.
  The storage `Link`, if the `401` has one, is not read, and no storage description is fetched (step 6 is gone).
- R3. **Authorization server and its metadata:** steps 7–10 below, with the realm URI in the storage's place
  (the filter is asked `authorizationServerFilter(issuer, realm)`).
- R4. **Subject token:** step 11, with the realm URI as the context's `storage` (the token's audience).
- R5. **Token request:** step 12 with `resource=<the request URL>` (RFC 8707: the URL that drew the `401`,
  absolute, not otherwise normalised). An `invalid_target` error is an `AuthenticationError` like any other.
- R6. **Audience check (client MUST):** step 13, then decode the access token's JWT payload (without verifying
  it). Its `aud` (a string or an array of strings) MUST include the realm URI, compared as the metadata's
  `resource` is in step 5 (scheme and host case-insensitively, a default port dropped, nothing else). A token
  that is not a JWT, has no `aud`, or whose `aud` does not include the realm → `AuthenticationError`; the token
  is neither presented nor cached.
- R7. **Cache and scope:** cache the token per `(issuer, realm)`. Its *scope* is the realm URI taken as a
  directory, as the realm of the drafts before 19 October was: same scheme, host and port, and a path equal
  to the realm's or below it at a `/` boundary (a path not ending in `/` counting as one that does). Retry the
  original request once with the token, as in step 14, even when the request URL lies outside the scope.
  Later requests send it at once to URLs inside its scope (step 15; the longest scope wins), and never
  anywhere else (step 16), save to a URL remembered as below.
- R8. **No reuse without a token request:** a later `401` at a URL outside the scope runs R1–R7 again,
  token request included, even when it names the same realm and issuer, since the authorization server's
  mapping of that URL to the realm is half of the realm binding. Its token replaces the cached one. A `401` to a
  request that carried a cached token (e.g. `error="invalid_token"`) drops that token and runs R1–R7 once.

**The storage flow** (the drafts from 19 October to 14 December 2026, for servers whose challenge has no
`realm`):
2. **Metadata origin (client MUST):** the `resource_metadata` URL (resolved against the request URL)
   has the scheme and authority of the request URL: scheme and host compared case-insensitively, the
   port after the scheme's default is applied (`originChecks` in `responses/oauth.json`). Otherwise →
   `AuthenticationError`, and it is not fetched.
3. **Storage:** the `401`'s first `Link` with rel `https://www.w3.org/ns/lws#storage`, resolved
   against the request URL, is the storage. Without one → `AuthenticationError`.
4. **Protected resource metadata:** `GET` the `resource_metadata` URL with `Accept: application/json`,
   no credentials, following **no redirect**. Anything but a `200` JSON object → `AuthenticationError`.
   Parse it as `ProtectedResourceMetadata { resource, authorizationServers: List<string>, raw }`:
   `resource` a string (RFC 9728), `authorization_servers` a non-empty array of strings (the LWS OAuth Profile
   makes it REQUIRED), else `AuthenticationError` (the cases are `protectedResourceMetadata*` in
   `responses/oauth.json`). Not cached: it describes one resource.
5. **Metadata resource (client MUST):** `resource` is identical to the request URL, compared after
   lower-casing scheme and host and dropping a default port on both, and nothing else (no trailing
   slash, case or percent-encoding leniency; `resourceChecks` in `responses/oauth.json`). Otherwise →
   `AuthenticationError`.
6. **Storage root origin (client MUST):** obtain the storage's description (section 5.1: `GET` with the
   storage description `Accept`, no credentials, following no redirect), and its `StorageRoot`
   service's `serviceEndpoint` has the scheme and authority of the request URL. A description that
   cannot be read or parsed, has no `StorageRoot`, or whose root is on another origin →
   `AuthenticationError`. Descriptions are cached per storage URL for the authenticator's lifetime
   (LWS OAuth Profile: a client can cache a storage description); `clear()` forgets them.
7. **Authorization server:** the first entry of `authorizationServers` that passes the transport
   check (step 8) and the filter (step 9) is the issuer; none → `AuthenticationError`.
8. **Transport security:** the issuer and the token endpoint MUST be `https`, except loopback hosts
   (`localhost`, `127.0.0.1`, `[::1]`) or when the option `allowInsecureHttp` is enabled. (The
   metadata and the storage description carry no credential; they are on the requested origin, or
   named by it.)
9. Optional policy: `authorizationServerFilter(issuer, storage) -> bool` (default: allow). (Security
   note: a malicious storage can name any AS; tokens minted by the self-signed provider are
   audience-bound to that AS, but static OpenID/SAML tokens may not be — use the filter or
   audience-restricted tokens.)
10. **Metadata and token requests never follow a redirect**; a `3xx` there is an
    `AuthenticationError`. A `307`/`308` would carry the subject token, a credential, on to wherever it
    points, past step 8. Fetch AS metadata (RFC 8414 §3.1): for issuer `https://as.example` →
    `https://as.example/.well-known/lws-configuration`; for an issuer with a path
    `https://as.example/t1` → `https://as.example/.well-known/lws-configuration/t1`. The returned
    `issuer` MUST equal the issuer (ignoring one trailing `/`) else `AuthenticationError`. Cache
    metadata per issuer.
11. Ask the `CredentialProvider` for a subject token for this AS
    (`context: { issuer, storage, metadata }`). If metadata has `subject_token_types_supported` and it
    does not contain the provider's token type → `AuthenticationError`.
12. `POST token_endpoint` (`application/x-www-form-urlencoded`):
    `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `resource=<storage>` (the URL of
    step 3, absolute, not otherwise normalised), `subject_token=<token>`,
    `subject_token_type=<type>`. Error responses (RFC 6749 §5.2 `{"error": …}`) →
    `AuthenticationError` carrying `error`, `error_description`.
13. Response: `access_token`, `token_type` (must be `Bearer`, case-insensitive), `expires_in?`.
    Expiry = `expires_in`, else the access token's JWT `exp` (decode payload without verifying), else
    300 s. Cache per `(issuer, storage)`; refresh 30 s before expiry.
14. Retry the original request **once** with `Authorization: Bearer <token>`. The retry carries the
    token even when the request URL lies outside the token's scope (step 15), as that URL has just
    passed the checks. Later requests to URLs outside the scope get no token up front: their `401` runs
    steps 1–14 again, which reuse the cached token for the same issuer and storage without a new
    exchange.
15. **Proactive auth:** later requests send a cached token at once to URLs inside its *scope*: the
    storage URL and the storage root (step 6), each treated as a directory, as a realm was before: same
    scheme, host and port, and a path equal to the scope's or below it (a path not ending in `/`
    counting as one that does). Where several tokens' scopes contain a URL, the longest scope path wins.
    If such a request still gets `401` (e.g. `error="invalid_token"`), run steps 1–14; when they name
    the same issuer and storage, drop the cached token and exchange again, once.
16. Never send a token to a URL outside its scope (also on redirects), except in the retry of step 14.
17. Concurrency: concurrent requests should share one in-flight exchange where practical;
    the token cache must be thread/task-safe.
18. Bodies: the auth retry requires a replayable body. Byte/string bodies are always
    replayable. For streaming bodies, if no token is cached the client may first issue `HEAD`
    on the target (or its container for POST) to establish a token; otherwise surface the 401.

**Decision:** a challenge that fails a check (steps 2–10, R1–R6) is not acted on at all, and in particular a
cached token the request carried is **not** dropped: a storage can hold a resource whose `401` links to
another storage (Touchstone's decoy), and believing it would cost the client a valid token. The client
asks for no token for what that `401` named, and sends none there.

**Fewer requests.** A client MAY also do the following. The Rust client does, and the component built from it:

* *The next challenge.* When the challenge of step 1 fails a check, or no token can be got for it, the next one
  of the same kind is tried, with all the same checks. If none can be followed, the first failure is the error.
* *A missing permission.* A `401` with `error="insufficient_scope"` (RFC 6750 section 3.1) to a request that
  carried a token is surfaced as it is: another token would permit no more.
* *One replacement.* A refused token is replaced at once (R8, step 15), as it can have been revoked. When its
  replacement is refused less than 10 s later, that one is kept, and the `401` is surfaced. Otherwise each request
  for something that is not permitted would cost a token request, at a server that answers `401` instead of `403`.
* *Remembered URLs.* For a bounded number of URLs (4096), the client remembers the issuer and the realm (or the
  storage) that the URL's `401` has led to, once there is a token, and sends the cached token for them at once to
  that very URL. This comes before the scopes of step 15, as the URL itself has named its realm. Both checks of the
  realm binding were made for this URL, so R8 is kept: any other URL outside the scope still gets a token request
  of its own. `clear()` forgets the URLs.

**The challenge of the drafts before 19 October 2026** (`Bearer as_uri="…", realm="…"`, without
`resource_metadata`) is still followed, so that the clients keep working with servers that have not
moved to RFC 9728; a challenge that has `resource_metadata` is never read this way, whatever else it
carries: a challenge with `resource_metadata` and `realm` is the realm flow's. **Realm check (client MUST in
those drafts):** the request URL must be logically contained in
`realm`: same scheme, host and port, and the request path equals the realm path or starts with the
realm path (treated as a directory, i.e. ending in `/`). Otherwise → `AuthenticationError`. Then
`as_uri` is the issuer (steps 8–10), the realm the storage of steps 11–13 (`resource=<realm>`), and the
realm alone the token's scope (step 15). The cases of both are `conformance/fixtures/discovery.json`.

### 6.3 `CredentialProvider` (authentication suites)

```
CredentialProvider
  tokenType: string
  getSubjectToken(context{issuer, storage, metadata}) -> string   (may be async)
                       (storage: the token's audience: the storage, or the realm URI in the realm flow of 6.2)
```
* **`OpenIdCredentials`** (`lws10-authn-openid`): wraps an ID token or a supplier/callback that
  returns a fresh ID token (interactive OIDC login is out of scope — apps use their OIDC
  library). Token type `…:id_token`. The token is passed on as it is: its claims (since the WD of
  3 December 2026, an `aud` that MUST include the client identifier, its `azp`) are the OpenID provider's
  to get right and the authorization server's to check.
* **`SamlCredentials`** (`lws10-authn-saml`): wraps a SAML 2.0 assertion supplier. Token type
  `…:saml2`. The token is the **base64url-encoded** assertion (RFC 8693 §3); a helper encodes
  raw XML.
* **`SelfSignedCredentials`** (`lws10-authn-ssi-cid`, and did:key subjects): signs a JWT per
  request (cached until 60 s before expiry, per audience):
  * header: `{"alg": "<ES256|EdDSA>", "typ": "JWT", "kid": "<kid>"}`
  * claims: `sub = iss = client_id = <agent URI>`, `aud = [<AS issuer>]`, `iat = now`,
    `exp = now + lifetime` (default 300 s), `jti = random UUID`.
  * Algorithms: **ES256 (P-256) required**, **EdDSA (Ed25519) required where the platform
    provides it** (all ten do, via the chosen crypto stacks; Kotlin takes both from the JDK (`SHA256withECDSAinP1363Format`, `Ed25519`); PHP takes ES256 from ext-openssl and Ed25519 from ext-sodium; Swift takes both from swift-crypto, which is CryptoKit on Apple platforms; C# takes Ed25519 from BouncyCastle, as
    .NET 10 has none). ECDSA signatures are JOSE raw
    `r‖s` (64 bytes), never DER.
  * Factories: `forAgent(agentUri, privateKey, kid)` (HTTPS/DID agent whose CID document lists
    the key) and `didKey(privateKey)` (derives the `did:key` identifier and
    `kid = did:key:z…#z…` automatically).
  * Key helpers: generate a P-256 / Ed25519 key pair; import/export JWK (public and private);
    `didKeyFromPublicKey(publicKey)`; `controlledIdentifierDocument(agentUri, publicJwk, kid)`
    producing the CID JSON (`@context` CID v1, `id`, `authentication: [{id: agent#kid, type:
    "JsonWebKey", controller: agent, publicKeyJwk}]`) that the agent must publish.
  * did:key encoding: multibase base58btc (`z` prefix) of multicodec varint prefix + public
    key. P-256: prefix `0x80 0x24` (p256-pub, 0x1200) + 33-byte compressed point → `zDn…`.
    Ed25519: prefix `0xed 0x01` + 32-byte key → `z6Mk…`.

## 7. Notifications

| Operation | HTTP | Result |
|---|---|---|
| `subscribe(serviceUrl, WebhookSubscriptionRequest{topics, inbox, expires?})` | `POST` `application/ld+json; profile="https://www.w3.org/ns/lws/v1"` body, LWS JSON-LD `Accept`, `{"@context":["https://www.w3.org/ns/lws/v1"],"type":"WebhookSubscription","topic":[…],"inbox":"…","expires":"…"}` | `Subscription { type, subscription (absolute URL; fall back to Location), expires?, raw }` (accept 200 or 201) |
| `listSubscriptions(serviceUrl)` | container listing of the endpoint | lazy sequence of `ContainedResource` |
| `getSubscription(url)` | `GET` | `Subscription` (raw JSON preserved) |
| `unsubscribe(url)` | `DELETE` | nothing |

The subscription `serviceUrl` normally comes from `storageDescription.notificationService()`;
clients should check that `subscriptionType` includes `WebhookSubscription` and raise
`UnsupportedError`/`ProtocolError` if not.

**Notification model**: `parseNotification(bytes|string|json) -> Notification`
`Notification { storage, activities: List<Activity>, raw }` (`activity` may be an object or an
array — always expose a list). `Activity { id, types, object: {id, types}, actor?, target?,
origin?, published (date-time + raw), raw }` with `isCreate()/isUpdate()/isDelete()/isMove()`. A
`Move` (lws10-core, for storages that allow moves) has `origin`, the container the resource left,
`target`, the one it joined, and `object`, the resource as it is after the move (`move` in
`responses/notification.json`).
`type` must be `Notification`, else `ProtocolError`.

### 7.1 `WebhookVerifier` (RFC 9421 HTTP Message Signatures + RFC 9530 Content-Digest)

Input: method, full target URL (the **registered inbox URL**, configurable so it works behind
proxies), headers, raw body bytes. Options: `clock` (now), `maxAge` / `clockSkew` (default
300 s), `trustedStorages` (optional allow-list), an `LwsClient` (or fetcher) for retrieving
storage descriptions, key cache TTL (default 10 min).

Algorithm:
1. `Content-Digest` must be present; parse as SF dictionary; recognise `sha-256` and
   `sha-512`; at least one recognised algorithm must be present and **every** recognised one
   must match the body. Otherwise → `SignatureVerificationError`.
2. Parse `Signature-Input` and `Signature` (SF dictionaries). Choose the first label present in
   both whose params include `keyid`.
3. The covered components MUST include `@method`, `@scheme`, `@authority`, `@path`,
   `content-type`, `content-digest`; params MUST include `created` (integer) and `keyid`
   (string). Component identifiers with parameters (`;sf`, `;key`, `;req`, …) → unsupported →
   error. If `expires` is present it must not be in the past. `created` must be within
   `[now - maxAge, now + clockSkew]`.
4. `keyid` MUST be a URL with a fragment. Storage identifier = keyid without fragment. If
   `trustedStorages` is set, the storage identifier must be in it, compared as URLs (scheme and host
   case-insensitively, default ports dropped). An empty list trusts no storage.
5. Fetch the storage description (cache). Its `id` MUST equal the storage identifier.
6. Find the `verificationMethod` whose `id` equals the full keyid, or equals the fragment
   (`#frag` or `frag`), or resolves (relative to the storage id) to the keyid. It MUST be
   referenced from `authentication` (string reference resolved the same way, or embedded
   object with the same id). Use `publicKeyJwk`.
7. Build the signature base (RFC 9421 §2.5): one line per covered component
   `"<name>": <value>` (`@method` uppercased; `@scheme` lower-case; `@authority` lower-case
   host plus `:port` only if non-default; `@path` absolute path, empty → `/`; `@target-uri`,
   `@query` supported too; header fields: all values of that field joined with `, `,
   leading/trailing whitespace trimmed), followed by the final line
   `"@signature-params": <canonical serialisation of the inner list with its params>`.
   Lines are joined with `\n` (no trailing newline).
8. Verify: JWK `EC`/`P-256` → `ecdsa-p256-sha256` (raw `r‖s`); `OKP`/`Ed25519` → `ed25519`;
   `EC`/`P-384` → `ecdsa-p384-sha384` (optional). If the `alg` signature parameter is present
   it must match the key type. On failure with a cached key, refetch the description once
   (key rotation) and retry.
9. Parse the body as a `Notification`; its `storage` MUST equal the storage identifier.
10. Return the verified `Notification` (plus the `keyid` / storage used).

Languages with a natural server abstraction add adapters (Node `Request`/`IncomingMessage`,
Go `http.Handler` middleware, Python ASGI/WSGI-friendly function, Java and Kotlin `HttpExchange`, Rust
`http::Request`).

## 8. Access requests and grants

The LWS Access Requests and Grants (`lws10-access`) defines the services, the documents and their endpoints;
the LWS ODRL Access Profile (`lws10-odrl-profile`) defines the policies in their `access` member. Both were
core's Access Requests and Grants section until the drafts of 3 December 2026. Since 15 December (#324) the
access profile is an ODRL profile, identified by `https://www.w3.org/TR/lws10-odrl-profile/`, and each policy is
an ODRL `Request` (in a request) or `Agreement` (in a grant) made of permissions.

Models (JSON-LD in the LWS profile, `application/ld+json; profile="https://www.w3.org/ns/lws/v1"`, with
`@context: ["https://www.w3.org/ns/lws/v1", "https://www.w3.org/ns/lws/odrl/v1"]`):
* `AccessRequest { id?, types (incl. "AccessRequest"), storage, inbox?, access: List<AccessPolicy>, raw }`
* `AccessGrant { id?, types (incl. "AccessGrant"), storage, inbox?, access: List<AccessPolicy>, raw }`
* `AccessPolicy { types (incl. "Request" or "Agreement"), uid?, profile?, permissions: List<Permission>, raw }`
* `Permission { actions: List<string>, assignee, assigner?, targets: List<AccessTarget>,
  constraints: List<Constraint>, raw }`. `assignee` and `assigner` are URIs; `http://xmlns.com/foaf/0.1/Agent`
  as the assignee is every agent (public access).
* `AccessTarget`: either a single Storage Resource, `{ resource: URI }`, written as the URI string (a container
  as a single resource does not cover its members), or an asset collection, `{ source: URI (a container),
  refinements: List<Constraint> }`, written `{"type": "AssetCollection", "source": …, "refinement": […]}` and
  covering the container and everything in it that satisfies every refinement. A `target` that is one value
  counts as a list of one. Helpers `isCollection()`; factories `AccessTarget.resource(uri)` and
  `AccessTarget.collection(containerUri, refinements…)`.
* `Constraint { leftOperand, operator, rightOperand: JSON }`, which also models a refinement. A `rightOperand`
  that is a URI is a node object `{"id": uri}` (a string `{"@id": …}` reads the same), a plain string is an
  `xsd:string`, and other values are value objects `{"@value": lexical, "type": datatype}`. Factories:
  constraints `purpose(uri)` (`eq`, `{"id"}`), `purposeAnyOf(uris)` (`isAnyOf`, `[{"id"}…]`), `client(id)` (`eq`,
  the client identifier as a string), `notBefore(dateTime)` (`dateTime gteq`) and `notAfter(dateTime)`
  (`dateTime lteq`), both `{"@value": …, "type": "xsd:dateTime"}`; refinements (of an asset collection)
  `format(mediaType)` (`eq`, a string), `formatAnyOf(types)` (`isAnyOf`, strings), `type(uri)` (`eq`, `{"id"}`)
  and `typeAnyOf(uris)` (`isAnyOf`, `[{"id"}…]`).
* Building: a request's policies are typed `Request`, a grant's `Agreement`; every policy gets
  `profile: "https://www.w3.org/TR/lws10-odrl-profile/"`, and a `uid` when the caller gives one. Builders
  validate the required fields: `storage`, ≥1 policy, ≥1 permission per policy, ≥1 action, `assignee`, ≥1
  target, and, in a grant, `assigner` on every permission.
* Reading: a policy of the drafts before 15 December 2026 (`type` `AccessPolicy`, or no `permission` but an
  `action`) reads as a policy of one permission with its `action`, `assignee` and `constraint`, whose targets are
  the URIs of its `target.value` (single resources), and whose `profile` is absent. Written again, such a policy
  takes the new shape: `AccessPolicy` gives way to `Request` or `Agreement`, and it gets the profile (a grant's
  permissions still need an assigner). A policy is written with the document's ODRL type, added when it lacks it;
  a request's policy reused in a grant may keep `Request` beside `Agreement`, which the profile allows as an
  additional type, or lose it (Rust drops the other ODRL type). A `rightOperand` is kept as received, in either shape. The cases are
  `conformance/fixtures/responses/access.json`.

| Operation | HTTP | Result |
|---|---|---|
| `requestAccess(serviceUrl, AccessRequest)` | `POST` `application/ld+json; profile="https://www.w3.org/ns/lws/v1"` | URI of the created request (`Location`) |
| `listAccessRequests(serviceUrl)` | container listing | lazy sequence of `ContainedResource` |
| `getAccessRequest(url)` | `GET` | `AccessRequest` |
| `cancelAccessRequest(url)` | `DELETE` | nothing |
| `grantAccess(serviceUrl, AccessGrant)` | `POST` (as `requestAccess`) | URI of the grant |
| `listAccessGrants(serviceUrl)` | container listing | lazy sequence |
| `getAccessGrant(url)` | `GET` | `AccessGrant` |
| `revokeAccessGrant(url)` | `DELETE` | nothing |

## 9. Type Index and Type Search services

| Operation | HTTP | Result |
|---|---|---|
| `readTypeIndex(serviceUrl or pageUrl)` | `GET`, LWS JSON-LD `Accept` (section 5.2) | `TypeIndexPage { totalItems?, types: List<string>, first/next/prev/last }` |
| `listTypes(serviceUrl)` | follows `next` | lazy sequence of type IRIs |
| `searchTypes(serviceUrl, TypeQuery)` | **`QUERY`** (RFC 10008) with `Content-Type: application/lws-query+json`, LWS JSON-LD `Accept`; body is the filter JSON | `SearchPage` (= `ContainerPage` shape, `type: "ContainerPage"`, items carry at least `id`/`type`; `id` is the page's own URL when the body has none) |
| `searchAll(serviceUrl, TypeQuery)` | `QUERY` first page, then `GET` each opaque `next` link | lazy sequence of `ContainedResource` |
| `acceptedQueryFormats(serviceUrl)` | `OPTIONS`; parse `Accept-Query` (and `Allow`) | list of media types |

`TypeQuery` builder — conjunctive normal form:
* `allOf(t1, t2, …)` → each IRI becomes its own AND group: `"type": ["t1", "t2"]`
* `anyOf(t1, t2, …)` → one OR group: `"type": [["t1", "t2"]]`
* `relation(rel).allOf(...)` / `.anyOf(...)` for indexed descriptive relations (same grammar
  under key `rel`).
* Serialisation: plain JSON (no `@context`). A single-IRI OR group may be serialised as a plain
  string. Client-side validation mirrors server `400` rules: every value must be an absolute
  IRI (has a scheme), and no OR group may be empty. An empty query (`{}`) matches everything.
* A pagination link that has expired → `404`/`410` → `NotFoundError`/`GoneError`; callers
  restart the search.

## 10. Errors

A single hierarchy (or enum / sentinel set) mapping the LWS abstract responses:

| Error | When | LWS abstract response |
|---|---|---|
| `LwsError` (base) | everything below | |
| `HttpError(status, method, url, headers, problem?: ProblemDetails, body text (truncated))` | any non-success status | |
| ├ `BadRequestError` | 400 | |
| ├ `UnauthorizedError` (+ `challenges`) | 401 (after auth handling) | unknown requester |
| ├ `ForbiddenError` | 403 | not permitted |
| ├ `NotFoundError` | 404 | target not found |
| ├ `MethodNotAllowedError` (+ `allow`) | 405 | |
| ├ `NotAcceptableError` | 406 | |
| ├ `ConflictError` | 409 | conflict |
| ├ `GoneError` | 410 | |
| ├ `PreconditionFailedError` | 412 | |
| ├ `UnsupportedMediaTypeError` (+ `acceptPatch`, `acceptQuery`) | 415 | |
| ├ `UnprocessableContentError` | 422 | |
| ├ `NotImplementedError` | 501 | |
| └ `InsufficientStorageError` | 507 | quota exceeded |
| `AuthenticationError` (+ OAuth `error`, `errorDescription`) | token exchange, discovery check, realm check or metadata failures | |
| `ProtocolError` | server response violates the spec (missing Location, wrong media type, bad JSON) | |
| `SignatureVerificationError` | webhook verification failures | |

Other statuses map to the generic `HttpError` (5xx → "unknown error"). Transport errors use the
language's natural mechanism (wrapped in `LwsError` where that is idiomatic).

The details are optional: a `401`, `403` or `404` may come with RFC 9457 problem details (§3.4), or with
none, and `problem` is then absent. **Decision:** a `NotFoundError` reports the status, not a fact about
the storage. A server MAY answer `404` where it would answer `403`, so as not to reveal that a resource
exists to a client that may not access it (core, Summary of HTTP Status Mappings), so a `404` can mean
"not there" or "not yours"; the clients never act on it as proof of absence (they do not create on a
`404`), and neither should a caller that might lack access.
Language mapping: Java unchecked exceptions; TypeScript `Error` subclasses with `status`;
Python exception classes; Rust `enum Error` + `status()` + `is_not_found()`-style helpers;
Go `*HTTPError` + sentinels usable with `errors.Is` (`ErrNotFound`, `ErrConflict`, …) and
`errors.As`; C++ exception classes deriving from `lws::Error : std::runtime_error`; C# exceptions
deriving from `Ebremer.Lws.LwsException` (the 501 one is `HttpNotImplementedException`, so as not to clash
with `System.NotImplementedException`); Swift one `enum LWSError: Error` with a case per class (`.notFound`,
`.preconditionFailed`, …, each carrying the `HTTPError`; `.http`, `.authentication`, `.protocolError`,
`.signatureVerification`, `.transport`, and `.invalidArgument` for caller input); PHP exceptions deriving from
`Ebremer\Lws\Exception\LwsException` (a `\RuntimeException`) named `…Exception` (`NotFoundException`,
`PreconditionFailedException`, `HttpException`, `ProtocolException`, …), with PHP's own `\InvalidArgumentException` for
caller input; Kotlin a sealed hierarchy under `com.ebremer.lws.kotlin.LwsException` (a `RuntimeException`), with the
same `…Exception` names and Kotlin's own `IllegalArgumentException` for caller input; the WebAssembly component one
`error` record whose `error-kind`
names the class (`not-found`, `precondition-failed`, …, `authentication`, `protocol`, `transport`).

## 11. Testing requirements (all languages)

1. Unit tests for every parser (Link, WWW-Authenticate, SF dictionaries, problem details,
   container/storage/notification/linkset/access models, JSON Patch/Pointer, TypeQuery).
2. Tests that load the shared fixtures in `conformance/fixtures/` (see its README) — the same
   inputs and expected outputs for every language, including the RFC 9421 webhook vectors and
   did:key vectors.
3. In-process HTTP tests (mock transport or local server) for every operation, including the
   full `401 → protected resource metadata → storage description → AS metadata → token exchange →
   retry` flow with every case of `conformance/fixtures/discovery.json`, proactive token reuse,
   moves (`conformance/fixtures/move.json`), the description resource (`descriptionUrl`,
   `readDescription`), pagination across ≥3 pages, conditional requests (304, 412), and error mapping.
4. An interop test/example that runs the full scenario in `conformance/scenario.md` against the
   mock server in `testing/mock-server/` when `LWS_TEST_SERVER` is set (skipped otherwise).

## 12. Package identity

| Language | Package | Namespace / module | Min. runtime |
|---|---|---|---|
| Java | `com.ebremer:lws-client:0.1.0` (Maven) | `com.ebremer.lws` (JPMS module `com.ebremer.lws`) | Java 17 |
| JavaScript/TypeScript | `lws-client` (npm, ESM, typed) | `import { LwsClient } from "lws-client"` | Node 20+, modern browsers, Deno, Bun |
| C++ | CMake package `lws-client`, target `lws::client` | `namespace lws` | C++20 |
| Rust | crate `lws-client` | `lws_client` | Rust 1.85 (edition 2024) |
| Go | `github.com/ebremer/lws-client/go` | package `lws` | Go 1.23 |
| Python | `lws-client` (PyPI) | `import lws_client` | Python 3.10 |
| C# | `Ebremer.Lws.Client` (NuGet) | `namespace Ebremer.Lws` | .NET 10 |
| Swift | `lws-client` (SwiftPM; the manifest is the repository's root `Package.swift`) | `import LWS` | Swift 6.0, macOS 13 / iOS 16 / Linux |
| PHP | `ebremer/lws-client` (Composer; the manifest is the repository's root `composer.json`) | `namespace Ebremer\Lws` | PHP 8.2 with ext-curl, ext-openssl, ext-sodium |
| Kotlin | `com.ebremer:lws-client-kotlin:0.1.0` (Maven Central coordinates; built with Gradle) | `com.ebremer.lws.kotlin` | Kotlin 2.2, JDK 17 |
| WebAssembly | `lws_client.wasm`, a WASI 0.2 component | WIT package `ebremer:lws@0.1.0`, world `lws-client` | a component host with `wasi:http` |

All code is MIT licensed; every package manifest declares `MIT` and every source tree points to
the repository root `LICENSE`.

## 13. The WebAssembly component

`wasm/` builds the Rust client for `wasm32-wasip2` into a WASI 0.2 component, so that one client serves
every language that can host components (Wasmtime embeddings, jco for JavaScript). It is the Rust
client, not a port: its behaviour on the wire is the Rust client's, and a change to the Rust client
reaches it by rebuilding. Its interface, [`wasm/wit/lws.wit`](../wasm/wit/lws.wit), follows this
contract:

- **Transport.** On WASI the crate sends requests through the host's `wasi:http/outgoing-handler`
  instead of reqwest (`rust/src/transport/`). The host does TLS and may refuse destinations. `wasi:http`
  follows no redirects, so the client's own redirect handling (re-authorizing every hop, never
  following one from an authorization server) applies unchanged. Request bodies are bytes.
- **Names.** The operations keep the concept names in kebab-case (`discover-storage`,
  `read-container`, `patch-linkset`, `search-all`, …) as functions of the `client` resource, built with
  `client.new(options)`; `options.auth` selects the authenticator of section 6 (`none`, `bearer`,
  `openid`, `saml`, `self-signed`, `did-key`).
- **Values.** URLs are strings, absolute in every result. Typed records carry the results of section 5
  (`metadata`, `read-result`, `page`, `item`, `created`, `updated`, `storage-description`, `subscription`).
  JSON-LD documents (storage descriptions in `raw`, access requests and grants, linksets, notifications)
  cross as JSON text, parsed and checked by the Rust models on the way in. JSON Patch is a list of
  typed `patch-operation`s, a type query a typed `type-query`, both rebuilt with the Rust builders.
- **Lazy sequences** are resources (`items`, `type-iris`) whose `next` fetches pages as needed.
- **Calls are synchronous.** WASI 0.2 exports are; a call blocks until `wasi:http` has the answer.
- **Credentials from the host.** An `openid` or `saml` client takes a fixed subject token, or asks the
  imported `token-source.subject-token` for each exchange (section 6.3's supplier/callback).
- **Webhooks.** The `webhook.verifier` resource is section 7.1's `WebhookVerifier`, fetching storage
  descriptions with a given client.

