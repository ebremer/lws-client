# Interop scenario

Every client ships an interop test (or example program) that runs this scenario against the
mock server in [`testing/mock-server`](../testing/mock-server). It is skipped unless the
environment variable `LWS_TEST_SERVER` is set to the server's base URL (e.g.
`http://localhost:8787`).

```sh
node testing/mock-server/server.mjs --port 8787        # prints: LWS mock server listening on http://localhost:8787
LWS_TEST_SERVER=http://localhost:8787 <language test command>
```

## Mock server layout

| URL | Purpose |
|---|---|
| `{base}/` | storage description (`application/cid`, public); storage id is `{base}/` |
| `{base}/root/` | storage root container |
| `{base}/notifications/` | `NotificationService` (`WebhookSubscription`) |
| `{base}/access/requests/`, `{base}/access/grants/` | `AccessRequestService`, `AccessGrantService` |
| `{base}/types/index`, `{base}/types/search` | `TypeIndexService`, `TypeSearchService` |
| `{base}/.well-known/oauth-protected-resource{path}` | protected resource metadata (RFC 9728) of `{base}{path}` |
| `{base}` | authorization server issuer; metadata at `{base}/.well-known/lws-configuration` |
| `{base}/oauth/token`, `{base}/oauth/jwks` | token endpoint (token exchange), JWKS |

Everything except the storage description, AS metadata, protected resource metadata, JWKS and token
endpoint requires a Bearer access token: unauthenticated requests get `401` +
`WWW-Authenticate: Bearer realm="{base}/", resource_metadata="{base}/.well-known/oauth-protected-resource{path}", error="invalid_token"`
and `Link: <{base}/>; rel="https://www.w3.org/ns/lws#storage"` (the LWS OAuth Profile since 15 December 2026: the
metadata, RFC 9728, names `{base}` as the authorization server; the token request's `resource` is the URL
requested, which the authorization server maps to the realm `{base}/`, the token's `aud`).
The token endpoint accepts self-signed JWTs (`urn:ietf:params:oauth:token-type:jwt`, verified
for `did:key` subjects and for HTTP(S) subjects whose controlled identifier document is
reachable), and — in test mode — unverified ID tokens and SAML assertions. Container listings
are paginated with a page size of 5 (`--page-size`). Webhooks are signed (RFC 9421,
`ecdsa-p256-sha256`) with a key published in the storage description. The storage describes a
`MoveResource` capability for data resources and containers, with `preservesIdentifier: false`: a
moved resource gets a new URL, answered `200` with its linkset and `Content-Location`. Its `StorageRoot`,
notification and access services name the specifications they implement in `conformsTo`.

Every resource at `{path}` has a linkset resource at `{path}.meta` and a description resource at `{path}.desc`
(lws10-core Metadata). The linkset lists the read-only `linkset`, `describedby` and storage links, `type` and
`up`, then the user's links; every read answers with all of them as `Link` headers. The description is
`text/turtle`, empty at first, and replaced with `PUT`. The storage describes an `ExposedMetadata` capability
for `http://purl.org/dc/terms/title` and `http://www.w3.org/ns/dcat#keyword`: a listing gives each member
the values of those predicates in its description, with the member as subject.

## Steps

Use a unique container name per run: `interop-<lang>-<unix millis>`.

1. **Authenticate + discover.** Build a client with `TokenExchangeAuthenticator(
   SelfSignedCredentials.didKey(<new P-256 key>))`. `discoverStorage("{base}/root/")` → the
   storage description; assert `storageRoot() == {base}/root/` and that the notification,
   access request/grant, type index and type search services are present, and that
   `moveCapability()` moves data resources and containers and has `preservesIdentifier == false`, and that
   `exposedMetadataCapability()` exposes `http://purl.org/dc/terms/title`. The `StorageRoot` service's
   `conformsTo` includes `https://www.w3.org/TR/lws10-core/`, and so does `moveCapability()`'s, which names none of
   its own; the notification service's includes `https://www.w3.org/TR/lws10-notifications-webhook/`.
   The first authenticated request goes through the protected resource metadata, the
   discovery checks and the audience check of the contract's realm flow (section 6.2).
2. **Create a container** in the root with slug `interop-<lang>-<millis>` → `C`.
3. **Create text**: `create(C, "Hello, LWS!", "text/plain", slug "hello.txt")` → `H`.
4. **Read** `H`: body `Hello, LWS!`, ETag present, `isDataResource()`, `parent == C`,
   `linkset` present, `describedBy` present, `storage == {base}/`.
5. **Conditional read** with `ifNoneMatch = etag` → not modified (no error).
6. **Update** `H` with `ifMatch = etag` → `Hello again`; a second update with the *old* ETag →
   `PreconditionFailed` error.
7. **Create JSON** `{"name":"Alice","age":30}` as `application/json`, slug `profile.json`,
   extra type `https://schema.org/Person` → `P`. **Patch** with JSON Patch
   `replace /age 31`, `add /city "Boston"`; read back and compare.
8. **Linkset and description**: `readLinkset(P)`; `patchLinkset` adding
   `license → https://creativecommons.org/licenses/by/4.0/` to the first context, the resource's (an `add` of
   `/linkset/0/license` with `[{"href": …}]`, with `ifMatch`); read again and find the link, and `head(P)`
   has it as `link("license")`. Then `descriptionUrl(H)` equals step 4's `describedBy`; `update` it with
   `<H> <http://purl.org/dc/terms/title> "Greeting" .` as `text/turtle`; `readDescription(H)` is `text/turtle`
   and contains `Greeting`.
9. **Pagination**: create six more small text resources in `C` (8 members total).
   `readContainer(C)` → `totalItems == 8`, a `next` link; `listContainer(C)` yields 8 items
   with absolute ids including `H` and `P`, and `H`'s `property("http://purl.org/dc/terms/title")` is
   `"Greeting"` (exposed metadata).
10. **Type index / search**: `listTypes` includes `https://schema.org/Person`;
    `searchAll(TypeQuery.allOf("https://schema.org/Person"))` includes `P`;
    `acceptedQueryFormats` includes `application/lws-query+json`.
11. **Notifications** (languages with an easy local HTTP listener): start an inbox at
    `http://127.0.0.1:<port>/inbox`; `subscribe(notificationService, topics [C], inbox)`;
    update `H`; within 5 s receive a POST; verify it with `WebhookVerifier` (inbox URL as
    registered, `trustedStorages = [{base}/]`); expect an `Update` activity whose object is
    `H`. `listSubscriptions` contains the subscription; `unsubscribe`. Languages without a
    listener still subscribe, list and unsubscribe.
12. **Access requests/grants** (ODRL policies, lws10-odrl-profile): `requestAccess` with one `Request`
    policy of one permission (assignee = the agent's did:key, action `read`, target the asset collection of
    `C`, purpose constraint) → URL; `getAccessRequest` round-trips (its policy has the profile's URL and that
    target); `listAccessRequests` contains it; `grantAccess` (the same permission as an `Agreement`, with the
    agent's did:key as the assigner) → URL; `getAccessGrant`; `revokeAccessGrant`; `cancelAccessRequest`.
13. **Move**: create a container `D` in `C` (slug `archive`) and a text resource `M` in `C` (slug
    `move-me.txt`, body `Move me`); `move(M, D)` → the result's `location` is `D` + `move-me.txt`,
    `identifierPreserved` is false, and `linkset` is the new location + `.meta`. Reading the new
    location gives `Move me`; `listContainer(D)` holds it, and `listContainer(C)` no longer holds `M`.
    `move(C, D)` (a container into its own descendant) → `Conflict` error.
14. **Delete**: `delete(C)` without recursion → `Conflict` error; `delete(C, recursive)` →
    success; `read(H)` → `NotFound` error.
