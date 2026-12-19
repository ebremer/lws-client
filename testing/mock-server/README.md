# LWS mock server

A zero-dependency, in-memory [Linked Web Storage](https://www.w3.org/TR/lws10-core/) server for
testing LWS clients. It implements the LWS 1.0 core protocol (editor's draft of 18 December 2026) plus the
OAuth Profile, authentication, webhook notification, access request/grant (and ODRL access profile) and type
index/search specifications, and
it is the target of every `lws-client` interop test (see [`conformance/scenario.md`](../../conformance/scenario.md)).

It is a **test tool**: single tenant, in-memory, no persistence, and OpenID Connect / SAML subject
tokens are accepted without signature verification. Do not expose it to untrusted networks.

## Usage

Requires Node.js 20 or later (Node 22+ recommended; the HTTP `QUERY` method must be supported by the
Node HTTP parser) and nothing else.

```sh
node testing/mock-server/server.mjs --port 8787
# LWS mock server listening on http://localhost:8787
```

| Option | Default | Meaning |
|---|---|---|
| `--port <n>` | `8787` | Port to listen on; `0` picks a free port |
| `--host <addr>` | IPv4 + IPv6 loopback | Interface to bind |
| `--base-url <url>` | `http://localhost:<port>` | Public base URL (origin only) used in every URL the server emits |
| `--page-size <n>` | `5` | Page size for containers, the type index and search results |
| `--no-auth` | off | Disable authentication; every request acts as `anonymous` |
| `--legacy-challenge` | off | Answer `401` with the `as_uri`/`realm` challenge of the drafts before 19 October 2026 instead of `resource_metadata` |
| `--storage-challenge` | off | Answer `401` with the challenge of the drafts from 19 October to 14 December 2026: `resource_metadata` without a `realm` |
| `--verbose` | off | Log requests, token exchanges and webhook deliveries |

Programmatic use (for tests):

```js
import { startServer } from "./testing/mock-server/lib/server.mjs";

const server = await startServer({ port: 0, pageSize: 5, auth: true });
console.log(server.url); // http://localhost:<port>
await server.close();
```

Run its own test suite with `npm test` (from this directory) — 122 tests covering every endpoint.

## Layout

| URL | Purpose |
|---|---|
| `{base}/` | Storage description (`application/cid`, or `application/lws+cid` when asked for; public). Storage id is `{base}/` |
| `{base}/root/` | Storage root container |
| `{base}/root/**.meta` | Linkset resource of each storage resource (`/root/notes/.meta`, `/root/notes/a.txt.meta`) |
| `{base}/root/**.desc` | Description resource of each storage resource, `text/turtle` (`/root/notes/.desc`, `/root/notes/a.txt.desc`) |
| `{base}/notifications/` | `NotificationService` (`WebhookSubscription`) |
| `{base}/access/requests/`, `{base}/access/grants/` | `AccessRequestService`, `AccessGrantService` |
| `{base}/types/index`, `{base}/types/search` | `TypeIndexService`, `TypeSearchService` |
| `{base}/.well-known/oauth-protected-resource{path}` | Protected resource metadata (RFC 9728) of the resource at `{base}{path}` |
| `{base}` | Authorization server issuer |
| `{base}/.well-known/lws-configuration` | Authorization server metadata (RFC 8414; also at `/.well-known/oauth-authorization-server`) |
| `{base}/oauth/token`, `{base}/oauth/jwks` | Token endpoint (RFC 8693 token exchange), JWKS |

## Behaviour

### Authentication and authorization

* Everything under `/root/`, `/notifications/`, `/access/` and `/types/` requires a Bearer access
  token. Without a valid one the response is `401` with
  `WWW-Authenticate: Bearer realm="{base}/", resource_metadata="{base}/.well-known/oauth-protected-resource{path}", error="invalid_token"`
  (`{path}` being the request's path and query; the realm, the storage's URI, is the token's audience, as the
  LWS OAuth Profile has it since 15 December 2026) and `Link: <{base}/>; rel="https://www.w3.org/ns/lws#storage"`.
  `OPTIONS` is never authenticated. With `--storage-challenge` the challenge has no `realm`, as in the drafts
  from 19 October to 14 December 2026. With `--legacy-challenge` it is
  `Bearer as_uri="{base}", realm="{base}/", error="invalid_token"`, as in the drafts before 19 October 2026.
* `GET {base}/.well-known/oauth-protected-resource{path}` (public) is the resource's protected resource
  metadata: `{"resource": "{base}{path}", "authorization_servers": ["{base}"], …}`, the `resource` being the
  URL requested, query included.
* Token exchange (`POST /oauth/token`, form encoded): `grant_type` must be
  `urn:ietf:params:oauth:grant-type:token-exchange`; `resource` (RFC 8707) is required: any absolute URL of this
  server's origin without a fragment, the URL requested or the storage `{base}/`, is mapped to the realm `{base}/`,
  which is the access token's `aud`, and anything else is refused with `invalid_target`; `subject_token` and
  `subject_token_type` are required.
  Errors are RFC 6749 §5.2 JSON (`invalid_request`, `invalid_target`, `unsupported_grant_type`).
* Subject token types:
  * `urn:ietf:params:oauth:token-type:jwt` — self-signed credentials (lws10-authn-ssi-cid):
    `alg` must not be `none` (ES256, ES384, EdDSA/Ed25519 accepted); `sub`, `iss` and `client_id`
    must be identical; `aud` must include the issuer `{base}`; `exp` and `iat` are required (60 s skew).
    `did:key` subjects (P-256 and Ed25519) are verified with the key in the identifier (a `kid`, if
    present, must belong to that DID). `http(s)` subjects are dereferenced as a controlled identifier
    document whose `id` must equal the subject; the `kid` selects an `authentication` verification
    method by full id, `#fragment`, bare fragment or `publicKeyJwk.kid`. Documents stored in this
    server's own storage are read directly.
  * `urn:ietf:params:oauth:token-type:id_token` — **test mode**: signature not verified; `sub`, `iss`
    and `azp` (or `client_id`) are required; an `aud` that leaves out that client identifier is rejected
    (the OpenID Connect suite's MUST since 3 December 2026), as is `alg: none`.
  * `urn:ietf:params:oauth:token-type:saml2` — **test mode**: base64url-encoded assertion, signature
    not verified; `NameID` becomes the subject, the `Recipient` the client.
* Access tokens are ES256 `at+jwt` (RFC 9068) with `iss`, `sub`, `client_id`, `aud` (= `{base}/`),
  `exp` (300 s), `iat` and `jti`. The storage validates signature, issuer, an audience that includes
  the storage and the time claims. Any valid token has full access (single tenant).

### Storage resources

* `GET`/`HEAD` on data resources: stored bytes and `Content-Type`, `ETag`, `Last-Modified`,
  `Accept-Ranges: bytes`, `Allow`, `Accept-Patch` (JSON resources), and the whole linkset as `Link`
  headers (lws10-core "Read resource", #323): `linkset` (with `type="application/linkset+json"`),
  `describedby` (with `type="text/turtle"`), `https://www.w3.org/ns/lws#storage`, `type`
  (`lws:DataResource` plus user types), `up`, the user's links, and the user's links anchored elsewhere
  with their `anchor`. Single byte ranges → `206`/`416`. `If-None-Match` / `If-Modified-Since` → `304`.
* Containers return the LWS container representation as JSON-LD in the LWS profile,
  `application/ld+json; profile="https://www.w3.org/ns/lws/v1"` (the profile always named), the one media type the drafts require, and,
  as the same document, as `application/lws+json` (the earlier drafts' type) and `application/json` for a client
  that prefers them, selected via `Accept` (`Vary: Accept`); anything else → `406`. A data resource member lists its
  one representation, `representations: [{"format", "size"}]`. Every member carries its exposed metadata
  (below). Item ids are path-absolute references (`/root/notes/a.txt`), as in the spec
  examples, so clients must resolve them. Listings with more members than the page size are paginated
  with `?page=N` and `first`/`last`/`next`/`prev` links (relative references).
* `POST` to a container creates a resource: `Link: <https://www.w3.org/ns/lws#Container>; rel="type"`
  creates a container (body ignored), otherwise a data resource with the request `Content-Type`
  (default `application/octet-stream`). `Slug` (RFC 5023, percent-decoded) is sanitised to
  `[A-Za-z0-9._-]`, may not end in `.meta` or `.desc`, and is made unique (`hello.txt` → `hello-1.txt`).
  Other `Link` headers become user-managed metadata (extra `rel="type"` links become resource types; an
  `anchor`, resolved against the new resource's URL, puts a link in a context of its own; `up`,
  `linkset`, `describedby`, storage and pagination relations are ignored). Response: `201`, absolute
  `Location`, metadata `Link`s, `ETag`.
* `PUT` replaces a data resource (`404` if missing, `405` on containers); `PATCH` accepts only
  `application/json-patch+json` (`415` + `Accept-Patch` otherwise) on JSON resources (`415` for
  non-JSON), with RFC 6902 semantics: malformed patch → `400`, failed `test`/missing path → `409`.
  `If-Match`, `If-None-Match` and `If-Unmodified-Since` → `412`. `Prefer: set-linkset` with `Link`
  headers also replaces (PUT) or extends (PATCH) the linkset and returns `Preference-Applied`.
* `DELETE` removes a resource with its linkset and description resources; a non-empty container needs `Depth: infinity`
  (`409` otherwise, `400` for other `Depth` values); the root cannot be deleted (`405`).

### Linksets

`GET`/`HEAD` return `application/linkset+json` (lws10-core "Linkset resource", #323). The first context
object's `anchor` is the absolute resource URL. It holds the server-managed links: `linkset`,
`describedby` and `https://www.w3.org/ns/lws#storage` (read-only), `type` (the LWS type first, then the
user's types) and `up` (absent on the root), followed by the user's relations. The user's links anchored
elsewhere follow it, one context per anchor. The response has `Allow: GET, HEAD, PUT, PATCH` and
`Accept-Patch: application/json-patch+json`. `PUT` (`application/linkset+json`) replaces the linkset
and `PATCH` (JSON Patch on the linkset document) modifies it. Both are conditional (`412`), and their
result must be a valid linkset (`422` otherwise) with one context for the resource. The constraints:

* A read-only link that changes is refused with `409`, and so is one a `PATCH` removes. A `PUT` that
  leaves one out keeps it, as it keeps `up`; this is a decision of this server, as lws10-core says
  only that a modification is refused.
* The LWS type stays: removing it in a `PATCH`, or giving the other LWS type, → `409`.
* A context anchored elsewhere cannot have a server-managed relation (`up`, `linkset`, `describedby`,
  storage) → `409`.

`type` relations in the resource's context are its user types.

### Storage description

Its services name the specifications they implement in `conformsTo` (lws10-core "Specification Versions", since
18 December 2026): `StorageRoot` `https://www.w3.org/TR/lws10-core/`, `NotificationService`
`https://www.w3.org/TR/lws10-notifications-webhook/`, and the access services the ODRL access profile's URL. The type
index and search services name none, since `lws10-index` defines no URI of its own. Neither capability names one, so
both follow the `StorageRoot` service's version.

### Description resources

Each resource's description resource (lws10-core "Auxiliary description resource") is at its path plus
`.desc`. It is created with the resource, empty, and deleted with it. `GET`/`HEAD` give `text/turtle`
(`406` for an `Accept` without it), with `ETag`, `Last-Modified`, and `304` on a match.
`Allow: GET, HEAD, PUT, OPTIONS`. `PUT` with `text/turtle` replaces it, and is conditional (`412`); any
other media type → `415`. A body this server's Turtle parser does not read → `400`. That parser covers
directives, IRIs, prefixed names, literals, numbers, booleans, blank nodes and collections.

The storage description describes `{"type": "ExposedMetadata", "properties":
["http://purl.org/dc/terms/title", "http://www.w3.org/ns/dcat#keyword"]}`. A container listing gives
each member the objects of those predicates in its description, for triples whose subject is the
member. Each predicate is a member named by its full IRI. Its value is a string, an
`{"@value", "@language"}` or `{"@value", "@type"}` object, or an `{"@id"}` object, or an array of them
when there are several. Triples about the resource are kept when it moves, so a moved member keeps
its exposed metadata.

### Moving resources

The storage description describes
`{"type": "MoveResource", "appliesTo": ["DataResource", "Container"], "preservesIdentifier": false}`. A
linkset update whose `up` names another container moves the resource, and a container with everything
in it (lws10-core "Moving Resources"):

* The destination must be an existing container of this storage, not the resource itself or below it,
  without a member of the same name; a patch that removes `up`, an `up` on the root, or more than one
  `up` target are refused too. Each → `409`.
* The move is atomic. Paths are identifiers here, so the resource gets a new one: the answer is `200`
  with the updated linkset (its `anchor` the new URL), `Content-Location` its new path
  (`/root/archive/note.txt.meta`), and its `ETag`. Both containers' listings change.
* Requests for the old URLs, the linkset's and those of a moved container's members included, get `301`
  with the new `Location`.
* Subscriptions whose topic covered the resource before or after the move get one `Move` activity
  (`origin` the former container, `target` the new one, `object` the resource after the move); topics
  that named the moved resource follow it.

### Notifications (Webhook suite)

* `POST /notifications/` with `application/ld+json; profile="https://www.w3.org/ns/lws/v1"` (or `application/lws+json`, `application/json`; anything else → `415`
  with `Accept-Post`)
  `{"type":"WebhookSubscription","topic":[…],"inbox":"…","expires":"…"}` → `200`, `Location` and
  `{"@context", "type", "subscription", "topic", "inbox", "expires"}`. Topics must be existing
  resources of this storage; `expires` defaults to 24 h. `GET /notifications/` lists the caller's
  subscriptions as an LWS container; `GET`/`DELETE` manage one subscription (private to its creator).
* Every create (`Create`, `target` = container), content or linkset update (`Update`), move (`Move`,
  see above) and delete (`Delete`, `origin` = former container) is delivered to the inboxes of subscriptions covering the
  resource (container topics are recursive). Several activities produced by one request (e.g. a
  recursive delete) are batched into one envelope with an `activity` array.
* Deliveries are `POST`s with `Content-Type: application/ld+json; profile="https://www.w3.org/ns/lws/v1"`, `Content-Digest: sha-256=…`
  (RFC 9530) and an RFC 9421 signature over
  `("@method" "@scheme" "@authority" "@path" "content-type" "content-digest")` with `created`,
  `keyid="{base}/#webhook-key"` and `alg="ecdsa-p256-sha256"`. The key is published in the storage
  description's `verificationMethod` and referenced from `authentication`. Failed deliveries are
  retried twice (after 250 ms and 1 s).

### Access requests and grants

`POST` (JSON-LD in the LWS profile, or `application/lws+json`) to `/access/requests/` or `/access/grants/` validates the document
(`@context` includes the LWS context, `type` includes `AccessRequest`/`AccessGrant`, `storage` equals
`{base}/`, a non-empty `access` array of policies) and returns `201` + `Location`; the stored document gains
an `id`. A policy follows the LWS ODRL Access Profile (since 15 December 2026): `type` `Request` in a request
or `Agreement` in a grant, an optional URI `uid`, `profile` `https://www.w3.org/TR/lws10-odrl-profile/`, and a
non-empty `permission` array, each with actions from `read`/`modify`/`create`/`delete`, a URI `assignee`, a URI
`assigner` (required in a grant), one or more targets (a URI, or an `AssetCollection` with a URI `source` and
optional `refinement`s) and optional `constraint`s. A policy of the earlier shape (`type` `AccessPolicy`, with
its own actions, `assignee`, `target` and `constraint`s) is still taken. The access services' `conformsTo` is
the profile's URL. `GET` lists (LWS container) or reads, `DELETE`
cancels/revokes. Creating a grant notifies the grant's `inbox`, or the inboxes of access requests for
the same assignee, with a signed `Create` notification.

### Type index and type search

* `GET /types/index` → `TypeIndex` of the distinct types (intrinsic `lws:Container` /
  `lws:DataResource` plus user types), paginated with absolute `?page=N` links,
  `Cache-Control: private`.
* `OPTIONS /types/search` → `204`, `Allow: OPTIONS, QUERY`, `Accept-Query: application/lws-query+json`.
* `QUERY /types/search` with an `application/lws-query+json` filter (conjunctive normal form over
  `type` and descriptive relations stored in linksets; structural relations are not indexed and
  unknown relations match nothing) → `ContainerPage` with absolute ids. Errors: missing
  `Content-Type` → `400`; other formats → `415` + `Accept-Query`; unacceptable `Accept` → `406`;
  malformed filters, empty groups and non-absolute IRIs → `400`; more than 32 groups / 128 IRIs →
  `422`. Results are snapshotted and paginated through opaque `?cursor=` links (`GET`), bound to the
  requesting subject and valid for 10 minutes; unknown or expired cursors → `404`.

### Errors and CORS

Errors are RFC 9457 `application/problem+json`. Requests carrying `Origin` get permissive CORS
headers (including preflight for `QUERY` and exposure of `Link`, `Location`, `ETag`,
`WWW-Authenticate`, `Accept-Patch`, `Accept-Query`, …) so browser clients can be tested too.

## License

MIT — see the repository [LICENSE](../../LICENSE).
