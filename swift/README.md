# LWS Client for Swift

A client for the [W3C Linked Web Storage (LWS) Protocol 1.0](https://www.w3.org/TR/lws10-core/) and its companion
specifications, as of the drafts of 14 December 2026 (`w3c/lws-protocol` dee55cc: the core editor's draft of
14 December 2026, which is the Working Draft of 3 December with its new Metadata section, and the LWS OAuth Profile):
discovery, resources and containers, linkset metadata and description resources, moving resources between containers, authorization server discovery through OAuth 2.0 protected resource metadata (RFC 9728) and
OAuth 2.0 token exchange (the LWS OAuth Profile, `lws10-oauth`) with the OpenID Connect / SAML 2.0 / self-signed
(controlled identifier, `did:key`) authentication suites, webhook notifications with RFC 9421 signature verification,
access requests and grants, and the type index / type search services.

* Swift 6 (language mode 6, strict concurrency); macOS 13, iOS 16, tvOS 16, watchOS 9, visionOS 1, and Linux
* `async throws` operations that honour task cancellation; listings are lazy `AsyncSequence`s; options and models are
  `Sendable` values; errors are one `LWSError` enum
* `URLSession` underneath (FoundationNetworking on Linux), behind a pluggable `HTTPTransport`; one dependency,
  [swift-crypto](https://github.com/apple/swift-crypto), which is CryptoKit on Apple platforms, for ES256 and EdDSA
* SwiftPM package `lws-client`, library product and module `LWS`
* MIT licensed (see [`../LICENSE`](../LICENSE))

## Install

The package is this repository. SwiftPM takes a package from a git repository only when its manifest is at the
root, so [`Package.swift`](../Package.swift) is there and points into `swift/`:

```swift
// Package.swift
dependencies: [
    .package(url: "https://github.com/ebremer/lws-client.git", from: "0.1.0"),
],
targets: [
    .target(name: "MyApp", dependencies: [.product(name: "LWS", package: "lws-client")]),
]
```

In Xcode: *File › Add Package Dependencies…*, `https://github.com/ebremer/lws-client.git`, product `LWS`. Until a
`0.1.0` tag exists, depend on a branch (`branch: "main"`) or a local checkout (`.package(path: "../lws-client")`).

## Quickstart

```swift
import Foundation
import LWS

// A did:key agent signs its own credential; the client exchanges it for access tokens on demand.
let me = try SelfSignedCredentials.didKey(.generateP256())
let client = LWSClient(authenticator: TokenExchangeAuthenticator(credentials: me))

let storage = try await client.discoverStorage(URL(string: "https://storage.example/root/")!)
let root = try storage.storageRoot()

let folder = try await client.createContainer(in: root, options: CreateOptions(slug: "notes"))
let note = try await client.createText(in: folder.location, text: "Hello, LWS!", options: CreateOptions(slug: "hello.txt"))

let r = try await client.read(note.location)
print(r.text, r.etag ?? "")

// Optimistic concurrency: throws LWSError.preconditionFailed if someone changed it meanwhile.
_ = try await client.update(note.location, body: Data("Hello again".utf8), contentType: "text/plain", options: UpdateOptions(ifMatch: r.etag))

let profile = try await client.createJSON(in: folder.location, json: ["name": "Alice", "age": 30], options: CreateOptions(slug: "profile.json")).location
_ = try await client.patch(profile, patch: JSONPatch().replace("/age", 31).add("/city", "Boston"))

for try await item in client.listContainer(folder.location) {   // lazy, follows rel="next"
    print(item.id, item.format ?? "")
}

try await client.delete(folder.location, options: DeleteOptions(recursive: true))   // Depth: infinity
```

Runnable versions live in [`Examples/`](Examples): `Quickstart`, `SelfSignedAuth` and `WebhookReceiver`
(`swift run Quickstart http://localhost:8787/root/` at the repository root).

## API at a glance

| Area | API |
|---|---|
| Client | `LWSClient(options: LWSClientOptions(transport:, authenticator:, userAgent:, defaultHeaders:, timeout:, maxRedirects:))`, `LWSClient(authenticator:)`, `withAuthenticator(_:)`; every operation takes options with `headers` and `timeout` |
| Discovery | `discoverStorage(_:)`, `getStorageDescription(_:)` → `StorageDescription` (`storageRoot()`, `notificationService`, `typeSearchService`, `service(_:)`, `verificationMethod(_:)`, `moveCapability` (`MoveCapability`: `appliesTo`, `preservesIdentifier`, `movesDataResources`, `movesContainers`), `exposedMetadataCapability` (`ExposedMetadataCapability`: `properties`, `exposes(_:)`), …) |
| Read | `head`, `read` (`ReadOptions`: `accept`, `range` (`.bytes(0...99)`, `.from(n)`, `.suffix(n)`), `ifNoneMatch`, `ifModifiedSince`, `prefer`; a `304` is `notModified`), `readContainer`, `listContainer` (`PagedSequence`, an `AsyncSequence`) |
| Write | `create(in:body:contentType:options:)`, `createText(in:text:)`, `createJSON(in:json:)`, `createJSON(in:value:)` (any `Encodable`), `createContainer(in:)` (`CreateOptions`: `slug`, `links`, `types`), `update` (`UpdateOptions`: `ifMatch`, `ifNoneMatch`, `links`, `setLinkset`), `patch` (`JSONPatch` or any advertised format), `delete` (`recursive`) |
| Metadata | `linksetURL`, `readLinkset`, `readLinksetResource`, `updateLinkset`, `patchLinkset`; `Linkset` value (`links`, `links(base:)`, `targets`, `adding`, `removing`); `JSONPointer`; `descriptionURL`, `readDescription` (the description resource, `text/turtle`) |
| Move | `move(_:to:options:)` (`MoveOptions`: `ifMatch`) → `MoveResult` (`location`, `linkset`, `identifierPreserved`, `etag`, `document`) |
| Auth | `Authenticator` (`authorize`, `handleChallenge`, `authorizeRetry`); `TokenExchangeAuthenticator` (`TokenExchangeOptions`: `allowInsecureHttp`, `authorizationServerFilter`, `transport`, `refreshMargin`, `timeout`; `accessToken(issuer:storage:)`, `clear()`); `BearerTokenAuthenticator` (a token or a supplier, optional realm); `ProtectedResourceMetadata`, `AuthorizationServerMetadata` |
| Auth suites | `OpenIDCredentials`, `SAMLCredentials`, `SelfSignedCredentials.forAgent(_:key:keyID:)` / `.didKey(_:)` (ES256, EdDSA); `SigningKey` / `VerificationKey` (generate, JWK import and export), `DIDKey`, `ControlledIdentifierDocument`, `JWT` |
| Notifications | `subscribe`, `listSubscriptions`, `getSubscription`, `unsubscribe`; `Notification.parse`; `WebhookVerifier` (RFC 9421 + RFC 9530) |
| Access | `requestAccess`, `listAccessRequests`, `getAccessRequest`, `cancelAccessRequest`, `grantAccess`, `listAccessGrants`, `getAccessGrant`, `revokeAccessGrant`; `AccessRequest`, `AccessGrant`, `AccessPolicy`, `AccessTarget`, `Constraint` factories |
| Type index / search | `readTypeIndex`, `listTypes`, `searchTypes` (HTTP `QUERY`), `searchAll`, `acceptedQueryFormats`; `TypeQuery` value (`allOf`, `anyOf`, `relation(_:)`) |
| HTTP primitives | `LinkHeader`/`Link` (RFC 8288), `WWWAuthenticate`/`AuthChallenge`, `StructuredFields` (RFC 8941/9651), `ProblemDetails` (RFC 9457), `Slug`, `HTTPHeaders` |
| JSON | `JSONValue` (with literals) and `JSONObject`, which keeps member order, so documents round-trip unchanged |
| Low level | `request(_:_:body:contentType:options:)` sends any method through the authentication and redirect pipeline |

Constants are grouped in caseless enums: `Vocabulary` (namespaces, contexts, type matching), `LinkRelation`,
`ResourceType`, `MediaType`, `ServiceType`, `CapabilityType`, `SubscriptionType`, `TokenType`, `AccessAction`, `ConstraintOperand`,
`ConstraintOperator`, `Prefer`, `ActivityType`. Every returned URL is absolute.

Containers, subscriptions, access requests and grants and the index services' pages are JSON-LD in the LWS profile,
`application/ld+json; profile="https://www.w3.org/ns/lws/v1"` (`MediaType.lwsJSONLD`), and the storage description
is `application/cid` (`MediaType.cid`). The client sends request bodies in the profile and asks for it first; it still
reads `application/lws+json` and `application/lws+cid` (`MediaType.lwsJSON`, `MediaType.lwsCID`, deprecated), the
media types of the drafts before 23 November 2026. A listed data resource describes its `representations`
(`Representation`: `format`, `size`); `ContainedResource.format` and `size` are the first one's, and a member of the
earlier drafts, with a `format` of its own, reads as one representation. A storage that describes an
`ExposedMetadata` capability may copy properties of a member's description resource into its listing:
`ContainedResource.properties` holds the members named by absolute IRIs, in order, with their JSON-LD values as
received, and `property(_:)` reads one (`item.property("http://purl.org/dc/terms/title")`).

## Metadata

```swift
let meta = try await client.head(note)
print(meta.linkset, meta.describedBy, meta.parent, meta.types)   // the resource's own links
let description = try await client.readDescription(note)          // text/turtle, returned as it is
_ = try await client.update(try await client.descriptionURL(note), body: Data(turtle.utf8), contentType: MediaType.turtle)
```

lws10-core gives every container and data resource a linkset resource (`rel="linkset"`) and a description resource
(`rel="describedby"`, `LinkRelation.describedBy`): arbitrary RDF about it, as `text/turtle` at least. The linkset's
`linkset`, `describedby` and storage links are read-only; `type` keeps its LWS type and `up` changes only by a move;
every other relation is the user's, with any anchor. A read returns the whole linkset as `Link` headers, so
`ResourceMetadata.links` holds every link as received while `link(_:)`, `links(_:)` and the accessors by relation
(`linkset`, `describedBy`, `parent`, `storage`, `types`, a page's `next`, …) take only the resource's own: those without
an `anchor`, or anchored at the resource (`Link.isOwn(of:base:)`), which for a `201 Created` is the new resource at
`Location`. In a linkset document a relative `href` is resolved against the document's URL, never against its context's
`anchor` (`LinksetDocument.links`, `Linkset.links(base:)`). The client does not parse RDF.

## Errors

Every error the client throws is an `LWSError`:

| Case | Meaning |
|---|---|
| `.badRequest`, `.unauthorized`, `.forbidden`, `.notFound`, `.methodNotAllowed`, `.notAcceptable`, `.conflict`, `.gone`, `.preconditionFailed`, `.unsupportedMediaType`, `.unprocessableContent`, `.notImplemented`, `.insufficientStorage` | the status of the same name; each carries the `HTTPError` (`status`, `method`, `url`, `headers`, `problem`, `body`, `challenges`, `allow`, `acceptPatch`, `acceptQuery`) |
| `.http(HTTPError)` | any other error status (5xx: the LWS "unknown error") |
| `.authentication(AuthenticationError)` (`message`, `error`, `errorDescription`, `status`) | a discovery check (protected resource metadata, storage root), the realm, HTTPS, filter or issuer checks failed, or the token exchange was refused |
| `.protocolError(String)` | the server response violates the specification |
| `.signatureVerification(String)` | a webhook delivery failed verification |
| `.transport(TransportError)` (`message`, `isTimeout`, `underlying`) | no response: connection failure or timeout |
| `.invalidArgument(String)` | a URL that is not absolute http(s), an invalid type query, key or policy |

```swift
do {
    _ = try await client.read(url)
} catch LWSError.notFound {
    print("no such resource")
} catch let e as LWSError where e.httpError != nil {
    print(e.status ?? 0, e.httpError?.problem?.title ?? e.description)
}
```

Cancelling the task throws `CancellationError`. `error.status` and `error.httpError` work across the cases.

## Authentication

```swift
// OpenID Connect: hand over the ID token your OIDC library obtained (or a closure that returns a fresh one).
let oidc = TokenExchangeAuthenticator(credentials: OpenIDCredentials(idToken: idToken))

// SAML 2.0: the assertion is base64url-encoded for the token exchange.
let saml = TokenExchangeAuthenticator(credentials: SAMLCredentials.fromXML(assertionXML))

// A self-signed agent with an HTTPS identifier: publish this document at the agent URL.
let key = SigningKey.generateEd25519()
let agent = URL(string: "https://bot.example/id")!
let cid = ControlledIdentifierDocument.create(agent: agent, key: key.publicKey, kid: "key-1")
let bot = TokenExchangeAuthenticator(
    credentials: SelfSignedCredentials.forAgent(agent, key: key, keyID: "https://bot.example/id#key-1"),
    options: TokenExchangeOptions(authorizationServerFilter: { issuer, _ in issuer.host?.hasSuffix(".example") == true }))

// Keep an identity across runs: persist key.jwk (secret) and reload it with SigningKey(jwk:).
```

The flow: a `401` names the resource's protected resource metadata (`WWW-Authenticate: Bearer
resource_metadata="…"`, RFC 9728) and links to its storage (`rel="https://www.w3.org/ns/lws#storage"`). Before it
asks for a token the authenticator checks, in this order, that the metadata URL is on the requested origin, that the
metadata's `resource` is the requested URL itself, and that the storage description puts the storage root on the
requested origin; the first of the metadata's `authorization_servers` that uses HTTPS (loopback hosts excepted, or
`allowInsecureHttp` for tests) and passes the filter is the issuer, whose `issuer` metadata must match. The token is
requested for the storage (`resource=<storage>`), cached per issuer and storage, and sent ahead to URLs inside the
storage and its root (the longest scope wins). The retry of the request that drew the `401` carries it even outside
that scope, as its URL has just passed the checks; a later `401` outside the scope runs the checks again and reuses
the cached token without a second exchange. Storage descriptions are kept until `clear()`; protected resource
metadata, which describes one resource, is read each time. The `as_uri`/`realm` challenge of the drafts before
19 October 2026 is still followed: the realm must contain the request URL, and is the token's resource and scope.

Security behaviour: every check comes before a cached token is touched, so a decoy `401` cannot evict a working
token. Discovery and metadata requests carry no credentials, and they and the token request never follow
redirects: a `3xx`, or a response from another URL than the one requested, is an authentication error. Storage
requests follow redirects in the client (at most 10), authorizing each hop for its own URL, so a token never leaves
its scope but in that retry; an explicit `Authorization` header survives same-origin redirects only. `POST` is never sent twice except
for the one retry after a handled `401`. `TokenExchangeAuthenticator` is an actor: concurrent requests share one
in-flight exchange per issuer and storage.

## Moving resources

```swift
guard let move = storage.moveCapability, move.movesDataResources else { return }   // no MoveResource: not allowed
let moved = try await client.move(note.location, to: archive)   // reads the linkset, patches its up link (If-Match)
if !moved.identifierPreserved { print("now at", moved.location, "metadata at", moved.linkset) }
```

lws10-core moves a resource by a change of its `up` link: `move` reads the resource's linkset and sends a JSON Patch
that tests the current `up` target and replaces it with the destination, conditional on the linkset's ETag
(`MoveOptions.ifMatch` overrides it). A storage that keeps identifiers answers `204`; one that does not answers `200`
with the linkset under the new identifier, which `MoveResult.location` reports. A refused move (a storage without
`MoveResource`, a destination that is not a container, a container moved into itself) is `LWSError.conflict`.

## Webhooks

```swift
let verifier = WebhookVerifier(options: WebhookVerifierOptions(
    client: client,                         // fetches the storage description (the signing keys)
    trustedStorages: [storage.id]))         // when set (even empty), the signing storage must be in it
let v = try await verifier.verify(method: "POST", url: registeredInboxURL, headers: headers, body: body)
for a in v.notification.activities { print(a.types, a.object.id) }
```

Verify against the inbox URL as registered, not the URL a reverse proxy forwarded to: `@scheme`, `@authority` and
`@path` are signed. Any server can host the inbox (Vapor, Hummingbird, SwiftNIO…): pass the method, the registered
URL, the request headers (`HTTPHeaders`) and the body bytes. [`Examples/WebhookReceiver`](Examples/WebhookReceiver)
receives deliveries with a few lines of sockets.

## Transports

`LWSClientOptions.transport` and `TokenExchangeOptions.transport` take any `HTTPTransport`:

```swift
public protocol HTTPTransport: Sendable {
    func send(_ request: HTTPRequest) async throws -> HTTPResponse
}
```

The default, `URLSessionTransport`, owns a private `URLSession` (from `.ephemeral`, cookies and caching off) whose
delegate refuses every redirect. A transport must not follow redirects. On Linux, FoundationNetworking ignores a
per-task delegate, which is why the session-level one is used. The client's `timeout` is a hard limit on each request.

## Build and test

At the repository root (where `Package.swift` is):

```sh
swift build                                          # library, tests, examples and the driver adapter
swift test                                           # 96 tests (Swift Testing); the interop scenario is skipped
LWS_TEST_SERVER=http://localhost:8787 swift test     # also runs ../conformance/scenario.md against the mock server
```

Start the mock server first with `node testing/mock-server/server.mjs --port 8787` (Node 22+). The tests load the
shared fixtures in [`../conformance/fixtures`](../conformance/fixtures) (Link and `WWW-Authenticate` parsing,
structured fields, JSON Patch, type queries, did:key and JWT vectors, all 13 RFC 9421 webhook vectors, response
models, moves) and run every operation against an in-process fake transport, including the full
`401 → protected resource metadata → storage description → AS metadata → token exchange → retry` flow with every
case of `discovery.json` and its security checks. The interop test receives the signed notification on a local
socket inbox and verifies it, and moves a resource.

The [driver](../driver) adapter, which speaks `touchstone-driver/1`, is the root package's `lws-driver-adapter-swift`
product. Check it against the mock server, which is on plain http:

```sh
swift build -c release --product lws-driver-adapter-swift
LWS_DRIVER_INSECURE_HTTP=1 node driver/adapters/check.mjs -- .build/release/lws-driver-adapter-swift
```

For a binary that needs only the system libcurl, add `--static-swift-stdlib`; with Swift 6.4 also add
`--build-system native` (the default build system does not link FoundationNetworking statically).

## License

MIT — see [LICENSE](../LICENSE).
