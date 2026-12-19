# lws-client for Go

A Go client for the W3C **Linked Web Storage (LWS)** protocol — the LWS 1.0 core protocol plus the
OpenID Connect, SAML 2.0 and self-signed (Controlled Identifier / `did:key`) authentication suites,
Webhook notifications, access requests/grants and the Type Index / Type Search services — targeting
the W3C LWS Working Group specifications as of 2026-12-18 (`w3c/lws-protocol` commit `e72696c`: the
core protocol's editor's draft of 18 December 2026, which gives metadata a section of its own, with
linksets, description resources and exposed metadata, and in which a storage names the specification
versions it implements; the LWS OAuth Profile, whose `401` names a realm,
the access token's audience; and the LWS ODRL Access Profile, whose policies are ODRL Requests and
Agreements).

* Zero dependencies — only the Go standard library (`net/http`, `encoding/json`, `crypto/*`, `iter`).
* `context.Context` on every network call, lazy pagination with `iter.Seq2`, `errors.Is` /
  `errors.As`-friendly errors.
* Transparent OAuth 2.0 token exchange, found through protected resource metadata (RFC 9728) and
  the discovery and audience checks of the LWS OAuth Profile (`lws10-oauth`), with per-realm token
  caching and single-flight refresh.
* RFC 9421 / RFC 9530 webhook signature verification with an `http.Handler` helper.
* MIT licensed.

Requires Go 1.23 or later.

```sh
go get github.com/ebremer/lws-client/go
```

```go
import lws "github.com/ebremer/lws-client/go"
```

## Quickstart

```go
ctx := context.Background()

// Self-signed did:key credentials (lws10-authn-ssi-cid). The client exchanges them for access
// tokens automatically whenever the storage answers 401.
key, _ := lws.GenerateP256Key()
creds, _ := lws.NewDIDKeyCredentials(key, nil)
client := lws.NewClient(lws.WithAuthenticator(lws.NewTokenExchangeAuthenticator(creds, nil)))

storage, err := client.DiscoverStorage(ctx, "https://storage.example/root/")
if err != nil {
	log.Fatal(err)
}
root, _ := storage.StorageRoot()

// Create a container and a resource (the server assigns the final URI; Slug is a hint).
notes, _ := client.CreateContainer(ctx, root, lws.Slug("notes"))
note, _ := client.Create(ctx, notes.Location, strings.NewReader("milk\neggs\n"), "text/plain",
	lws.Slug("shopping.txt"))

// Read, then update conditionally.
res, _ := client.Read(ctx, note.Location)
fmt.Println(res.Text(), res.ETag, res.Parent)
_, err = client.Update(ctx, note.Location, strings.NewReader("milk\n"), "text/plain", lws.IfMatch(res.ETag))
if errors.Is(err, lws.ErrPreconditionFailed) {
	// someone else changed it
}

// JSON + JSON Patch (the LWS baseline patch format).
p, _ := client.CreateJSON(ctx, notes.Location, map[string]any{"name": "Alice", "age": 30},
	lws.Types("https://schema.org/Person"))
client.Patch(ctx, p.Location, lws.JSONPatch{}.Replace("/age", 31))

// Iterate over every member across all pages.
for item, err := range client.ListContainer(ctx, notes.Location) {
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(item.ID, item.Format, item.Size)
}

// Move a resource into another container, if the storage moves resources. A storage that does
// not keep identifiers gives it a new URL.
if move, ok := storage.MoveCapability(); ok && move.MovesDataResources() {
	archive, _ := client.CreateContainer(ctx, root, lws.Slug("archive"))
	moved, err := client.Move(ctx, note.Location, archive.Location)
	if err == nil {
		fmt.Println(moved.Location, moved.IdentifierPreserved)
	}
}

// Delete recursively.
client.Delete(ctx, notes.Location, lws.Recursive())
```

## API overview

### Client and options

| Constructor / option | Purpose |
|---|---|
| `lws.NewClient(opts ...Option) *Client` | safe for concurrent use |
| `WithHTTPClient(*http.Client)`, `WithAuthenticator(Authenticator)`, `WithUserAgent(string)`, `WithHeader(k, v)`, `WithTimeout(d)` | client options |

Per-call options (`...CallOption`): `Slug`, `Types`, `Links`, `IfMatch`, `IfNoneMatch`,
`IfModifiedSince`, `Accept`, `ByteRange`, `Prefer`, `SetLinkset`, `Recursive`, `Header`.
Each method documents the options it honours.

### Operations

| Area | Methods |
|---|---|
| Discovery | `DiscoverStorage(ctx, resourceURL)`, `GetStorageDescription(ctx, storageURL)` → `*StorageDescription` (`StorageRoot()`, `Service(type)`, `NotificationService()`, `AccessRequestService()`, `AccessGrantService()`, `TypeIndexService()`, `TypeSearchService()`, `Capability(type)`, `MoveCapability()` → `MoveCapability` (`AppliesTo`, `PreservesIdentifier`, `MovesDataResources()`, `MovesContainers()`), `ExposedMetadataCapability()` → `ExposedMetadataCapability` (`Properties`, `Exposes(iri)`), `VerificationMethod(id)`); `ConformsTo` of a service, a capability, `MoveCapability` and `ExposedMetadataCapability` |
| Read | `Head`, `Read` (→ `*Resource`, `NotModified` on 304), `ReadStream`, `ReadContainer` (→ `*ContainerPage`), `ListContainer` / `ListContainerPages` (`iter.Seq2`); a `ContainedResource` lists its `Representations` (`Format`, `Size`), and its `Format` and `Size` are the first one's; its `Properties` are the exposed metadata (members named by absolute IRIs, as raw JSON), and `Property(iri)` finds one |
| Write | `Create`, `CreateJSON`, `CreateContainer` (→ `*CreateResult`), `Update` (PUT), `Patch` (`JSONPatch`), `PatchRaw`, `Delete` |
| Metadata | `LinksetURL`, `ReadLinkset`, `ReadLinksetAt` (→ `*LinksetDocument`), `UpdateLinkset`, `PatchLinkset`; `Linkset` model with `Links`, `Targets`, `TargetsFor`, `Add`, `Remove`; `DescriptionURL`, `ReadDescription` (→ `*Resource`, `text/turtle` unless `Accept` says otherwise) for the description resource |
| Move | `Move(ctx, resourceURL, destinationURL)` (→ `*MoveResult`: `Location`, `Linkset`, `IdentifierPreserved`, `ETag`): reads the linkset and patches its `up` link, conditionally on its ETag; `MovePatch` builds that patch |
| Notifications | `Subscribe`, `SubscribeWebhook`, `ListSubscriptions`, `GetSubscription`, `Unsubscribe`; `ParseNotification` (activities with `IsCreate()`, `IsUpdate()`, `IsDelete()`, `IsMove()`); `WebhookVerifier` (`Verify`, `VerifyRequest`, `Handler`) |
| Access | `RequestAccess`, `ListAccessRequests`, `GetAccessRequest`, `CancelAccessRequest`, `GrantAccess`, `ListAccessGrants`, `GetAccessGrant`, `RevokeAccessGrant`; ODRL policies (`AccessPolicy{Types, UID, Profile, Permissions}`) built with `NewAccessRequest`, `NewAccessGrant`, `NewAccessPolicy(permissions...).WithUID(...)`, `NewPermission(assignee, actions...).WithTargets(...).WithAssigner(...).WithConstraints(...)`; targets `ResourceTarget(uri)`, `CollectionTarget(container, refinements...)`; constraint helpers `PurposeConstraint`, `ClientConstraint`, `NotBefore`, `NotAfter`, refinement helpers `FormatConstraint`, `FormatAnyOf`, `TypeConstraint`, `TypeAnyOf` |
| Type index/search | `ReadTypeIndex`, `ListTypes`, `SearchTypes` (HTTP `QUERY`), `SearchPage`, `SearchAll`, `AcceptedQueryFormats`; `NewTypeQuery().AnyOf(...).AllOf(...).RelationAnyOf(rel, ...)` |

A storage names the specifications it implements, and their versions, in the `conformsTo` of its services
and capabilities (lws10-core since 18 December 2026), as URIs: `SpecCore` for the `StorageRoot` service,
`SpecWebhook` for a notification service, `ODRLProfile` for the access services. Ignore the ones you do not
recognise. A `MoveCapability` or `ExposedMetadataCapability` that names none has the `StorageRoot` service's.
The list is empty for a storage of the earlier drafts, and the client refuses neither:

```go
root, _ := storage.Service(lws.ServiceStorageRoot)
core := slices.Contains(root.ConformsTo(), lws.SpecCore)
```

Containers, subscriptions, access requests and grants and index pages are JSON-LD in the LWS profile
(`MediaLWSJSONLD`, `application/ld+json; profile="https://www.w3.org/ns/lws/v1"`): the client sends
it and asks for it first, then for `application/lws+json`, the media type of the drafts before
23 November 2026, which it still reads, as it does `application/json`. Storage descriptions are asked
for as `application/cid` (`MediaCID`), then `application/lws+cid`. A listed member of the earlier
drafts, with a `format` and `size` of its own, reads as one representation.

A read returns the resource's whole linkset as `Link` headers, links anchored at other resources
included. `ResourceMetadata.Links` keeps every one; `Link(rel)`, `LinksWithRel(rel)` and the fields
`Linkset`, `DescribedBy`, `Parent`, `Storage` and `Types` (and a page's `First`/`Next`/`Prev`/`Last`)
take only the resource's own: those without an `anchor`, or anchored at the resource
(`Link.IsOwn`), which for a `201 Created` is its `Location`, the created resource. In a linkset, `linkset`, `describedby` and the storage link are read-only; read
the linkset, change the copy and put it back, rather than build one from nothing. The description
resource holds arbitrary RDF about the resource; replace it with `Update(ctx, url, body,
lws.MediaTurtle)` where the storage allows it.

### Authentication

| Type | Suite / purpose |
|---|---|
| `TokenExchangeAuthenticator` | LWS flow: 401 challenge (`realm`, `resource_metadata`) → protected resource metadata (RFC 9728) → AS metadata (`/.well-known/lws-configuration`) → RFC 8693 token exchange for the URL requested → audience check against the realm → retry; cached per (issuer, realm); options `AllowInsecureHTTP`, `AuthorizationServerFilter(issuer, realm)`, `HTTPClient`, `Clock` |
| `BearerTokenAuthenticator` | a known access token (optionally scoped to a realm) |
| `OpenIDCredentials` | OpenID Connect ID tokens (`urn:ietf:params:oauth:token-type:id_token`) |
| `SAMLCredentials` | SAML 2.0 assertions (`…:saml2`), `EncodeSAMLAssertion` |
| `SelfSignedCredentials` | self-signed JWTs (`…:jwt`), ES256 / EdDSA: `NewSelfSignedCredentials(agentURI, key, kid, opts)`, `NewDIDKeyCredentials(key, opts)` |

Key helpers: `GenerateP256Key`, `GenerateEd25519Key`, `JWK` (`PublicKey`, `PrivateKey`),
`JWKFromPublicKey`, `JWKFromPrivateKey`, `DIDKeyFromPublicKey`, `PublicKeyFromDIDKey`,
`DIDKeyVerificationMethod`, `NewControlledIdentifierDocument`, `SignJWT`, `VerifyJWT`, `DecodeJWT`.

Implement the two-method `Authenticator` interface for anything else (cookies, DPoP, mTLS …).

#### What happens on a 401

A resource server answers `401` with `WWW-Authenticate: Bearer realm="…", resource_metadata="…"` (the
LWS OAuth Profile since 15 December 2026). Before it asks for a token, the `TokenExchangeAuthenticator`
checks what the `401` told it against the URL that drew it (the LWS OAuth Profile's "Discovery
Validation by a Client"): the realm is an absolute URI; the metadata URL has the requested URL's scheme
and authority (`SameOrigin`); and the protected resource metadata (`FetchProtectedResourceMetadata`,
`ProtectedResourceMetadata`) names exactly that URL (`SameResource`). The first of the metadata's
`authorization_servers` that is `https` (or loopback, or `AllowInsecureHTTP`) and passes the filter is
asked for a token whose `resource` is the URL requested (RFC 8707). The token's `aud` must then include
the realm, or the token is neither presented nor cached. The retry of the request carries the token,
even to a URL outside the realm, as that URL has just passed the checks; later requests send it ahead
only to URLs inside the realm, and nowhere else (not across redirects either), and a `401` outside the
realm asks for a token of its own. None of these requests follows a redirect. A `401` that fails a check
gets an `*AuthenticationError`, no token request, and does not cost the client the token it has.

From servers of the drafts from 19 October to 14 December 2026, whose challenge has `resource_metadata`
and no realm, the flow of those drafts is followed: the `401` links to the storage
(`https://www.w3.org/ns/lws#storage`), whose root, read from its description (cached until
`ClearTokens`), must be on the requested origin; the token's `resource` is the storage, and it is sent
ahead to URLs inside the storage and its root.

From servers of the drafts before 19 October 2026, which send `Bearer as_uri="…", realm="…"` and no
`resource_metadata`, the challenge is still followed: the realm must contain the requested URL
(`RealmContains`), and is then the token's `resource` and the only place it is sent.

### Access requests and grants

Each policy of an access request is an ODRL `Request`, and each policy of a grant an `Agreement`, made of
permissions (the LWS ODRL Access Profile, `lws10-odrl-profile`). A target is one resource
(`ResourceTarget`) or a container with everything in it, optionally narrowed by refinements
(`CollectionTarget`); a grant's permissions name their assigner:

```go
permission := lws.NewPermission("https://id.example/agent", lws.ActionRead).
	WithTargets(lws.CollectionTarget(photos, lws.FormatAnyOf("image/jpeg", "image/png"))).
	WithConstraints(lws.PurposeConstraint("https://purpose.example/research"),
		lws.NotAfter(time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)))
reqURL, err := client.RequestAccess(ctx, reqSvc.ServiceEndpoint,
	lws.NewAccessRequest(storage.ID, lws.NewAccessPolicy(permission)))
```

Policies of the drafts before 15 December 2026 (`AccessPolicy`, with their own action, assignee and
target) still decode, as one permission each, and are written again in the new shape.

### Webhook receiver

```go
verifier := lws.NewWebhookVerifier(&lws.WebhookVerifierOptions{
	TrustedStorages: []string{storage.ID},
})
http.Handle("/inbox", verifier.Handler("https://receiver.example/inbox",
	func(ctx context.Context, n *lws.VerifiedNotification) {
		for _, a := range n.Notification.Activities {
			log.Println(a.Types, a.Object.ID)
		}
	}))
sub, _ := client.SubscribeWebhook(ctx, storage, lws.WebhookSubscriptionRequest{
	Topics: []string{notes.Location},
	Inbox:  "https://receiver.example/inbox",
})
```

The verifier checks `Content-Digest`, the covered components, the `created` window, resolves the
`keyid` against the storage description (which must list the key under `authentication`), verifies
ES256/Ed25519 signatures, refetches once on key rotation and checks that the notification's
`storage` matches the signing storage.

### Errors

Non-2xx responses return `*lws.HTTPError` (`StatusCode`, `Header`, `Problem` (RFC 9457),
`Challenges`, `Allow()`, `AcceptPatch()`, `AcceptQuery()`), which matches the sentinels
`ErrBadRequest`, `ErrUnauthorized`, `ErrForbidden`, `ErrNotFound`, `ErrMethodNotAllowed`,
`ErrNotAcceptable`, `ErrConflict`, `ErrGone`, `ErrPreconditionFailed`, `ErrUnsupportedMediaType`,
`ErrUnprocessableContent`, `ErrNotImplemented`, `ErrInsufficientStorage` via `errors.Is`.
Other failures: `*AuthenticationError` (OAuth `Code`/`Description`; also a failed discovery or realm
check), `*ProtocolError`, `*SignatureVerificationError`.

## Examples

```sh
node ../testing/mock-server/server.mjs --port 8787      # in another terminal
go run ./examples/quickstart -url http://localhost:8787/root/
go run ./examples/selfsigned -url http://localhost:8787/root/ -key agent.jwk
go run ./examples/webhook    -url http://localhost:8787/root/ -listen 127.0.0.1:9000
```

## Build and test

```sh
go vet ./...
go test ./...                    # unit + shared conformance fixtures (../conformance/fixtures), discovery.json through the authenticator
go test -race ./...              # requires cgo
LWS_TEST_SERVER=http://localhost:8787 go test -run TestInterop -v .   # interop scenario
```

## License

MIT — see [LICENSE](../LICENSE).
