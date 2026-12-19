# LWS Client for Java

A client for the [W3C Linked Web Storage (LWS) Protocol 1.0](https://www.w3.org/TR/lws10-core/) and
its companion specifications, as they stand in the drafts of 18 December 2026 (`w3c/lws-protocol`
`e72696c`, the core editor's draft of 18 December 2026): discovery and the specification versions a storage names, resources and containers,
linkset metadata and description resources, moving resources between containers, authorization server discovery through OAuth
2.0 protected resource metadata (RFC 9728) and OAuth 2.0 token exchange for the realm of a `401` with the OpenID Connect /
SAML 2.0 / self-signed (controlled identifier, `did:key`) authentication suites, webhook
notifications with RFC 9421 signature verification, access requests and grants with the ODRL access profile, and the
type index / type search services.

* Java 17+ (uses records and sealed types; picks virtual threads automatically on Java 21+)
* `java.net.http.HttpClient` underneath; one runtime dependency: Jackson databind
* JPMS module `com.ebremer.lws`
* MIT licensed (see [`../LICENSE`](../LICENSE))

## Install

```xml
<dependency>
  <groupId>com.ebremer</groupId>
  <artifactId>lws-client</artifactId>
  <version>0.1.0</version>
</dependency>
```

Gradle: `implementation("com.ebremer:lws-client:0.1.0")`. Until the artifact is published, build it
locally with `mvn install` from this directory.

## Quickstart

```java
import com.ebremer.lws.*;
import com.ebremer.lws.auth.*;
import com.ebremer.lws.patch.JsonPatch;

// A did:key agent signs its own credential; the client exchanges it for access tokens on demand.
SelfSignedCredentials me = SelfSignedCredentials.didKey(KeyPairs.generateP256());
LwsClient client = LwsClient.builder()
        .authenticator(TokenExchangeAuthenticator.of(me))
        .build();

StorageDescription storage = client.discoverStorage(URI.create("https://storage.example/root/"));
URI root = storage.storageRoot();

CreateResult folder = client.createContainer(root, CreateOptions.slug("notes"));
CreateResult note = client.create(folder.location(), Body.of("Hello, LWS!"), "text/plain",
        CreateOptions.slug("hello.txt"));

Resource r = client.read(note.location());
System.out.println(r.text() + " " + r.etag().orElseThrow());

// Optimistic concurrency: throws PreconditionFailedException if someone changed it meanwhile.
client.update(note.location(), Body.of("Hello again"), "text/plain", UpdateOptions.ifMatch(r.etag().get()));

URI profile = client.createJson(folder.location(), Map.of("name", "Alice", "age", 30),
        CreateOptions.slug("profile.json")).location();
client.patch(profile, JsonPatch.builder().replace("/age", 31).add("/city", "Boston").build());

client.listContainer(folder.location())            // lazy Stream, follows rel="next" pages
      .forEach(item -> System.out.println(item.id() + " " + item.format().orElse("")));

// Moving changes the resource's up link; unless the storage keeps identifiers, it gets a new URL.
if (storage.moveCapability().map(m -> m.movesDataResources()).orElse(false)) {
    URI archive = client.createContainer(folder.location(), CreateOptions.slug("archive")).location();
    MoveResult moved = client.move(note.location(), archive);
    System.out.println(moved.location() + (moved.identifierPreserved() ? " (same URL)" : " (new URL)"));
}

client.delete(folder.location(), DeleteOptions.recursive());   // Depth: infinity
```

Runnable versions live in [`src/examples/java`](src/examples/java/com/ebremer/lws/examples):
`Quickstart`, `SelfSignedAuth` and `WebhookReceiver`.

## Features

| Area | API |
|---|---|
| Discovery | `discoverStorage(resource)`, `getStorageDescription(storage)` → `StorageDescription` (`storageRoot()`, `notificationService()`, `typeSearchService()`, `moveCapability()`, `exposedMetadataCapability()`, …), whose services and capabilities have `conformsTo()` |
| Read | `head`, `read` (conditional `304` → `notModified()`, byte ranges), `readStream`, `readContainer`, `listContainer` (lazy `Stream`); a `ContainedResource` lists its `representations()` (`Representation`: `format()`, `size()`), and its `format()` and `size()` are the first one's; its `properties()` and `property(iri)` are the exposed metadata a listing carries |
| Write | `create`, `createJson`, `createContainer` (identity hint via `Slug`, extra types and links), `update` (PUT), `patch` (JSON Patch or any advertised format), `delete` (recursive) |
| Metadata | `linksetUrl`, `readLinkset`, `readLinksetResource`, `updateLinkset`, `patchLinkset`; immutable `Linkset` model; `JsonPointer` escaping; `descriptionUrl`, `readDescription` (the description resource, `text/turtle`); `ResourceMetadata.describedBy()` |
| Move | `move(resource, destination)` (a JSON Patch of the `up` link, conditional on the linkset's ETag) → `MoveResult` (`location()`, `linkset()`, `identifierPreserved()`); `StorageDescription.MoveCapability` (`appliesTo()`, `preservesIdentifier()`, `movesDataResources()`, `movesContainers()`) |
| Auth | pluggable `Authenticator`; `TokenExchangeAuthenticator` (401 with a realm → protected resource metadata (RFC 9728) → `/.well-known/lws-configuration` → RFC 8693 token exchange for the URL requested → the token's `aud` checked against the realm → retry, token cache, the discovery and HTTPS checks; the challenges of earlier drafts too); `ProtectedResourceMetadata`; `BearerTokenAuthenticator` |
| Auth suites | `OpenIdCredentials`, `SamlCredentials`, `SelfSignedCredentials` (ES256 / EdDSA, `did:key`); `KeyPairs`, `Jwk`, `DidKey`, `ControlledIdentifiers`, `Jwt` |
| Notifications | `subscribe`, `listSubscriptions`, `getSubscription`, `unsubscribe`; `Notification` model; `WebhookVerifier` (RFC 9421 + RFC 9530) and `HttpExchangeWebhooks` adapter |
| Access | `requestAccess`, `listAccessRequests`, `getAccessRequest`, `cancelAccessRequest`, `grantAccess`, `listAccessGrants`, `getAccessGrant`, `revokeAccessGrant`; ODRL policies (`AccessPolicy` of `Permission`s, `AccessTarget.resource` / `AccessTarget.collection`, `Constraint` factories), `AccessGrant.approving(request, assigner)` |
| Type index / search | `readTypeIndex`, `listTypes`, `searchTypes` (HTTP `QUERY`), `searchAll`, `acceptedQueryFormats`; `TypeQuery` builder |
| Async | `headAsync`, `readAsync`, `readContainerAsync`, `createAsync`, `createContainerAsync`, `updateAsync`, `patchAsync`, `deleteAsync`, `moveAsync`, `discoverStorageAsync`, `getStorageDescriptionAsync` |
| Parsers | `LinkHeader` (RFC 8288), `WwwAuthenticate`, `StructuredFields` (RFC 8941/9651), `ProblemDetails` (RFC 9457) |

A storage names the specifications it implements, and their versions, in the `conformsTo()` of its services and
capabilities (lws10-core since 18 December 2026), as URIs: `Lws.SPEC_CORE` for the `StorageRoot` service,
`Lws.SPEC_WEBHOOK` for a notification service, `Lws.ODRL_PROFILE` for the access services. Ignore the ones you do not
recognise. A `MoveCapability` or `ExposedMetadataCapability` that names none has the `StorageRoot` service's. The list
is empty for a storage of the earlier drafts, and the client refuses neither:

```java
boolean core = storage.service(Lws.Service.STORAGE_ROOT).orElseThrow().conformsTo().contains(Lws.SPEC_CORE);
```

Containers, subscriptions, access requests and grants and index pages are JSON-LD in the LWS profile
(`Lws.MediaType.LWS_JSONLD`, `application/ld+json; profile="https://www.w3.org/ns/lws/v1"`): the client
sends it and asks for it first, then for `application/lws+json`, the media type of the drafts before
23 November 2026, which it still reads, as it does `application/json`. Storage descriptions are asked for
as `application/cid` (`Lws.MediaType.CID`), then `application/lws+cid`, and read whatever their media type.
A listed member of the earlier drafts, with a `format` and `size` of its own, reads as one representation.

A read returns the resource's whole linkset as `Link` headers (lws10-core since 14 December 2026), links that a
user anchored at another resource included. `ResourceMetadata.links()` keeps every link as received;
`link(rel)`, `links(rel)` and the accessors by relation (`linkset()`, `describedBy()`, `parent()`, `storage()`,
`types()`, a page's `next()` …) take only the resource's own: those without an `anchor`, or anchored at the
resource itself (`LinkHeader.isOwn`). Each resource also has a description resource (`rel="describedby"`), RDF
about it as `text/turtle`: `readDescription` returns it as it is, and `update(descriptionUrl, body,
Lws.MediaType.TURTLE, options)` replaces it where the storage allows. A storage with an `ExposedMetadata`
capability (`exposedMetadataCapability()`, whose `properties()` are IRIs) copies those properties of each
member's description into its listings, where `ContainedResource.property(iri)` reads them as JSON-LD values.

## Errors

All exceptions are unchecked and extend `LwsException`:

| Exception | Meaning |
|---|---|
| `HttpStatusException` (`status()`, `problem()`, `headers()`) | any error status; subclasses `BadRequestException` 400, `UnauthorizedException` 401 (`challenges()`), `ForbiddenException` 403, `NotFoundException` 404, `MethodNotAllowedException` 405 (`allow()`), `NotAcceptableException` 406, `ConflictException` 409, `GoneException` 410, `PreconditionFailedException` 412, `UnsupportedMediaTypeException` 415 (`acceptPatch()`, `acceptQuery()`), `UnprocessableContentException` 422, `NotImplementedException` 501, `InsufficientStorageException` 507 |
| `AuthenticationException` (`error()`) | a discovery check (the realm, protected resource metadata, storage root, or the realm of an older challenge), the HTTPS or issuer check, the token exchange, or the token's audience check failed |
| `LwsProtocolException` | the server response violates the specification |
| `SignatureVerificationException` | a webhook delivery failed verification |
| `LwsTransportException` | I/O failure, timeout or interruption |

## Authentication

```java
// OpenID Connect: hand over the ID token your OIDC library obtained.
TokenExchangeAuthenticator oidc = TokenExchangeAuthenticator.of(OpenIdCredentials.from(() -> currentIdToken()));

// SAML 2.0: the assertion is base64url-encoded for the token exchange.
TokenExchangeAuthenticator saml = TokenExchangeAuthenticator.of(SamlCredentials.ofXml(assertionXml));

// Self-signed agent with an HTTPS identifier: publish this document at the agent URL.
KeyPair keys = KeyPairs.generateEd25519();
ObjectNode cid = ControlledIdentifiers.document(URI.create("https://bot.example/id"), keys.getPublic(), "key-1");
TokenExchangeAuthenticator bot = TokenExchangeAuthenticator.builder(
        SelfSignedCredentials.forAgent(URI.create("https://bot.example/id"), keys.getPrivate(), "key-1"))
    .authorizationServerFilter((issuer, realm) -> issuer.getHost().endsWith(".example"))   // optional allow-list
    .build();
```

The flow (the LWS OAuth Profile, `lws10-oauth`, "Authorization", since 15 December 2026): a `401` carries
`WWW-Authenticate: Bearer realm="…", resource_metadata="…"`, the realm an absolute URI that is the token's
audience. Before it asks for a token, the authenticator checks what the `401` told it against the request URL:
the protected resource metadata (RFC 9728) must be on the requested origin and name the requested URL as its
`resource`. The first authorization server of the metadata that uses HTTPS (loopback hosts excepted, or
`allowInsecureHttp(true)` for tests) and passes the filter is the issuer; its metadata `issuer` must match, and
the token is requested for the URL requested (`resource=<request URL>`, RFC 8707). The token's `aud` must
include the realm, or the token is neither presented nor cached. The request is retried once with the token;
later requests carry it up front to URLs inside the realm, and to no others; a `401` elsewhere asks for a token
of its own, since the authorization server's mapping of that URL to the realm is half of the realm binding.

The challenges of earlier drafts are still followed. One with `resource_metadata` and no `realm` (the drafts from
19 October to 14 December 2026) comes with a `Link` to the storage that holds the resource: the root of the
linked storage, read from its description, must be on the requested origin, the token is requested for the
storage (`resource=<storage>`) and sent ahead to URLs inside the storage or its root (the longest such scope
wins), and a `401` elsewhere reuses it. The challenge of the drafts before 19 October 2026,
`Bearer as_uri="…", realm="…"`, is followed when no challenge has `resource_metadata`: the realm must contain the
request URL, and is the token's storage and its only scope. Protected resource metadata, storage description,
authorization server metadata and token requests never follow a redirect; storage descriptions and
authorization server metadata are cached until `clear()`. A `401` that fails a check is not acted on: no token is
asked for, and a cached token the request carried is kept. Redirects of ordinary requests are followed by the
client itself, so credentials are re-evaluated for every target.

## Access requests and grants

Each policy of an access request is an ODRL `Request`, and each policy of a grant an `Agreement`, made of
permissions (the LWS ODRL Access Profile, `lws10-odrl-profile`; the documents carry its context and every
policy its `profile`, `Lws.ODRL_PROFILE`). A target is one Storage Resource, or the asset collection of a
container (the container and everything in it), narrowed by refinements; a grant's permissions name their
assigner:

```java
AccessRequest request = AccessRequest.builder()
    .storage(storage.id())
    .access(AccessPolicy.builder()
        .permission(Permission.builder()
            .actions(Lws.Access.ACTION_READ)
            .assignee(agent)
            .target(AccessTarget.collection(photos, Constraint.formatAnyOf(List.of("image/jpeg", "image/png"))))
            .constraint(Constraint.purpose(URI.create("https://purpose.example/research")))
            .constraint(Constraint.notAfter(Instant.parse("2027-06-01T00:00:00Z")))
            .build())
        .build())
    .build();
URI requested = client.requestAccess(storage.accessRequestService().orElseThrow().serviceEndpoint(), request);
URI granted = client.grantAccess(storage.accessGrantService().orElseThrow().serviceEndpoint(),
    AccessGrant.approving(request, owner));
```

A policy of the drafts before 15 December 2026 (`AccessPolicy`, with its own action, assignee and target) still
parses, as one permission whose targets are its target values; written again, it takes the new shape.

## Webhooks

```java
WebhookVerifier verifier = WebhookVerifier.builder()
        .client(client)                                   // fetches the storage description (signing keys)
        .trustedStorages(List.of(storage.id()))
        .build();
VerifiedNotification v = verifier.verify("POST", registeredInboxUrl, requestHeaders, requestBody);
v.notification().activities().forEach(a -> System.out.println(a.types() + " " + a.object().id()));
```

## Build and test

```sh
mvn verify                                    # compile (release 17), 148 tests, package
LWS_TEST_SERVER=http://localhost:8787 mvn verify   # also run the cross-language interop scenario
```

The tests load the shared fixtures in [`../conformance/fixtures`](../conformance/fixtures) (Link and
`WWW-Authenticate` parsing, structured fields, JSON Patch, type queries, did:key and JWT vectors, all
13 RFC 9421 webhook vectors, response models, the patches and answers of moves) and run every
operation against an in-process mock server. Every case of `discovery.json` runs through the
`TokenExchangeAuthenticator` against a loopback server reached as two origins (`127.0.0.1` and
`localhost`). The interop test follows [`../conformance/scenario.md`](../conformance/scenario.md) against
[`../testing/mock-server`](../testing/mock-server).
