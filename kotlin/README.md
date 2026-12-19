# LWS Client for Kotlin

A client for the [W3C Linked Web Storage (LWS) Protocol 1.0](https://www.w3.org/TR/lws10-core/) and its companion
specifications, as they stood on 2026-12-18 (the drafts of 18 December 2026, `w3c/lws-protocol` commit `e72696c`, with
the core editor's draft of 18 December 2026): discovery and the specification versions a storage names, resources and containers, moves between containers, linkset
metadata and description resources, authorization server discovery through OAuth 2.0 protected resource metadata (RFC 9728) and OAuth 2.0 token
exchange for the realm of a `401` with the OpenID Connect / SAML 2.0 / self-signed (controlled identifier, `did:key`)
authentication suites, webhook notifications with RFC 9421 signature verification, access requests and grants with
the ODRL access profile, and the type index / type search services.

* Kotlin 2.2 or later on JDK 17 or later; depends on kotlinx-coroutines and kotlinx-serialization-json only
* Operations are `suspend` functions, cancelled with the coroutine that calls them; options are named arguments
  (`slug =`, `ifMatch =`, `recursive =`, `headers =`, `timeout =`); listings are cold `Flow`s that fetch page after
  page as they are collected; errors are one sealed hierarchy under `LwsException`
* JSON is kotlinx.serialization's `JsonElement` (lossless: number literals, member order, `{}` and `[]` are kept);
  `Resource.decode<T>()` reads a body into a `@Serializable` class
* The JDK's `java.net.http.HttpClient` underneath (any method, `QUERY` included), behind a one-function
  `HttpTransport` for OkHttp, Ktor or a test double
* ES256 (P-256) and EdDSA (Ed25519) from the JDK's own providers
* Maven coordinates `com.ebremer:lws-client-kotlin`, package `com.ebremer.lws.kotlin`
* MIT licensed (see [`../LICENSE`](../LICENSE))

## Install

Before it is on Maven Central, build it from the repository into your local Maven repository:

```sh
cd kotlin && ./gradlew publishToMavenLocal
```

```kotlin
// build.gradle.kts
repositories { mavenLocal(); mavenCentral() }
dependencies { implementation("com.ebremer:lws-client-kotlin:0.1.0") }
```

A Gradle build can also use the checkout directly, with `includeBuild("path/to/lws-client/kotlin")` in its
`settings.gradle.kts` (that is how the driver adapter builds).

## Quickstart

```kotlin
import com.ebremer.lws.kotlin.LwsClient
import com.ebremer.lws.kotlin.PreconditionFailedException
import com.ebremer.lws.kotlin.auth.SelfSignedCredentials
import com.ebremer.lws.kotlin.auth.SigningKey
import com.ebremer.lws.kotlin.auth.TokenExchangeAuthenticator
import com.ebremer.lws.kotlin.json.jsonPatch
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.net.URI

fun main() = runBlocking {
    // A did:key agent signs its own credential; the client exchanges it for access tokens on demand.
    val me = SelfSignedCredentials.didKey(SigningKey.generateP256())
    val client = LwsClient(authenticator = TokenExchangeAuthenticator(me))

    val storage = client.discoverStorage(URI("https://storage.example/root/"))
    val root = storage.storageRoot()

    val note = client.createText(root, "Hello, LWS!", slug = "hello.txt").location
    val r = client.read(note)
    println("${r.text()} ${r.etag}")

    // Optimistic concurrency: the update fails if someone changed the note since it was read.
    try {
        client.updateText(note, "Hello again", ifMatch = r.etag)
    } catch (e: PreconditionFailedException) {
        println("Changed meanwhile (${e.status})")
    }

    val alice = buildJsonObject { put("name", "Alice"); put("age", 30) }
    val profile = client.createJson(root, alice, slug = "profile.json").location
    client.patch(profile, jsonPatch { replace("/age", 31); add("/city", "Boston") })

    client.listContainer(root).collect { item -> // follows rel="next" pages lazily
        println("${item.id} ${item.format}")
    }

    // A move changes the note's up link; a storage that does not keep identifiers gives it a new URL.
    if (storage.moveCapability()?.movesDataResources == true) {
        val archive = client.createContainer(root, slug = "archive").location
        val moved = client.move(note, archive)
        client.delete(moved.location)
    } else {
        client.delete(note)
    }
}
```

[`src/examples/kotlin`](src/examples/kotlin/com/ebremer/lws/kotlin/examples) has this as a program
([`Quickstart.kt`](src/examples/kotlin/com/ebremer/lws/kotlin/examples/Quickstart.kt)), plus
[`SelfSignedAuth.kt`](src/examples/kotlin/com/ebremer/lws/kotlin/examples/SelfSignedAuth.kt) (did:key and HTTPS
agents, the controlled identifier document to publish) and
[`WebhookReceiver.kt`](src/examples/kotlin/com/ebremer/lws/kotlin/examples/WebhookReceiver.kt) (an inbox that verifies
signed notifications). Run them with `./gradlew -q quickstart --args=http://localhost:8787/root/`,
`selfSignedAuth` and `webhookReceiver`.

## API at a glance

| Area | Functions of `LwsClient` |
|---|---|
| Discovery | `discoverStorage`, `getStorageDescription` (a `StorageDescription`: `storageRoot()`, `service(type)`, `notificationService()` …, `moveCapability()`, `exposedMetadataCapability()`), whose services and capabilities have `conformsTo` |
| Reading | `head`, `read` (`accept =`, `range = ByteRange.of(0, 1023)`, `ifNoneMatch =`, `ifModifiedSince =`, `prefer =`), `readContainer`, `listContainer`; a `ContainedResource` lists its `representations` (`Representation`: `format`, `size`), and its `format` and `size` are the first one's; its exposed metadata is `properties` and `property(iri)` |
| Creating | `create`, `createText`, `createJson`, `createContainer` (`slug =`, `types =`, `links =`) |
| Updating | `update`, `updateText`, `updateJson` (`ifMatch =`, `ifNoneMatch =`, `links =`, `setLinkset =`), `patch` (a `JsonPatch`, or bytes and a content type), `delete` (`ifMatch =`, `recursive =`) |
| Linksets | `linksetUrl`, `readLinkset`, `readLinksetResource`, `updateLinkset`, `patchLinkset` |
| Description resources | `descriptionUrl`, `readDescription` (`accept =`, `text/turtle` by default); replace one with `update(url, turtle, MediaType.TURTLE)` |
| Moving | `move(resource, destination)` (`ifMatch =`), a `MoveResult`; whether the storage allows it is `StorageDescription.moveCapability()` |
| Notifications | `subscribe`, `listSubscriptions`, `getSubscription`, `unsubscribe`; `WebhookVerifier` |
| Access | `requestAccess`, `listAccessRequests`, `getAccessRequest`, `cancelAccessRequest`, `grantAccess`, `listAccessGrants`, `getAccessGrant`, `revokeAccessGrant`; ODRL policies (`AccessPolicy`) of `Permission`s with `AccessTarget`s and `Constraint`s |
| Type index and search | `readTypeIndex`, `listTypes`, `searchTypes` (HTTP `QUERY`), `searchAll`, `acceptedQueryFormats` |
| Anything else | `request(method, url, body, contentType)` through the same authentication and redirect pipeline |

A storage names the specifications it implements, and their versions, in the `conformsTo` of its services and
capabilities (lws10-core since 18 December 2026), as URIs: `Vocabulary.SPEC_CORE` for the `StorageRoot` service,
`Vocabulary.SPEC_WEBHOOK` for a notification service, `Vocabulary.ODRL_PROFILE` for the access services. Ignore the
ones you do not recognise. A `MoveCapability` or `ExposedMetadataCapability` that names none has the `StorageRoot`
service's. The list is empty for a storage of the earlier drafts, and the client refuses neither:

```kotlin
val core = storage.service(ServiceType.STORAGE_ROOT)?.conformsTo?.contains(Vocabulary.SPEC_CORE) == true
```

The client is built with named arguments, `LwsClient(authenticator = …, userAgent = …, defaultHeaders = …,
timeout = 30.seconds, transport = …)`, and is immutable and safe to share between coroutines and threads. Every
operation also takes `headers =` (extra request headers) and `timeout =` (a `kotlin.time.Duration`). URLs are
`java.net.URI`s, and every URL in a result is absolute; type IRIs are strings. A conditional read answered `304`
is a `Resource` whose `notModified` is true, not an exception. Listings (`listContainer`, `listTypes`, `searchAll`,
…) are cold `Flow`s: nothing is fetched until they are collected, each collection starts over, and operators such
as `take(10)` fetch only the pages they need. Bodies are byte arrays, read whole.

Containers, subscriptions, access requests and grants and index pages are JSON-LD in the LWS profile
(`MediaType.LWS_JSONLD`, `application/ld+json; profile="https://www.w3.org/ns/lws/v1"`): the client sends it and asks
for it first, then for `application/lws+json`, the media type of the drafts before 23 November 2026, which it still
reads, as it does `application/json`. Storage descriptions are asked for as `application/cid` (`MediaType.CID`), then
`application/lws+cid`, and read whatever their media type. A listed member of the earlier drafts, with a `format` and
`size` of its own, reads as one representation.

### JSON

Documents are kotlinx.serialization's `JsonElement`s: the models keep what they parsed in `raw`, and linksets and
access documents encode back to the same JSON. `Resource.json()` parses a body and `Resource.decode<T>()` reads it
into a `@Serializable` class; values you send are `JsonElement`s (`buildJsonObject { … }`, or
`Json.encodeToJsonElement(value)`). `JsonPatch` takes strings, numbers and booleans directly:
`jsonPatch { replace("/done", true) }`.

## Errors

```
LwsException (sealed; a RuntimeException)
├── HttpException                 any error status: status, method, url, headers, problem (RFC 9457), body
│   ├── BadRequestException            400
│   ├── UnauthorizedException          401   challenges
│   ├── ForbiddenException             403
│   ├── NotFoundException              404
│   ├── MethodNotAllowedException      405   allow
│   ├── NotAcceptableException         406
│   ├── ConflictException              409
│   ├── GoneException                  410
│   ├── PreconditionFailedException    412
│   ├── UnsupportedMediaTypeException  415   acceptPatch, acceptQuery
│   ├── UnprocessableContentException  422
│   ├── NotImplementedException        501
│   └── InsufficientStorageException   507
├── AuthenticationException       a discovery check or the token exchange failed: oauthError, oauthErrorDescription, status
├── ProtocolException             the server broke the specification (no Location, wrong media type, bad JSON)
├── SignatureVerificationException  a webhook delivery that does not verify
└── TransportException            no response: refused, TLS, isTimeout
```

They are in `com.ebremer.lws.kotlin`. Arguments the caller gets wrong (a relative URL, an IRI that is not absolute
in a `TypeQuery`, a header value with a line break) raise Kotlin's own `IllegalArgumentException`, before any
request is sent. Cancelling the calling coroutine cancels the exchange in flight.

## Metadata

Every container and data resource has two auxiliary resources (lws10-core "Metadata", since 14 December 2026): its
linkset (`rel="linkset"`) and its description resource (`rel="describedby"`), arbitrary RDF about it as `text/turtle`.
A read answers with the whole linkset as `Link` headers, links that user-defined metadata anchors at other resources
included. `ResourceMetadata.links` keeps every link as received; `link(rel)`, `links(rel)` and the accessors
(`linkset`, `describedBy`, `parent`, `storage`, `types`) take only the resource's own: those without an `anchor`, or
anchored at the resource (`isOwnLink`). The linkset's `linkset`, `describedby` and storage links are read-only, so
read the linkset and change the copy rather than build one from nothing.

```kotlin
val turtle = "<$note> <http://purl.org/dc/terms/title> \"Shopping list\" ."
client.update(client.descriptionUrl(note), turtle.toByteArray(), MediaType.TURTLE)
println(client.readDescription(note).text())        // the client does not parse RDF

val exposed = storage.exposedMetadataCapability()   // null: listings carry no description properties
if (exposed?.exposes("http://purl.org/dc/terms/title") == true) {
    client.listContainer(folder).collect { println("${it.id} ${it.property("http://purl.org/dc/terms/title")}") }
}
```

`ExposedMetadataCapability.properties` are the IRIs a storage copies from members' descriptions into its listings;
`ContainedResource.properties` holds the members of an item named by an absolute IRI, each value as its JSON-LD
(`"Shopping list"`, `{"@value": "…", "@language": "fr"}`, `{"@id": "…"}`, or an array of them).

## Moving resources

LWS has no method for a move: a client changes the `up` link in the resource's linkset to the destination container,
and the storage moves the resource (a container with everything in it) atomically. `move` reads the linkset, sends
a JSON Patch that tests and replaces that link, conditional on the linkset's ETag, and reports where the resource is
now:

```kotlin
val capability = storage.moveCapability()          // null: this storage moves nothing
if (capability?.movesDataResources == true) {
    val moved = client.move(note, archive)
    println("${moved.location} ${moved.identifierPreserved}")  // a storage may give the resource a new URL
}
```

`MoveCapability` has `appliesTo` (`["DataResource"]` when the storage does not say), `preservesIdentifier` (null
when it does not say: then rely on `MoveResult.location`), `movesDataResources` and `movesContainers`. A refused
move, such as a container into its own descendant, is a `ConflictException`. Notifications of a move are `Move`
activities (`activity.isMove`, with `origin` and `target`).

## Authentication

`TokenExchangeAuthenticator` runs the flow of the LWS OAuth Profile (`lws10-oauth`, as it stands since 15 December
2026). A `401` carries `WWW-Authenticate: Bearer realm="…", resource_metadata="…"`, the realm being the protection
space of the resource and the audience of a token for it. Before it asks for a token, the authenticator checks that
the realm is an absolute URI and that the protected resource metadata (RFC 9728) is on the requested origin, reads it
and checks that it describes the URL requested. Then it takes the first authorization server of the metadata that
uses HTTPS (loopback hosts excepted) and that your `authorizationServerFilter` accepts, reads the server's metadata,
exchanges a subject token for an access token for the URL requested (`resource`, RFC 8707), checks that the token's
`aud` includes the realm (it presents no other token), and sends the request once more. None of these requests
follows a redirect, and a check that fails stops the flow before any credential is sent, without dropping a token
that still works. Tokens are reused for every URL inside the realm until 30 seconds before they expire, and are not
sent ahead anywhere else, redirects included (the retry of a request whose own challenge passed the checks carries
it); a `401` outside the realm gets a token of its own, since the authorization server's mapping of each URL to its
realm is half of the realm binding. Concurrent requests that meet the same challenge share one exchange.

The challenges of earlier drafts are still followed. One with `resource_metadata` and no realm (the drafts from 19
October to 14 December 2026) also needs a `Link` to the storage that holds the resource: the authenticator reads the
storage description and checks that the storage root is on the requested origin, asks for a token for the storage,
reuses it for every URL inside the storage and its root, and reuses it for a later `401` outside them too. Storage
descriptions are cached until `clear()`. The `Bearer as_uri="…", realm="…"` challenge of the drafts before 19 October
2026, for servers that have not moved to RFC 9728, needs the request to lie inside the realm, which is then the
token's resource and scope.

| Suite | Credentials |
|---|---|
| Self-signed, `did:key` | `SelfSignedCredentials.didKey(SigningKey.generateP256())` (or `generateEd25519()`) |
| Self-signed, HTTPS agent | `SelfSignedCredentials.forAgent(agentUrl, key, kid)`; publish `ControlledIdentifierDocument.create(agentUrl, key.publicKey, kid)` at the agent URL |
| OpenID Connect | `OpenIdCredentials(idToken)`, or `OpenIdCredentials { context -> … }` asked per authorization server |
| SAML 2.0 | `SamlCredentials.fromXml(assertion)` (base64url-encodes it), `SamlCredentials.fromEncoded(…)` |
| A known token | `BearerTokenAuthenticator(token, realm = URI("https://storage.example/"))` |

Keys round-trip as JWKs (`key.jwk()` and `SigningKey.fromJwk(jwk)`) and convert to and from JCA key pairs
(`SigningKey.of(keyPair)`, `key.toKeyPair()`). Options of the flow: `allowInsecureHttp =` (testing only),
`authorizationServerFilter =` (`{ issuer, audience -> … }`: decide which servers may receive your credentials for a
token whose audience is the realm, or the storage of the earlier drafts),
`refreshMargin =`, `timeout =`, `transport =`, `clock =`. A credential provider is asked with a `CredentialContext`
of `issuer`, `storage` (the token's audience: the realm, or the storage) and the server's `metadata`. Keys, tokens and credentials stay out of `toString()`.

## Access requests and grants

The policies of access requests and grants follow the LWS ODRL Access Profile (`lws10-odrl-profile`, an ODRL profile
since 15 December 2026). A request's policies are ODRL `Request`s and a grant's `Agreement`s, written with the
profile's URL (`Vocabulary.ODRL_PROFILE`) and the context `Vocabulary.ODRL_CONTEXT`. Each is made of `Permission`s:
actions, an assignee (`Vocabulary.PUBLIC_AGENT` for everyone), in a grant an assigner, one or more targets and
constraints. A target is one Storage Resource (`AccessTarget.resource(uri)`; a container as a single resource does
not cover its members) or the asset collection of a container (`AccessTarget.collection(container, refinements…)`):
the container and everything in it that passes every refinement.

```kotlin
val permission = Permission(
    actions = listOf(AccessAction.READ),
    assignee = "https://id.example/agent",
    targets = listOf(AccessTarget.collection("https://storage.example/photos/", Constraint.formatAnyOf("image/jpeg", "image/png"))),
    constraints = listOf(Constraint.purpose("https://purpose.example/research"), Constraint.notAfter("2027-06-01T00:00:00Z")),
)
val location = client.requestAccess(requests, AccessRequest(storage.id, listOf(AccessPolicy(listOf(permission)))))
// A grant's permissions name their assigner.
client.grantAccess(grants, AccessGrant(storage.id, listOf(AccessPolicy(listOf(Permission(permission.actions, permission.assignee, permission.targets, assigner = owner))))))
```

`Constraint`'s factories write a URI as a node object (`purpose`, `type`: `{"id": …}`), a date-time as a value object
(`notBefore`, `notAfter`: `{"@value": …, "type": "xsd:dateTime"}`), and a client identifier or media type as a string;
`format` and `type` are refinements of an asset collection. A policy of the drafts before 15 December 2026 (type
`AccessPolicy`, with its own action, assignee, target and constraints) still parses, as a policy of one permission
whose targets are single resources, and is written again in the new shape.

## Webhooks

```kotlin
val verifier = WebhookVerifier(client, trustedStorages = listOf(URI("https://storage.example/")))

// In your server's handler for the inbox URL you subscribed with:
try {
    val verified = verifier.verify(method, URI("https://app.example/inbox"), headers, body)
    verified.notification.activities.forEach { println("${it.types} ${it.`object`.id}") }
    // answer 204
} catch (e: SignatureVerificationException) {
    // answer 401
}
```

`verify(method, url, headers, body)` takes the parts (the headers as `Headers` or a `Map<String, List<String>>`);
`verifyExchange(exchange, inboxUrl)` takes a request of the JDK's built-in `com.sun.net.httpserver` server. Pass the inbox URL as it was registered, not the one a proxy forwarded
to. The verifier checks the RFC 9530 digest, the RFC 9421 signature and its age, that the key is one the storage
lists under `authentication`, and that the notification comes from that storage; storage descriptions are cached,
and fetched again once when a signature fails, in case the storage rotated its keys.

## Transports

The client follows redirects itself, authorizing each hop for its own URL, so a transport must not follow them.

* `JdkHttpTransport` (the default): `java.net.http.HttpClient` with `Redirect.NEVER`; give it your own client for
  a proxy, an `SSLContext` or HTTP/1.1 only: `JdkHttpTransport(HttpClient.newBuilder().followRedirects(NEVER)…build())`.
* Your own: `HttpTransport` is a `fun interface` with one `suspend fun send(request: HttpRequest): HttpResponse`,
  a few lines over OkHttp or Ktor's client. Pass the same transport to `TokenExchangeAuthenticator(transport = …)`.

## Build and test

```sh
cd kotlin
./gradlew build                                       # tests (fixtures, HTTP, auth flow and discovery, moves, webhook vectors), examples, jars
node ../testing/mock-server/server.mjs --port 8787 &
LWS_TEST_SERVER=http://localhost:8787 ./gradlew test  # adds the cross-language interop scenario
./gradlew -q quickstart --args=http://localhost:8787/root/
```

The compiler runs in explicit API mode with warnings as errors, against the Java 17 API (`-Xjdk-release=17`).

The driver adapter is [`../driver/adapters/kotlin`](../driver/adapters/kotlin), which speaks `touchstone-driver/1`:
`kotlin/gradlew -p driver/adapters/kotlin jar`, then, against the mock server, which is on plain http,
`LWS_DRIVER_INSECURE_HTTP=1 node driver/adapters/check.mjs -- java -jar
driver/adapters/kotlin/build/libs/lws-driver-adapter-kotlin.jar`.

## License

[MIT](../LICENSE).
