# lws-client (Rust)

An async Rust client for the W3C **Linked Web Storage (LWS) Protocol 1.0** and its companion
specifications — authentication suites (OpenID Connect, SAML 2.0, self-signed controlled
identifiers / `did:key`), webhook notifications, access requests/grants, and the Search and Type
Index services — tracking the Working Group drafts as of **2026-12-18** (`w3c/lws-protocol` commit
`e72696c`: the core editor's draft of 18 December 2026, which gives metadata a section of its own,
with each resource's linkset and description resources and the `ExposedMetadata` capability, and in
which a storage names the specification versions it implements; the LWS
OAuth Profile, whose `401` names the realm that is the access token's audience; and the LWS ODRL
Access Profile, whose access policies are ODRL `Request` and `Agreement` policies of permissions).

Part of the [lws-client](https://github.com/ebremer/lws-client) family (Java, JavaScript, C++, Rust,
Go, Python). MIT licensed — see the repository [LICENSE](../LICENSE).

* Async on Tokio + `reqwest` (HTTP/2, rustls by default); `Client` is `Clone + Send + Sync`.
* Request builders you can `.await` directly: `client.read(url).if_none_match(etag).await?`.
* Lazy pagination as `futures` streams; every returned URL is absolute.
* Automatic LWS OAuth 2.0 token exchange on `401`: authorization server discovery through protected
  resource metadata (RFC 9728), checked against the URL requested; a token for that URL whose `aud`
  must include the challenge's realm; tokens cached per issuer and realm.
* Moving resources between containers (`move_resource`), with the storage's `MoveResource` capability.
* Description resources (`description_url`, `read_description`) and exposed metadata in listings
  (`ContainedResource::properties`, the storage's `ExposedMetadata` capability).
* Self-signed ES256 / EdDSA identities (`did:key` or HTTPS agents) — no OIDC provider needed for bots.
* RFC 9421 / RFC 9530 webhook signature verification.
* `#![forbid(unsafe_code)]`, minimal dependencies (RustCrypto for crypto, no date/time crate in the API).

## Install

```toml
[dependencies]
lws-client = { git = "https://github.com/ebremer/lws-client" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
futures-util = "0.3"   # for TryStreamExt on listings
```

MSRV: Rust 1.85 (edition 2024).

| Feature | Default | Enables |
|---|---|---|
| `rustls` | ✓ | TLS via rustls (reqwest's default backend) |
| `native-tls` | | TLS via the platform library |
| `crypto` | ✓ | `SelfSignedCredentials`, `crypto` (keys, JWK, did:key, JWT), `WebhookVerifier` |

**WebAssembly.** The crate also builds for `wasm32-wasip2` (WASI 0.2, Rust 1.87+), where it sends its
requests through the host's `wasi:http` instead of reqwest: the host does TLS, request bodies are bytes,
the reqwest-specific API (`ClientBuilder::http_client`, `Body::from_reqwest`,
`StreamingResource::into_response`) is absent and `Error::Transport` carries a `TransportError`.
[`../wasm`](../wasm) builds it into a WebAssembly component with a WIT interface.

## Quick start

```rust
use futures_util::TryStreamExt;
use lws_client::{Client, JsonPatch, SelfSignedCredentials, TokenExchangeAuthenticator, crypto::SigningKey};

#[tokio::main]
async fn main() -> lws_client::Result<()> {
    // A bot identity: did:key derived from a fresh P-256 key.
    let credentials = SelfSignedCredentials::did_key(SigningKey::generate_p256()?);
    let client = Client::builder()
        .authenticator(TokenExchangeAuthenticator::new(credentials))
        .build()?;

    // HEAD → rel="https://www.w3.org/ns/lws#storage" → storage description.
    // The 401 → protected resource metadata → checks → token exchange → retry dance happens
    // automatically.
    let storage = client.discover_storage("https://storage.example/root/").await?;
    let root = storage.storage_root()?.clone();

    let notes = client.create_container(&root).slug("notes").await?.location;
    let hello = client.create(&notes, "Hello, LWS!", "text/plain").slug("hello.txt").await?.location;

    let doc = client.read(&hello).await?;
    println!("{} (etag {:?})", doc.text()?, doc.metadata.etag);

    // Optimistic concurrency: a stale ETag yields Error::PreconditionFailed.
    let etag = doc.metadata.etag.clone().unwrap_or_default();
    client.update(&hello, "Hello again", "text/plain").if_match(&etag).await?;

    let profile = client
        .create_json(&notes, &serde_json::json!({"name": "Alice", "age": 30}))
        .resource_type("https://schema.org/Person")
        .await?
        .location;
    client.patch(&profile, &JsonPatch::new().replace("/age", 31)).await?;

    let mut members = client.list_container(&notes);
    while let Some(item) = members.try_next().await? {
        println!("{} {:?} {:?}", item.id, item.types, item.size);
    }

    client.delete(&notes).recursive(true).await?; // Depth: infinity
    Ok(())
}
```

## Guide

### Discovery

```rust
let storage = client.discover_storage(any_resource_url).await?;   // or client.get_storage_description(storage_url)
storage.storage_root()?;                 // required StorageRoot service
storage.notification_service();          // Option<&Service>
storage.type_search_service();
storage.service("DataSharingService");   // any service type; terms and full IRIs both match
storage.capability("https://feature.example/PatchSupport");
storage.move_capability();               // Option<MoveCapability>: moves_data_resources(), moves_containers(), preserves_identifier
storage.exposed_metadata_capability();   // Option<ExposedMetadataCapability>: properties, exposes(iri)

// The specifications it implements, and their versions (lws10-core since 18 December 2026)
let versions = storage.service("StorageRoot").map(|s| s.conforms_to()).unwrap_or_default();
let core = versions.iter().any(|uri| uri == lws_client::constants::spec::CORE);
```

`conforms_to` holds URIs: `spec::CORE` for the `StorageRoot` service, `spec::WEBHOOK` for a notification
service, `access::ODRL_PROFILE` for the access services. Ignore the ones you do not recognise. A
`MoveCapability` or `ExposedMetadataCapability` that names none has the `StorageRoot` service's. The list
is empty for a storage of the earlier drafts, and the client refuses neither.

### Reading

```rust
let meta = client.head(&url).await?;                          // ResourceMetadata
meta.etag; meta.linkset(); meta.described_by(); meta.parent(); meta.storage(); meta.types(); meta.is_container();
meta.links;                                                   // every Link header, as received
meta.link("license"); meta.links_with("type");                // the resource's own links only

let r = client.read(&url).accept("text/plain").await?;        // Resource { metadata, body, not_modified }
let r = client.read(&url).if_none_match(&etag).await?;        // 304 → r.not_modified == true (not an error)
let r = client.read(&url).range(0, Some(1023)).await?;        // 206 → r.is_partial()
let mut s = client.read(&url).send_streaming().await?;        // large bodies
while let Some(chunk) = s.chunk().await? { /* … */ }

let page = client.read_container(&container).await?;          // ContainerPage { items, total_items, next, … }
let all: Vec<_> = client.list_container(&container).try_collect().await?; // follows rel="next"
for item in &all {
    item.representations;   // Vec<Representation { format, size, raw }>; a container has none
    item.format; item.size; // the first representation's
    item.property("http://purl.org/dc/terms/title"); // exposed metadata: Option<&serde_json::Value>
    item.properties;        // every member named by an absolute IRI, its JSON-LD value as received
}
```

lws10-core (#323) makes a read return every link of the resource's linkset as a `Link` header, and a
user-defined link may be anchored at another resource or at a fragment (`#address`). `link`,
`links_with` and the accessors built on them (`linkset`, `described_by`, `parent`, `storage`, `types`,
a page's `next`…) take only the resource's own links: those without an `anchor`, or anchored at the
resource (for a `201 Created`, at its `Location`). `meta.links` keeps them all.

`read_container` asks for JSON-LD in the LWS profile
(`application/ld+json; profile="https://www.w3.org/ns/lws/v1"`, `media_type::LWS_JSONLD`), then for
`application/lws+json`, the container media type of the drafts before 23 November 2026, which it still
reads, as it does `application/json`. A member of those drafts, with a `format` and `size` of its own,
reads as one representation. Storage descriptions are asked for as `application/cid`
(`media_type::CID`), then `application/lws+cid`; subscriptions and access requests and grants are sent
as JSON-LD in the LWS profile.

### Writing

```rust
client.create(&container, bytes, "image/png").slug("cat.png").link(link).resource_type(type_iri).await?;
client.create_container(&container).slug("photos").await?;
client.update(&url, body, "text/plain").if_match(&etag).await?;              // PUT
client.patch(&url, &JsonPatch::new().add("/tags/-", "lws")).if_match(&etag).await?;
client.patch_with(&url, sparql, "application/sparql-update").await?;          // if advertised in Accept-Patch
client.update(&url, body, "text/plain").link(l).set_linkset(true).await?;    // Prefer: set-linkset
client.delete(&url).if_match(&etag).await?;
client.delete(&container).recursive(true).await?;                             // Depth: infinity
```

The identity hint is sent as `Slug` (RFC 5023; percent-encoded) — the core draft defines the
hint but not yet its header.

### Metadata (linksets and description resources)

```rust
let doc = client.read_linkset(&resource).await?;               // LinksetDocument { url, etag, linkset, allow, accept_patch }
let patch = JsonPatch::new().add(
    JsonPointer::root().push("linkset").push(0).push("license"),
    serde_json::json!([{"href": "https://creativecommons.org/licenses/by/4.0/"}]),
);
client.patch_linkset(&doc.url, &patch).if_match(doc.etag.as_deref().unwrap_or("*")).await?;

let mut ls = doc.linkset.clone();
ls.add(anchor, "http://www.w3.org/ns/ldp#constrainedBy", "https://example.org/shape", None);
client.update_linkset(&doc.url, &ls).if_match(&etag).await?;   // only if Allow lists PUT

let description = client.description_url(&resource).await?;   // rel="describedby"
client.update(&description, turtle, "text/turtle").await?;    // where the storage allows PUT
let rdf = client.read_description(&resource).await?;          // Resource, asked for as text/turtle
let rdf = client.read_description(&resource).accept("application/ld+json").await?;
```

Every resource has a linkset and a description resource (lws10-core "Metadata"). The linkset's
`linkset`, `describedby` and storage links are read-only, and `type` and `up` are the server's too, so
read the linkset and change the copy rather than building one from nothing. The description resource
holds arbitrary RDF about the resource; the client returns it as it is and does not parse RDF.

### Moving resources

A resource moves to another container by a change of the `up` link in its linkset; a container moves
with everything in it. Check that the storage allows it first:

```rust
let can_move = storage.move_capability().is_some_and(|m| m.moves_data_resources());
let moved = client.move_resource(&resource, &archive).await?;  // MoveResult
moved.location;               // where the resource is now: a new URL unless the storage keeps identifiers
moved.identifier_preserved;   // location == resource
moved.linkset;                // its linkset's URL after the move
```

`move_resource` reads the linkset, then `PATCH`es it with a JSON Patch that `test`s the current `up`
link and `replace`s it with the destination (`Linkset::move_patch`), conditional on the linkset's
`ETag` (`.if_match(etag)` overrides it). It reads the new identifier from the answer: the anchor of the
returned linkset and its `Content-Location` (`MoveResult::from_response`). Moving a container into
itself or one of its descendants, or into something that is not a container, is `Error::Conflict`; a
storage that does not allow moves refuses the patch with a `4xx` too.

### Authentication

| Need | Use |
|---|---|
| Bots / server-side agents with their own key | `SelfSignedCredentials::did_key(key)` or `SelfSignedCredentials::for_agent("https://id.example/bot", key, "key-1")` |
| Users signed in with OpenID Connect | `OpenIdCredentials::new(id_token)` / `OpenIdCredentials::from_fn(\|ctx\| async { … })` |
| SAML 2.0 identity providers | `SamlCredentials::from_xml(assertion_xml)` |
| A token you already have | `BearerTokenAuthenticator::new(token).with_realm(storage_url)` |
| Something else (DPoP, cookies, mTLS) | implement `auth::Authenticator` |

`TokenExchangeAuthenticator` implements the LWS flow of the LWS OAuth Profile (`lws10-oauth`) since
15 December 2026. On `401` with `WWW-Authenticate: Bearer realm="…", resource_metadata="…"` it makes
the checks of "Discovery Validation by a Client" before it asks for a token: the protected resource
metadata (RFC 9728) is on the origin of the URL requested, and its `resource` is that URL. Then it takes
the first authorization server of the metadata that passes the transport check and your filter, fetches
its `/.well-known/lws-configuration` (RFC 8414, issuer checked), exchanges the subject token (RFC 8693)
for a token for the URL requested (`resource`, RFC 8707), checks that the token's `aud` includes the
realm (`auth::audience_includes`; a token that does not is neither presented nor cached), caches it per
issuer and realm and retries once. Later requests inside the realm send it up front; a `401` elsewhere
asks for a token of its own, since the authorization server's mapping of that URL to the realm is half
of the realm binding, and after that gets its token up front, too (for the 4096 URLs last used). A
rejected token is dropped and re-exchanged once; if the new one is rejected within 10 s as well, or the
`401` says `insufficient_scope`, the token is not the reason, and the `401` is returned. A `401` that
fails a check is not acted on, and a cached token it answered is kept; if there are several challenges,
the next one is tried. The challenges of earlier drafts are still
followed: `resource_metadata` without a `realm` (the drafts from 19 October to 14 December 2026: the
storage the `401` links to, whose `StorageRoot` must be on the origin requested too, and a token for
the storage, reused for any `401` that names it) and the `as_uri`/`realm` challenge of the drafts before
19 October, after its realm check. The metadata, storage description and token requests follow no
redirect; storage descriptions are cached until `clear_cache()`. `http` authorization servers are
refused except on loopback (or with `allow_insecure_http`), and `authorization_server_filter(issuer,
audience)` lets you pin trusted authorization servers. Credential providers see the token's audience
(the realm, or the storage) as `CredentialContext::storage`.

Redirects are followed by the client itself (at most 5 hops): `GET`/`HEAD`/`OPTIONS`/`QUERY` follow
301/302/303/307/308, other methods only 307/308 (with a replayable body), and 303 becomes `GET`.
Credentials are re-evaluated on every hop, so an access token is only sent to URLs inside its scope
(and to those whose own `401` passed the checks), and an explicit `Authorization` header
never crosses origins. If you pass your own `reqwest::Client`
via `http_client`, its redirect policy applies instead.

Key helpers (`crypto` module): `SigningKey::generate_p256/generate_ed25519`, `to_jwk`/`from_jwk`,
`did_key()`, `VerifyingKey::from_did_key`, `controlled_identifier_document(agent, jwk, kid)` (the
CID document an HTTPS agent publishes), and `jwt::{sign, verify, decode_unverified}`.

### Notifications

```rust
let req = WebhookSubscriptionRequest::new([container.clone()], inbox_url.clone())
    .expires(SystemTime::now() + Duration::from_secs(3600));
let sub = client.subscribe_storage(&storage, &req).await?;   // checks WebhookSubscription support
client.unsubscribe(&sub.subscription).await?;

// In your inbox handler:
let verifier = WebhookVerifier::builder().client(Client::new()).trusted_storage(storage.id.clone()).build();
let verified = verifier.verify("POST", &inbox_url, &headers, &body).await?;   // or verify_request(&inbox_url, &http_request)
for a in &verified.notification.activities {
    if a.is_update() { println!("{} changed", a.object.id); }
    if a.is_move() { println!("{} moved from {:?} to {:?}", a.object.id, a.origin, a.target); }
}
```

The verifier checks `Content-Digest` (sha-256/sha-512), the RFC 9421 signature over `@method`,
`@scheme`, `@authority`, `@path`, `content-type` and `content-digest`, the `created` window
(±300 s by default), resolves `keyid` to the storage description's `verificationMethod` (which must
be referenced from `authentication`), refetches once on failure (key rotation), and requires the
notification's `storage` to match the signing storage.

### Access requests and grants

The policies of the LWS ODRL Access Profile: an access request's are ODRL `Request`s, a grant's
`Agreement`s, each with the profile's URL and one or more permissions. A target is a single resource
(`AccessTarget::Resource`) or the asset collection of a container (`AccessTarget::Collection`, the
container and everything in it, narrowed by refinements such as `Constraint::format_any_of`):

```rust
let permission = Permission::builder(agent_id)
    .actions(["read"])
    .collection(project_url.as_str(), [Constraint::format_any_of(["image/jpeg", "image/png"])])
    .constraint(Constraint::purpose("https://purpose.example/collaboration"))
    .constraint(Constraint::not_after("2026-12-31T23:59:59Z"))
    .build()?;
let policy = AccessPolicy::builder().permission(permission).build()?;
let request = AccessRequest::builder(storage.id.as_str()).inbox(my_inbox).policy(policy).build()?;
let url = client.request_access(&storage.access_request_service().unwrap().service_endpoint, &request).await?;
```

A grant's permissions also name their `assigner`; `AccessGrant::builder(…).build()` refuses one that
does not. A policy of the drafts before 15 December 2026 still parses, as one permission whose targets
are single resources, and is written again in the new shape. Also `list_access_requests`,
`get_access_request`, `cancel_access_request`, `grant_access`, `list_access_grants`,
`get_access_grant`, `revoke_access_grant`.

### Type index and search

```rust
let types: Vec<String> = client.list_types(&index_service).try_collect().await?;
let query = TypeQuery::new()
    .any_of(["https://schema.org/Person", "http://xmlns.com/foaf/0.1/Person"])   // OR group
    .all_of(["https://www.w3.org/ns/lws#DataResource"])                          // AND
    .relation("http://www.w3.org/ns/ldp#constrainedBy").all_of(["https://example.org/shapes/person"]);
let people: Vec<_> = client.search_all(&search_service, &query).try_collect().await?; // QUERY, then GET next pages
let formats = client.accepted_query_formats(&search_service).await?;               // OPTIONS → Accept-Query
```

### Errors

`lws_client::Error` has one variant per LWS response — `BadRequest`, `Unauthorized`, `Forbidden`,
`NotFound`, `MethodNotAllowed`, `NotAcceptable`, `Conflict`, `Gone`, `PreconditionFailed`,
`UnsupportedMediaType`, `UnprocessableContent`, `NotImplemented`, `InsufficientStorage`, `Http`
(other statuses) — each carrying an `HttpError` (status, headers, RFC 9457 `problem`, `allow()`,
`accept_patch()`, `accept_query()`, auth `challenges`), plus `Authentication`, `Protocol`,
`SignatureVerification`, `InvalidInput`, `Crypto` and `Transport`. Helpers: `status()`,
`problem()`, `is_not_found()`, `is_conflict()`, `is_precondition_failed()`, …

## Examples

```sh
node ../testing/mock-server/server.mjs --port 8787 &          # the repository's LWS mock server
cargo run --example quickstart -- http://localhost:8787/root/  # LWS_DID_KEY_AUTH=1 to authenticate
cargo run --example did_key_auth -- http://localhost:8787/root/
cargo run --example webhook_receiver -- http://localhost:8787/root/
```

## Building and testing

```sh
cargo test                                   # unit, conformance fixtures, HTTP tests, doctests
cargo test --no-default-features --features rustls
cargo clippy --all-targets -- -D warnings
cargo clippy --target wasm32-wasip2 -- -D warnings   # the WASI transport (rustup target add wasm32-wasip2)
cargo doc --no-deps --open

# End-to-end interop scenario (conformance/scenario.md) against the mock server:
node ../testing/mock-server/server.mjs --port 8787 &
LWS_TEST_SERVER=http://localhost:8787 cargo test --test interop -- --nocapture
```

The `fixtures` test runs the shared, language-neutral vectors in
[`conformance/fixtures`](../conformance/fixtures) (Link / WWW-Authenticate / structured-field
parsing, JSON Patch, moves, type queries, did:key, JWTs, 13 RFC 9421 webhook vectors and response
models, protected resource metadata and the discovery checks). The `http` test runs every case of
`discovery.json` through the authenticator against two loopback servers.

## License

MIT — see [LICENSE](../LICENSE).
