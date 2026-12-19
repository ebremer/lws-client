# lws-client (Python)

A typed, sync **and** async Python client for the W3C
[Linked Web Storage (LWS)](https://www.w3.org/TR/lws10-core/) protocol, tracking the LWS Working
Group specifications as of **2026-12-18** (`w3c/lws-protocol` e72696c: the core editor's draft of
18 December 2026, which is the Working Draft of 3 December 2026 with its new Metadata section and the
specification versions a storage names, the LWS OAuth Profile whose `401` names a realm, and the LWS ODRL Access Profile, an ODRL profile):

- LWS Protocol 1.0 core — discovery, containers, CRUD, linksets and description resources (metadata),
  exposed metadata, moving resources, pagination
- Authentication suites — OpenID Connect, SAML 2.0, self-signed controlled identifiers (incl. `did:key`)
- OAuth 2.0 authorization (the LWS OAuth Profile) — discovery through protected resource metadata
  (RFC 9728), token exchange (RFC 8693, `/.well-known/lws-configuration`), the realm as the token's
  audience
- Webhook notifications — subscriptions plus RFC 9421 / RFC 9530 delivery verification
- Access requests and grants (LWS Access Requests and Grants), whose policies are ODRL `Request`s
  and `Agreement`s (the LWS ODRL Access Profile)
- Type Index and Type Search services (HTTP `QUERY`)

Containers, subscriptions, access requests and grants and index pages are JSON-LD in the LWS profile
(`MediaType.LWS_JSONLD`, `application/ld+json; profile="https://www.w3.org/ns/lws/v1"`), and a storage
description is `application/cid` (`MediaType.CID`). The client sends request bodies in the profile and
asks for it first; it still reads `application/lws+json` and `application/lws+cid` from servers of the
drafts before 23 November 2026. A listed item's `representations` (`Representation`: `format`, `size`)
come from its `representations` member, or from its own `format` and `size` in the earlier drafts;
`item.format` and `item.size` are the first representation's.

A read returns the resource's whole linkset as `Link` headers, and a user-defined link may be anchored
at another resource (lws10-core Metadata): `metadata.links` keeps every link, while `link(rel)`,
`links_for(rel)` and the accessors (`linkset`, `described_by`, `parent`, `storage`, `types`, a page's
`next`…) take only the resource's own links, those without an `anchor` or anchored at it.

Part of the [lws-client](https://github.com/ebremer/lws-client) family (Java, JavaScript, C++, Rust,
Go, Python) sharing one API design. MIT licensed.

## Install

```sh
pip install lws-client              # core (depends only on httpx)
pip install "lws-client[crypto]"    # + self-signed credentials, key helpers, webhook verification
```

Python 3.10+. The `crypto` extra adds [`cryptography`](https://cryptography.io/) and is needed for
`SelfSignedCredentials`, `SigningKey`/`VerifyingKey`, JWT signing/verification and
`WebhookVerifier`. did:key encoding/decoding is pure Python.

## Quick start

```python
from lws_client import LwsClient, JsonPatch

with LwsClient() as client:
    storage = client.discover_storage("https://storage.example/root/")
    root = storage.storage_root()

    folder = client.create_container(root, slug="notes")
    note = client.create_text(folder.location, "milk\neggs\n", slug="shopping.txt")

    res = client.read(note.location)
    print(res.text, res.etag, res.parent, res.linkset)

    client.update(note.location, "milk\neggs\nbread\n", "text/plain", if_match=res.etag)

    profile = client.create_json(folder.location, {"name": "Alice", "age": 30},
                                 types=["https://schema.org/Person"])
    client.patch(profile.location, JsonPatch().replace("/age", 31))

    for item in client.list_container(folder.location):   # follows rel="next" lazily
        print(item.id, item.format, item.size, item.modified)

    client.delete(folder.location, recursive=True)          # Depth: infinity
```

### Async

```python
import asyncio
from lws_client import AsyncLwsClient

async def main() -> None:
    async with AsyncLwsClient() as client:
        storage = await client.discover_storage("https://storage.example/root/")
        async for item in client.list_container(storage.storage_root()):
            print(item.id)

asyncio.run(main())
```

`AsyncLwsClient` has exactly the same methods as `LwsClient`; listings return async iterators.
Both are built on one sans-I/O core, so their behaviour is identical.

## Authentication

LWS storages answer unauthenticated requests with `401` and
`WWW-Authenticate: Bearer realm="…", resource_metadata="…"` (the LWS OAuth Profile since
15 December 2026): the realm URI is the protection space the resource belongs to, and the audience of
a token for it. `TokenExchangeAuthenticator` handles the whole flow:

1. it checks that the realm is an absolute URI, and reads the protected resource metadata (RFC 9728)
   the challenge names, which lists the authorization servers;
2. before it asks for a token it makes the checks of the LWS OAuth Profile: the metadata URL is on the
   origin of the URL requested, and the metadata's `resource` is that URL;
3. it takes the first authorization server that uses https (loopback excepted) and passes your
   filter, reads its metadata, and makes an RFC 8693 token exchange for **the URL requested**
   (`resource`, RFC 8707) with a subject token from a *credential provider*;
4. it checks that the token's `aud` includes the realm, and presents no token that fails;
5. it retries the request with the token, caches it per (issuer, realm), and sends it ahead to URLs
   inside the realm (taken as a directory; the longest match wins), and nowhere else, refreshing it
   30 s before it expires, one exchange at a time. A `401` from a URL outside the realm asks for a
   token of its own, even when it names the same realm: the authorization server's mapping of that
   URL to the realm is half of what keeps a token from being replayed elsewhere.

None of these requests follows a redirect. A `401` to a request that carried a token runs the flow
again; a `401` that fails a check gets no token, and does not cost you the token you have. Servers of
earlier drafts are still followed. One whose challenge has `resource_metadata` and no `realm` (the
drafts from 19 October to 14 December 2026) gets a token for the storage the `401` links to, once its
root is found on the same origin (the storage description is kept until `clear()`), sent ahead to
URLs inside the storage and its root, and reused by `401`s elsewhere. One that answers
`Bearer as_uri="…", realm="…"` without `resource_metadata` (before 19 October 2026) must have the URL
requested inside the realm, which is then the token's `resource` and the only place it is sent.

```python
from lws_client import (LwsClient, TokenExchangeAuthenticator, SelfSignedCredentials,
                        OpenIdCredentials, SamlCredentials, SigningKey)

# Self-signed did:key identity (bots, scripts) — lws10-authn-ssi-cid
key = SigningKey.generate("ES256")               # or "EdDSA"
auth = TokenExchangeAuthenticator(SelfSignedCredentials.did_key(key))

# HTTPS agent publishing a controlled identifier document
auth = TokenExchangeAuthenticator(
    SelfSignedCredentials.for_agent("https://bot.example/agent", key, "https://bot.example/agent#key-1"))

# OpenID Connect ID token (obtained by your OIDC library); callables may be async
auth = TokenExchangeAuthenticator(OpenIdCredentials(lambda ctx: my_oidc.id_token()))

# SAML 2.0 assertion (raw XML is base64url-encoded automatically)
auth = TokenExchangeAuthenticator(SamlCredentials(assertion_xml))

client = LwsClient(authenticator=auth)
```

Options: `allow_insecure_http` (loopback is always allowed),
`authorization_server_filter=lambda issuer, audience: ...` (policy for which authorization servers may
receive credentials, for a token whose audience is the realm URI, or the storage in the earlier
drafts' flows), `refresh_skew`. Credential providers receive a `CredentialContext` with the
`issuer`, the token's audience as `storage` (the realm URI) and the authorization server's
`metadata`. A cached `AccessToken` carries its `realm` when its audience was checked against one.
`BearerTokenAuthenticator(token, realm=...)` sends a known token. Custom schemes subclass
`Authenticator` (`authorize` / `handle_challenge`, sync or async).

Key helpers: `SigningKey.generate/from_jwk/from_pem`, `.public_jwk()`, `.private_jwk()`,
`.did_key()`, `did_key_from_jwk`, `did_key_to_jwk`, `controlled_identifier_document(agent, jwk, kid)`,
`encode_jwt`, `verify_jwt`.

## Metadata (linksets and description resources)

Every container and data resource has a linkset resource (`rel="linkset"`) and a description resource
(`rel="describedby"`). The linkset's `linkset`, `describedby` and storage links are read-only, `type`
keeps its LWS type and `up` changes only by a move; every other relation is yours, with any anchor.

```python
doc = client.read_linkset(resource_url)            # discovers rel="linkset"
doc.linkset.targets("license")
client.patch_linkset(doc.url,
                     JsonPatch().add("/linkset/0/license", [{"href": "https://creativecommons.org/licenses/by/4.0/"}]),
                     if_match=doc.etag)
doc.linkset.add(resource_url, "http://www.w3.org/ns/ldp#constrainedBy", "https://example.org/shape")
client.update_linkset(doc.url, doc.linkset, if_match=doc.etag)   # PUT, if the server allows it
```

Use `JsonPointer.from_segments("linkset", 0, "https://example.org/rel", "-")` for relation URIs.

The description resource holds arbitrary RDF about the resource, as `text/turtle` at least; the client
returns it as it is:

```python
url = client.description_url(resource_url)         # discovers rel="describedby"
client.update(url, f'<{resource_url}> <http://purl.org/dc/terms/title> "Notes" .', "text/turtle")
print(client.read_description(resource_url).text)  # Accept: text/turtle (or accept=...)
```

A storage that describes an `ExposedMetadata` capability copies some properties of each member's
description into its container listings, under their full IRIs:

```python
exposed = storage.exposed_metadata_capability()    # None: listings carry no such properties
if exposed and exposed.exposes("http://purl.org/dc/terms/title"):
    for item in client.list_container(folder_url):
        print(item.id, item.property("http://purl.org/dc/terms/title"))   # JSON-LD, as received
```

`item.properties` holds every member whose name is an absolute IRI, in order.

## Specification versions

A storage names the specifications it implements, and their versions, in the `conformsTo` of its services
and capabilities (lws10-core since 18 December 2026), as URIs: `SPEC_CORE` for the `StorageRoot` service,
`SPEC_WEBHOOK` for a notification service, `ODRL_PROFILE` for the access services. Ignore the ones you do
not recognise:

```python
root = storage.service(ServiceType.STORAGE_ROOT)
if root is None or SPEC_CORE not in root.conforms_to:
    print("another version of LWS, or a server of the earlier drafts")
```

A `MoveCapability` or `ExposedMetadataCapability` that names none has the `StorageRoot` service's. The
tuple is empty for a storage of the earlier drafts, and the client refuses neither.

## Moving resources

A resource moves to another container when its `up` link changes. `move` reads the linkset, and
patches the `up` link (a JSON Patch `test` and `replace`) conditional on the linkset's ETag:

```python
move = storage.move_capability()        # None: the storage does not allow moves
if move and move.moves_data_resources:  # also move.moves_containers, move.preserves_identifier
    result = client.move(note_url, archive_url)
    print(result.location, result.linkset, result.identifier_preserved)
```

A storage that keeps identifiers answers `204`, and `result.location` is the URL you moved. One that
does not answers `200` with the linkset under the new identifier: unless `preserves_identifier` is
`True`, take the resource's URL from `result.location`. A storage that does not allow the move, a
destination that is not a container, or a container moved into itself raise `ConflictError`.

## Notifications

```python
from lws_client import WebhookVerifier

service = storage.service("NotificationService")
sub = client.subscribe(service, [folder_url], "https://me.example/inbox", expires="2026-12-31T00:00:00Z")

verifier = WebhookVerifier(client=client, trusted_storages=[storage.id])
# in your HTTP handler, verify against the *registered* inbox URL:
verified = verifier.verify("POST", "https://me.example/inbox", request_headers, request_body)
for activity in verified.notification.activities:
    print(activity.types, activity.object.id)   # is_create / is_update / is_delete / is_move

client.unsubscribe(sub)
```

`AsyncWebhookVerifier` offers `verify` and `verify_asgi(scope, receive, inbox_url)`.

## Access requests and grants

Each policy of an access request is an ODRL `Request`, and each policy of a grant an `Agreement`,
made of permissions (the LWS ODRL Access Profile, `ODRL_PROFILE`). A permission's target is a single
resource (`AccessTarget.single(url)`; a container as a single resource does not cover its members) or
the asset collection of a container (`AccessTarget.collection(url, *refinements)`): the container and
everything in it that satisfies every refinement.

```python
from lws_client import AccessGrant, AccessPolicy, AccessRequest, AccessTarget, Constraint, Permission

permission = Permission(
    actions=["read"],
    assignee="https://id.example/agent",
    targets=[AccessTarget.collection(photos_url, Constraint.format_any_of("image/jpeg", "image/png"))],
    constraints=[Constraint.purpose("https://purpose.example/research"),
                 Constraint.not_after("2027-06-01T00:00:00Z")],
)
url = client.request_access(storage.access_request_service(),
                            AccessRequest(storage=storage.id, access=[AccessPolicy(permissions=[permission])]))
```

A grant's permissions also name their `assigner` (`AccessGrant.to_json` refuses one without). Constraint
factories: `purpose`, `purpose_any_of`, `client`, `not_before`, `not_after`; refinements of an asset
collection: `format`, `format_any_of`, `resource_type`, `resource_type_any_of`. A URI right operand is
written as `{"id": …}` and a date-time as `{"@value": …, "type": "xsd:dateTime"}`. Documents carry both
contexts (`LWS_CONTEXT`, `ODRL_CONTEXT`), and a document read from a service its `id`. A policy of the
drafts before 15 December 2026 (`AccessPolicy` with its own action, assignee and `target.value`) still
parses, as one permission whose targets are single resources, and is written again in the new shape.

Also `list_access_requests`, `get_access_request`, `cancel_access_request`, `grant_access`,
`list_access_grants`, `get_access_grant`, `revoke_access_grant`.

## Type index and search

```python
from lws_client import TypeQuery

types = list(client.list_types(storage.type_index_service()))
query = TypeQuery().any_of("https://schema.org/Person", "http://xmlns.com/foaf/0.1/Person") \
                   .all_of("https://www.w3.org/ns/lws#DataResource")
for hit in client.search_all(storage.type_search_service(), query):   # HTTP QUERY
    print(hit.id)
```

## Errors

All errors derive from `LwsError`. HTTP failures raise `HttpError` subclasses carrying `status`,
`method`, `url`, `headers` and parsed RFC 9457 `problem` details: `BadRequestError`,
`UnauthorizedError` (`.challenges`), `ForbiddenError`, `NotFoundError` (`GoneError` is a subclass),
`MethodNotAllowedError` (`.allow`), `NotAcceptableError`, `ConflictError`, `PreconditionFailedError`,
`UnsupportedMediaTypeError` (`.accept_patch`, `.accept_query`), `UnprocessableContentError`,
`NotImplementedByServerError`, `InsufficientStorageError`. Also `AuthenticationError`,
`ProtocolError`, `UnsupportedError`, `SignatureVerificationError`, `TransportError`.
A conditional read answered with `304` is **not** an error: `resource.not_modified` is `True`.

## API overview

| Area | `LwsClient` / `AsyncLwsClient` methods |
|---|---|
| Discovery | `discover_storage`, `get_storage_description`, `authenticate` |
| Read | `head`, `read`, `read_json`, `stream`, `read_container`, `container_pages`, `list_container` |
| Create | `create`, `create_json`, `create_text`, `create_container` |
| Update / delete | `update` (PUT), `patch` (JSON Patch or raw), `delete` |
| Metadata | `linkset_url`, `read_linkset`, `read_linkset_at`, `update_linkset`, `patch_linkset` |
| Move | `move` |
| Notifications | `subscribe`, `list_subscriptions`, `get_subscription`, `unsubscribe` |
| Access | `request_access`, `list_access_requests`, `get_access_request`, `cancel_access_request`, `grant_access`, `list_access_grants`, `get_access_grant`, `revoke_access_grant` |
| Type services | `read_type_index`, `list_types`, `search_types`, `search_pages`, `search_all`, `accepted_query_formats` |

## Development

```sh
cd python
python -m venv .venv
.venv/bin/pip install -e ".[dev]"          # Windows: .venv\Scripts\pip
.venv/bin/pytest                            # unit + shared conformance fixtures
.venv/bin/mypy                              # strict
.venv/bin/ruff check src tests examples

# interop scenario against the mock server
node ../testing/mock-server/server.mjs --port 8787 &
LWS_TEST_SERVER=http://localhost:8787 .venv/bin/pytest tests/test_interop.py
```

Examples live in [`examples/`](examples): `quickstart.py`, `async_usage.py`,
`self_signed_identity.py`, `webhook_receiver.py`.

## License

MIT — see [LICENSE](LICENSE).
