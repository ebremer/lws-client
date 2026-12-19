// SPDX-License-Identifier: MIT
import { callout, table } from "../lib.mjs";

const Y = "✓";

export default {
  path: "spec-coverage.html",
  title: "Spec coverage",
  description: "Which W3C Linked Web Storage documents and features the clients implement, the spec baseline date, and the interpretation decisions made where the drafts are silent.",
  body: `
<h1>Spec coverage</h1>
<p class="lead">The clients track the W3C Linked Web Storage Working Group drafts as of
<strong>18 December 2026</strong>: <a href="https://github.com/w3c/lws-protocol/commit/e72696c">w3c/lws-protocol@e72696c</a>,
the core's editor's draft of 18 December 2026, the OpenID Connect suite's Working Draft of 3 December 2026, the SAML 2.0
and controlled identifier suites' Working Drafts of 16 November 2026, and the editor's drafts of the LWS OAuth Profile,
the LWS Access Requests and Grants, the LWS ODRL Access Profile, the webhook suite and the index services. Since the
15 December baseline a storage says which specifications, and which versions of them, it implements (#317): its services
and capabilities name them by URI in <code>conformsTo</code>, and the <code>StorageRoot</code> service must name the core.
The clients read them, with constants for the URIs, and refuse no storage for what it names or leaves out. Since the
14 December baseline the LWS OAuth Profile no longer depends on core (#325). A <code>401</code> names a <em>realm</em>, the
access token's audience. A client asks for a token for the URL requested, and presents it only if its <code>aud</code>
includes that realm. It no longer reads the storage the <code>401</code> links to. In the same change, the access profile
became an ODRL profile (#324): each policy is a <code>Request</code> or an <code>Agreement</code> made of permissions, whose
targets are single resources or containers with their members, narrowed by refinements. Since the 3 December baseline, the
core gives metadata a section of its own (#323). Every container and data resource has a
linkset resource and a <em>description resource</em> (<code>rel="describedby"</code>, RDF as <code>text/turtle</code>).
The linkset's <code>linkset</code>, <code>describedby</code> and storage links are read-only. A read answers with the
whole linkset as <code>Link</code> headers, including links anchored at other resources. A storage with an
<code>ExposedMetadata</code> capability copies properties from members' descriptions into container listings. The
clients read all of it: <code>describedBy</code>, <code>descriptionUrl</code> and <code>readDescription</code>,
<code>exposedMetadataCapability()</code>, a listed item's <code>properties</code>, and lookups by relation that take only
a resource's own links. Since the 30 November baseline, access requests and grants left the core, unchanged, for the LWS Access Requests and Grants and the LWS ODRL
Access Profile; an OpenID Connect ID token's <code>aud</code> must include the client; and an authorization server's
<code>subject_identifier_types_supported</code> lists scheme names and must include <code>"https"</code>. None of the
three changes what a client sends or reads. The 30 November baseline brought JSON-LD in the LWS profile,
<code>application/ld+json; profile="https://www.w3.org/ns/lws/v1"</code>, in place of <code>application/lws+json</code>
(containers, subscriptions, notifications, access requests and grants, index pages); <code>application/cid</code> for
a storage description, in place of <code>application/lws+cid</code>; a data resource in a listing that describes its
<code>representations</code>, each with a <code>format</code> and a <code>size</code>; and the LWS OAuth Profile, into
which core's authentication and authorization sections moved, unchanged. The clients send and ask for the new media
types and still read the old ones. Since the 19 October baseline, a create in a container that does not exist is the
<em>target not found</em> outcome (<code>404</code>); since 5 October, a <code>401</code> leads to the authorization server
through protected resource metadata (RFC 9728), and resources move between containers.</p>
<div id="toc" class="toc"></div>

<h2 id="documents">Documents</h2>
${table(
  ["Document", "Status at baseline", "Coverage"],
  [
    ['<a href="https://w3c.github.io/lws-protocol/lws10-core/">Linked Web Storage Protocol 1.0</a> (core)', "Editor's Draft 2026-12-18 (the Working Draft of 3 December with its Metadata section, #323, and Specification Versions, #317)", "Full client side"],
    ['<a href="https://w3c.github.io/lws-protocol/lws10-oauth/">LWS OAuth Profile</a>', "Editor's Draft (independent of core since 15 December: the realm is the token's audience)", "<code>TokenExchangeAuthenticator</code>: the discovery checks, the token exchange and the audience check"],
    ['<a href="https://w3c.github.io/lws-protocol/lws10-access/">LWS Access Requests and Grants</a>', "Editor's Draft (the ODRL profile's context and URL)", "Request, list, read, cancel; grant, list, read, revoke"],
    ['<a href="https://w3c.github.io/lws-protocol/lws10-odrl-profile/">LWS ODRL Access Profile</a>', "Editor's Draft (an ODRL profile since 15 December: <code>Request</code> and <code>Agreement</code> policies of permissions)", "Policies, permissions, targets, constraints and refinements, with factories for each"],
    ['<a href="https://www.w3.org/TR/2026/DNOTE-lws10-vocab-20260714/">LWS Vocabulary</a>', "Group Note Draft (adds <code>Representation</code>, <code>representations</code>, <code>ExposedMetadata</code>, <code>properties</code>)", "Constants for all terms"],
    ['<a href="https://w3c.github.io/lws-protocol/lws10-authn-openid/">Authentication Suite: OpenID Connect</a>', "Working Draft 2026-12-03", "<code>OpenIdCredentials</code>"],
    ['<a href="https://w3c.github.io/lws-protocol/lws10-authn-saml/">Authentication Suite: SAML 2.0</a>', "Working Draft 2026-11-16", "<code>SamlCredentials</code>"],
    ['<a href="https://w3c.github.io/lws-protocol/lws10-authn-ssi-cid/">Authentication Suite: Self-signed Identity using Controlled Identifiers</a>', "Working Draft 2026-11-16", "<code>SelfSignedCredentials</code> (ES256, EdDSA) and CID document helpers"],
    ['<a href="https://w3c.github.io/lws-protocol/lws10-authn-ssi-did-key/">Authentication Suite: did:key</a>', "Discontinued, subsumed by the CID suite", "did:key identities via <code>SelfSignedCredentials.didKey</code>"],
    ['<a href="https://w3c.github.io/lws-protocol/lws10-notifications-webhook/">Notification Suite: Webhooks</a>', "Editor's Draft (defines its <code>conformsTo</code> URI)", "Subscribe, list, cancel, and verify signed deliveries"],
    ['<a href="https://w3c.github.io/lws-protocol/lws10-index/">Search and Type Index Services</a>', "Editor's Draft", "Type index, type search (<code>QUERY</code>), <code>Accept-Query</code> discovery"],
  ],
)}

<h2 id="features">Feature matrix</h2>
<p>All ten clients implement the same feature set. Language-specific differences are listed under each
language guide.</p>
${table(
  ["Feature", "Spec section", "Java", "JS/TS", "C++", "Rust", "Go", "Python", "C#", "Swift", "PHP", "Kotlin"],
  [
    ["Storage discovery (<code>rel=lws#storage</code>) and storage description", "core §Discovery", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["Specification versions (<code>conformsTo</code> of services and capabilities)", "core §Discovery, webhook suite", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["Read / HEAD / range / conditional requests", "core §Read resource", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["Create data resources and containers (<code>Slug</code>, user links)", "core §Create resource", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["Replace (<code>PUT</code>) with <code>If-Match</code>; <code>Prefer: set-linkset</code>", "core §Update resource", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["JSON Patch (<code>PATCH</code>) and arbitrary advertised patch formats", "core §Update resource", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["Delete, recursive delete (<code>Depth: infinity</code>)", "core §Delete resource", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["Container listing and lazy pagination", "core §Containers, §Pagination", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["Linkset read / replace / patch", "core §Metadata", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["Description resource (<code>describedby</code>, <code>text/turtle</code>)", "core §Metadata", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["Exposed metadata in listings (<code>ExposedMetadata</code> capability)", "core §Metadata, §Discovery", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["A resource's own links among the <code>Link</code> headers (<code>anchor</code>)", "core §Read resource", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["Moving resources (<code>MoveResource</code> capability, <code>up</code> link patch)", "core §Moving Resources", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["401 challenge → protected resource metadata → discovery checks → AS metadata → token exchange → audience check → retry", "OAuth Profile §Authorization", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["OpenID Connect, SAML 2.0, self-signed (CID, did:key) credentials", "authn suites", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["Webhook subscriptions", "core §Notifications, webhook suite", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["RFC 9421 webhook signature verification", "webhook suite §Authentication", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["Access requests and grants (ODRL <code>Request</code> and <code>Agreement</code> policies)", "access, ODRL access profile", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["Type index, type search with <code>QUERY</code>", "index", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
    ["RFC 9457 problem details in errors", "core §REST binding", Y, Y, Y, Y, Y, Y, Y, Y, Y, Y],
  ],
)}

${callout("note", "C# specifics", ' The C# client gets Ed25519 (EdDSA) from BouncyCastle.Cryptography, because .NET 10 has none; everything else uses the BCL (<code>ECDsa</code>, <code>SHA256</code>/<code>SHA512</code>, <code>HttpClient</code>, <code>System.Text.Json</code>). Its 501 exception is <code>HttpNotImplementedException</code>, so that it never clashes with <code>System.NotImplementedException</code>. A subscription\'s URL (the contract\'s <code>subscription</code>) is <code>Subscription.Url</code>. See the <a href="languages/csharp.html#notes">C# guide</a>.')}
${callout("note", "Swift specifics", ' The Swift client gets its keys and signatures (P-256, P-384, Ed25519) and digests from swift-crypto, which is CryptoKit on Apple platforms, and its HTTP from <code>URLSession</code> (FoundationNetworking on Linux). Bodies are <code>Data</code>, so it has no streaming read or upload. Its errors are the cases of one <code>LWSError</code> enum. See the <a href="languages/swift.html#notes">Swift guide</a>.')}
${callout("note", "PHP specifics", ' The PHP client needs only the extensions most PHP builds bundle: ext-curl for HTTP (or any PSR-18 client through <code>Psr18Transport</code>), ext-openssl for P-256 and P-384 ECDSA, ext-sodium for Ed25519. Calls are synchronous, and bodies are strings, so it has no streaming read or upload. The contract\'s <code>Resource</code> is <code>ReadResult</code>, as <code>resource</code> is soft-reserved in PHP, and a subscription\'s URL is <code>Subscription::$url</code>. See the <a href="languages/php.html#notes">PHP guide</a>.')}
${callout("note", "Kotlin specifics", ' The Kotlin client runs on the JDK alone, beside kotlinx-coroutines and kotlinx-serialization-json: <code>java.net.http.HttpClient</code> for HTTP, the JDK\'s providers for P-256 (<code>SHA256withECDSAinP1363Format</code>) and Ed25519. Operations are <code>suspend</code> functions and listings cold <code>Flow</code>s; bodies are byte arrays, so it has no streaming read or upload. Its package is <code>com.ebremer.lws.kotlin</code>, beside the Java client\'s <code>com.ebremer.lws</code>, and a subscription\'s URL is <code>Subscription.url</code>. See the <a href="languages/kotlin.html#notes">Kotlin guide</a>.')}

<h2 id="decisions">Interpretation decisions</h2>
<p>The drafts are still evolving. Where they leave something open, the clients behave as follows, and
behave identically in every language.</p>
<dl class="defs">
  <dt>Identity hint on create → <code>Slug</code></dt>
  <dd>The core draft defines an optional identity hint for <em>create</em> but does not bind it to a
  header. The clients send <code>Slug</code> (RFC 5023 §9.7), as Solid servers expect,
  percent-encoding non-ASCII characters.</dd>
  <dt>Discovery checks</dt>
  <dd>Same scheme and authority means the scheme and host compared case-insensitively and the port after
  defaults. The protected resource metadata's <code>resource</code> must be the URL requested exactly, after
  only that normalisation: no trailing-slash or percent-encoding leniency. None of the discovery requests
  follows a redirect. Storage descriptions read for the check are cached.</dd>
  <dt>Where a token goes</dt>
  <dd>A token is for a storage, which is no path prefix in general. The clients send a cached token ahead to
  URLs inside the storage's URL or its root, each taken as a directory: same scheme, host and port, and a path
  equal to it or below it at a <code>/</code> boundary. Anywhere else they wait for a <code>401</code>: the retry of
a request that has just passed the checks carries the token, and later ones reuse it after their own checks, with no
new token request.</dd>
  <dt>Realms</dt>
  <dd>A token obtained through a realm is sent ahead only to URLs inside the realm URI taken as a directory. A
  <code>401</code> elsewhere gets a token request of its own, even for the same realm, as the authorization server's
  mapping of the URL to its realm is half of the realm binding. The audience check compares the realm with each
  <code>aud</code> value, the scheme and host case-insensitively and a default port dropped. A challenge with
  <code>resource_metadata</code> and no realm is followed as the drafts from 19 October to 14 December had it.</dd>
  <dt>A 401 that fails a check</dt>
  <dd>Gets no token request, and the token the request carried is kept: a storage may hold a resource whose
  <code>401</code> links to another storage.</dd>
  <dt>Challenges of earlier drafts</dt>
  <dd>A <code>Bearer</code> challenge with <code>as_uri</code> and <code>realm</code> and no
  <code>resource_metadata</code> is still followed: the URL must be inside the realm (same scheme, host and
  port, and a path equal to the realm path or below it at a <code>/</code> boundary, so <code>/storage_10/x</code>
  is <em>not</em> inside realm <code>/storage_1</code>), which is then the token's <code>resource</code> and scope.</dd>
  <dt>Authorization server metadata location</dt>
  <dd><code>/.well-known/lws-configuration</code> is resolved with RFC 8414 §3.1 path insertion, so
  issuers with a path work. The <code>issuer</code> in the metadata must equal the authorization server the
  protected resource metadata named (the first that passes the HTTPS check and your filter).</dd>
  <dt>Container media types</dt>
  <dd>The clients ask for JSON-LD in the LWS profile, the one a server must honour, then for
  <code>application/lws+json</code> at a lower quality, and read an <code>application/lws+json</code> or
  <code>application/json</code> answer as the same document, a leniency towards servers of earlier drafts. They do
  not parse RDF.</dd>
  <dt>Representations</dt>
  <dd>A listed data resource's <code>format</code> and <code>size</code> are its first representation's: the core
  says one representation is in the media type it was last created or replaced with, but not which. A member of the
  earlier drafts, with a <code>format</code> and <code>size</code> of its own, reads as one representation. An entry
  without a <code>format</code> is skipped rather than failing the listing.</dd>
  <dt>Moves</dt>
  <dd><code>move</code> reads the linkset, then patches it with a <code>test</code> and a <code>replace</code> of the
  <code>up</code> link's <code>href</code>, conditional on the linkset's ETag. It takes the resource's identifier after
  the move from the answer: the anchor of a <code>200</code>'s linkset, else the URL it had. Whether a storage
  allows moves is the application's to check, with <code>moveCapability()</code>.</dd>
  <dt>A resource's own links</dt>
  <dd>Since 14 December a read returns every link of the resource's linkset as a <code>Link</code> header, and a
  user-defined link may be anchored at another resource or a fragment. A link with no <code>anchor</code>, or one that
  resolves to the response URL, is the resource's own. <code>link(rel)</code>, <code>links(rel)</code> and every accessor by
  relation take only those; the list of all links keeps them all.</dd>
  <dt>The description link</dt>
  <dd>The draft spells the read-only relation <code>decribedBy</code>. The clients use the registered
  <code>describedby</code>, compared case-insensitively. They never send <code>describedby</code> as a user link, since
  a server rejects any change to it. Core's own Update Resource example and lws10-index's example still do, and
  the documentation here uses <code>http://www.w3.org/ns/ldp#constrainedBy</code> for a shape instead.</dd>
  <dt>Exposed metadata</dt>
  <dd>A listed item's <code>properties</code> are its members whose names are absolute IRIs, with their JSON-LD values as
  received. The clients do not interpret RDF. <code>ExposedMetadata</code>'s <code>properties</code> is read as the core text
  says, a set of IRIs, although the vocabulary gives its range as <code>xsd:boolean</code>.</dd>
  <dt>Specification versions</dt>
  <dd><code>conformsTo</code> holds the strings a storage gives, in order, compared character by character, so
  <code>https://www.w3.org/TR/lws10-core</code> without its slash is not the core's URI. A <code>StorageRoot</code> that
  names none (a server of the earlier drafts) or only unknown versions is no error. <code>MoveResource</code> and
  <code>ExposedMetadata</code> capabilities that name none have the <code>StorageRoot</code> service's; an extension
  capability has only its own.</dd>
  <dt>Services without a URL</dt>
  <dd>A service whose <code>serviceEndpoint</code> is not a string is left out, whatever its type, and does not fail the
  description: CID 1.0 allows a map or a set there, and a client ignores services of types it does not recognise.</dd>
  <dt>Transport security for tokens</dt>
  <dd>Authorization servers and token endpoints must use HTTPS, except on loopback hosts or when
  explicitly allowed for testing.</dd>
  <dt>Token lifetime</dt>
  <dd>Taken from <code>expires_in</code>, else from the access token's <code>exp</code> claim, else 300 s.
  Tokens are refreshed 30 s before expiry and re-acquired once on <code>401 invalid_token</code>.</dd>
  <dt>Self-signed JWTs</dt>
  <dd><code>kid</code> is always included (for did:key: <code>did:key:z…#z…</code>), <code>aud</code> is the
  authorization server's issuer, the lifetime defaults to 300 s, and <code>jti</code> is a random UUID.</dd>
  <dt>Webhook verification strictness</dt>
  <dd>The signing key must be referenced from the storage description's <code>authentication</code>
  relationship. The notification's <code>storage</code> must equal the storage named by the
  <code>keyid</code>. <code>created</code> must fall within a 300 s window.</dd>
  <dt>Type matching</dt>
  <dd><code>Container</code>, <code>lws:Container</code> and <code>https://www.w3.org/ns/lws#Container</code>
  are treated as the same type. Models keep the raw values for lossless round-trips.</dd>
  <dt>Relative URLs</dt>
  <dd>Servers may return relative <code>id</code>s, <code>Location</code> headers and link targets. The
  clients always resolve them and only ever return absolute URLs.</dd>
</dl>
${callout("note", "Tracking the drafts", ' Spec changes are tracked against the <a href="https://github.com/w3c/lws-protocol">w3c/lws-protocol</a> repository. The shared <a href="testing.html">conformance fixtures</a> are updated first, then each client.')}
`,
};
