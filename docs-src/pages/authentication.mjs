// SPDX-License-Identifier: MIT
import { callout, code, table, tabs } from "../lib.mjs";
import { S } from "../samples.mjs";

export default {
  path: "authentication.html",
  title: "Authentication",
  description: "Configure LWS authentication: the automatic 401 → OAuth 2.0 token exchange flow, OpenID Connect, SAML 2.0, self-signed did:key and controlled-identifier agents, bearer tokens and custom authenticators.",
  body: `
<h1>Authentication</h1>
<p class="lead">LWS separates identity from authorization. Your <em>credential provider</em> proves who you are.
The storage's authorization server exchanges that proof for a short-lived access token. The clients run
that exchange automatically whenever a storage answers <code>401</code>.</p>
<div id="toc" class="toc"></div>

<h2 id="model">The pieces</h2>
${table(
  ["Concept", "What it is", "Provided as"],
  [
    ["Authenticator", "Pluggable hook: adds credentials before a request, reacts to a 401", "<code>TokenExchangeAuthenticator</code>, <code>BearerTokenAuthenticator</code>, or your own"],
    ["Credential provider", "Produces an authentication credential (subject token) for an authorization server", "<code>OpenIdCredentials</code>, <code>SamlCredentials</code>, <code>SelfSignedCredentials</code>"],
    ["Protected resource metadata", "RFC 9728 document naming the authorization servers of a resource", "Named by the <code>resource_metadata</code> of the server's <code>WWW-Authenticate</code> challenge"],
    ["Realm URI", "The protection space the resource belongs to, an absolute URI: the access token's audience", "The <code>realm</code> of the same challenge (since 15 December 2026)"],
    ["Authorization server (AS)", "Issues access tokens; metadata at <code>/.well-known/lws-configuration</code>", "Named by the protected resource metadata"],
    ["Access token", "RFC 9068 JWT whose <code>aud</code> includes the realm URI, valid for minutes", "Checked, cached and reused by the authenticator"],
  ],
)}

<h2 id="flow">What happens on a 401</h2>
<p>See the <a href="concepts.html#auth">sequence diagram</a>. This is the LWS OAuth Profile since 15 December 2026. With a
<code>TokenExchangeAuthenticator</code> configured, each client:</p>
<ol class="steps">
  <li>Parses <code>WWW-Authenticate: Bearer realm="…", resource_metadata="…"</code>. The realm must be an absolute URI.
  Without such a challenge, the <code>401</code> surfaces as an <em>unauthorized</em> error that carries the parsed
  challenges.</li>
  <li><strong>Checks where the metadata is.</strong> The <code>resource_metadata</code> URL must have the scheme, host and
  port of the URL requested. Otherwise it raises an authentication error and fetches nothing.</li>
  <li>Fetches the <strong>protected resource metadata</strong> (RFC 9728) and <strong>checks that its
  <code>resource</code> is the URL requested</strong>, character for character. It names the authorization servers.</li>
  <li><strong>Checks transport security.</strong> The AS and its token endpoint must use HTTPS unless they are on loopback
  (or <code>allowInsecureHttp</code> is set for testing). It also applies your optional <code>authorizationServerFilter</code>.</li>
  <li>Fetches the AS metadata (RFC 8414 path insertion) and checks that <code>issuer</code> is the authorization server
  the metadata named, and that <code>subject_token_types_supported</code> (if present) accepts your credential type.</li>
  <li>Posts an RFC 8693 token exchange with <code>resource</code> = the URL requested (RFC 8707), <code>subject_token</code>
  and <code>subject_token_type</code>. The authorization server maps that URL to its realm, and refuses one outside every
  realm it serves (<code>invalid_target</code>). OAuth errors become authentication errors carrying <code>error</code> and
  <code>error_description</code>.</li>
  <li><strong>Checks the token's audience.</strong> The access token's <code>aud</code> must include the realm of the
  challenge. A token that does not, or that is not a JWT, is neither presented nor kept.</li>
  <li>Caches the access token per (issuer, realm) until 30 s before it expires. Expiry comes from
  <code>expires_in</code>, else the JWT's <code>exp</code>, else 300 s. It then retries the original request once.</li>
</ol>
<p>None of these requests follows a redirect. A <code>401</code> that fails a check gets no token, and does not cost
you the token you have. Later requests to URLs inside the realm (taken as a directory) send the cached token straight
away. A <code>401</code> elsewhere asks for a token of its own: the authorization server's mapping of that URL to the realm
is half of the protection against a server that relays another server's challenge, and the audience check is the other
half. A <code>401</code> with a cached token discards it and runs the exchange once more. Concurrent requests for one URL
share a single in-flight exchange. Beyond the retry of a request that has just passed the checks, tokens are never sent
to URLs outside their realm, including across redirects.</p>
${callout("note", "Servers on earlier drafts", " From 19 October to 14 December 2026 the challenge had no <code>realm</code> and a <code>Link</code> named the storage. The clients still follow it: they check that the storage's root is on the origin requested, ask for a token for the storage (<code>resource</code> = the storage), and send it ahead inside the storage and its root, reusing it for other URLs' <code>401</code>s. Before 19 October the challenge was <code>Bearer as_uri=\"…\", realm=\"…\"</code> without <code>resource_metadata</code>: the request URL must lie inside the realm, which is then the token's <code>resource</code> and the only place it is sent.")}

<h2 id="self-signed">Self-signed identities</h2>
<p>Bots, server-side jobs and command-line tools usually hold their own key pair. With the self-signed
suite (<code>lws10-authn-ssi-cid</code>), the agent signs a short-lived JWT in which
<code>sub = iss = client_id = agent URI</code> and <code>aud</code> is the authorization server. The clients support
ES256 (P-256) and EdDSA (Ed25519). Signatures use the JOSE raw <code>r‖s</code> encoding, and each JWT carries a
<code>kid</code> and a random <code>jti</code>.</p>

<h3 id="did-key">did:key agents</h3>
<p>A <code>did:key</code> identifier is derived from the public key itself, so there is nothing to host. This is the
quickest way to get an identity. The trade-off is that you cannot rotate the key without changing the identity.</p>
${tabs(S["auth-didkey"])}

<h3 id="cid">HTTPS agents with a controlled identifier document</h3>
<p>To keep a stable identity across key rotations, give the agent an HTTPS URI and publish a
<a href="https://www.w3.org/TR/cid-1.0/">controlled identifier document</a> there. The authorization server
dereferences the agent URI and finds the verification key by the JWT's <code>kid</code>.</p>
${tabs(S["auth-cid"])}
${code("json", `
{
  "@context": ["https://www.w3.org/ns/cid/v1"],
  "id": "https://bot.example/agent",
  "authentication": [{
    "id": "https://bot.example/agent#key-1",
    "type": "JsonWebKey",
    "controller": "https://bot.example/agent",
    "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…", "kid": "key-1", "alg": "ES256" }
  }]
}`, { title: "https://bot.example/agent" })}

<h3 id="keys">Generating, persisting and importing keys</h3>
${tabs(S.keys)}
${callout("warn", "Protect private keys", " A private JWK or PEM is a long-lived credential. Keep it in a secret store, never in a repository. JavaScript keys are non-extractable unless you ask otherwise.")}

<h2 id="openid">OpenID Connect</h2>
<p>For people signing in through an OpenID provider, use any OIDC library for the login and hand the
<strong>ID token</strong> to <code>OpenIdCredentials</code>. It is sent as
<code>urn:ietf:params:oauth:token-type:id_token</code>. Pass a callback instead of a string to supply a fresh
token each time one is needed. The token goes as it is: since the Working Draft of 3 December 2026 the suite requires
its <code>aud</code> to include the client identifier, the token's <code>azp</code>, which is up to the provider that
issues it. For verifiers to trust the provider, the user's agent URI must resolve to a
controlled identifier document listing it:</p>
${code("json", `
{
  "@context": ["https://www.w3.org/ns/cid/v1"],
  "id": "https://id.example/alice",
  "service": [{ "type": "https://www.w3.org/ns/lws#OpenIdProvider", "serviceEndpoint": "https://openid.example" }]
}`)}
${tabs(S["auth-openid"])}

<h2 id="saml">SAML 2.0</h2>
<p><code>SamlCredentials</code> sends a signed assertion as <code>urn:ietf:params:oauth:token-type:saml2</code>,
base64url-encoded as RFC 8693 requires. Raw XML is encoded for you. Trust in SAML identity providers is
established out of band by the authorization server.</p>
${tabs(S["auth-saml"])}

<h2 id="bearer">Existing access tokens</h2>
<p>If you obtain access tokens yourself, <code>BearerTokenAuthenticator</code> sends them as
<code>Authorization: Bearer</code>. Give it a realm, a URL prefix, so the token never leaves that storage.</p>
${tabs(S["auth-bearer"])}

<h2 id="options">Options</h2>
${tabs(S["auth-options"])}
${table(
  ["Option", "Default", "Purpose"],
  [
    ["<code>allowInsecureHttp</code>", "<code>false</code>", "Permit <code>http://</code> authorization servers on non-loopback hosts (testing only)"],
    ["<code>authorizationServerFilter(issuer, storage)</code>", "allow all", "Refuse to send credentials to authorization servers you don't trust; <code>storage</code> is the token's audience, the realm URI (or, on servers of earlier drafts, the storage)"],
    ["refresh skew / margin", "30 s", "How long before expiry a cached access token is replaced"],
    ["self-signed lifetime", "300 s", "Lifetime of each self-signed JWT credential"],
  ],
)}

<h2 id="custom">Custom authenticators</h2>
<p>Any scheme fits the two-method <code>Authenticator</code> interface: API keys, cookies, DPoP or mutual TLS
headers. <code>authorize</code> runs before every request, including redirected ones. <code>handleChallenge</code> runs
on a <code>401</code> and returns whether to retry once.</p>
${tabs(S["custom-authenticator"])}

<h2 id="security">Security considerations</h2>
<ul>
  <li><strong>A storage chooses the authorization server.</strong> Self-signed credentials are audience-bound
  to that server, so a malicious storage gains nothing from them. Static OpenID or SAML tokens may not be
  audience-restricted, so restrict them with <code>authorizationServerFilter</code> or obtain audience-restricted tokens.</li>
  <li><strong>The discovery checks and the audience check are not optional.</strong> The LWS OAuth Profile requires them:
  together with the authorization server's mapping of the URL requested to its realm, they stop a server from collecting
  a token for another server.</li>
  <li><strong>Server-side applications.</strong> The metadata URL and the authorization servers are chosen
  by the resource server, and the client fetches them. A server that runs a client on others' behalf should limit what
  it may reach (RFC 9728 §7.7).</li>
  <li><strong>Short lifetimes.</strong> Access tokens should live five minutes or less. Self-signed credentials
  default to five minutes and are cached per audience until shortly before expiry.</li>
  <li><strong>TLS everywhere.</strong> Bearer tokens and ID tokens grant access to whoever holds them.</li>
</ul>
`,
};
