// SPDX-License-Identifier: MIT
package com.ebremer.lws.auth;

import java.net.URI;

/**
 * Where a subject token will be presented.
 *
 * @param issuer the authorization server issuer — the audience for self-signed tokens
 * @param storage the access token's audience: the realm URI of the challenge (the LWS OAuth Profile since 15
 *     December 2026), the storage of the drafts from 19 October to 14 December 2026, or the {@code realm} of a
 *     challenge of the drafts before 19 October 2026
 * @param metadata the authorization server metadata
 */
public record CredentialContext(URI issuer, URI storage, AuthorizationServerMetadata metadata) {}
