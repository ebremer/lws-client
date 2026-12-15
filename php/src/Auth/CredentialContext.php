<?php
// SPDX-License-Identifier: MIT
declare(strict_types=1);

namespace Ebremer\Lws\Auth;

/** Where a subject token will be presented: the authorization server, the token's audience and the server's metadata. */
final class CredentialContext
{
    /**
     * @param string $issuer the authorization server
     * @param string $storage the access token's audience: the challenge's realm URI (the LWS OAuth Profile since
     *     15 December 2026, whose token request names the URL requested), or the storage the token is requested for (the
     *     drafts from 19 October to 14 December 2026; with the challenge of the drafts before, its realm)
     * @param AuthorizationServerMetadata $metadata whose `issuer` is the audience of self-signed tokens
     */
    public function __construct(public readonly string $issuer, public readonly string $storage, public readonly AuthorizationServerMetadata $metadata)
    {
    }
}
