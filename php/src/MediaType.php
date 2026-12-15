<?php
// SPDX-License-Identifier: MIT
declare(strict_types=1);

namespace Ebremer\Lws;

/** Media types. */
final class MediaType
{
    /** JSON-LD in the LWS profile: containers, subscriptions, access requests and grants, index pages, request bodies. */
    public const LWS_JSONLD = 'application/ld+json; profile="https://www.w3.org/ns/lws/v1"';
    /** A controlled identifier document (CID 1.0): the storage description. */
    public const CID = 'application/cid';
    /**
     * The container media type of the drafts before 23 November 2026, still read.
     *
     * @deprecated use {@see self::LWS_JSONLD}
     */
    public const LWS_JSON = 'application/lws+json';
    /**
     * The storage description media type of the drafts before 23 November 2026, still read.
     *
     * @deprecated use {@see self::CID}
     */
    public const LWS_CID = 'application/lws+cid';
    public const LINKSET_JSON = 'application/linkset+json';
    /** Turtle: the media type every description resource is available in (lws10-core "Auxiliary description resource"). */
    public const TURTLE = 'text/turtle';
    public const JSON_PATCH = 'application/json-patch+json';
    public const LWS_QUERY_JSON = 'application/lws-query+json';
    public const LD_JSON = 'application/ld+json';
    public const JSON = 'application/json';
    public const PROBLEM_JSON = 'application/problem+json';
    public const FORM = 'application/x-www-form-urlencoded';

    private function __construct()
    {
    }
}
