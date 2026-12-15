<?php
// SPDX-License-Identifier: MIT
declare(strict_types=1);

namespace Ebremer\Lws;

/** Resource and document types. The three resource types are full IRIs (short terms are equivalent, see {@see Vocabulary::typeMatches()}). */
final class ResourceType
{
    public const CONTAINER = 'https://www.w3.org/ns/lws#Container';
    public const DATA_RESOURCE = 'https://www.w3.org/ns/lws#DataResource';
    public const STORAGE_RESOURCE = 'https://www.w3.org/ns/lws#StorageResource';
    public const STORAGE = 'Storage';
    public const NOTIFICATION = 'Notification';
    public const CONTAINER_PAGE = 'ContainerPage';
    public const TYPE_INDEX = 'TypeIndex';
    public const ACCESS_REQUEST = 'AccessRequest';
    public const ACCESS_GRANT = 'AccessGrant';
    /** An ODRL policy in an access request (the LWS ODRL Access Profile). */
    public const REQUEST = 'Request';
    /** An ODRL policy in an access grant. */
    public const AGREEMENT = 'Agreement';
    /** A container target with its members. */
    public const ASSET_COLLECTION = 'AssetCollection';
    /**
     * The policy type of the drafts before 15 December 2026, still read.
     *
     * @deprecated policies are now ODRL `Request` and `Agreement` policies
     */
    public const ACCESS_POLICY = 'AccessPolicy';

    private function __construct()
    {
    }
}
