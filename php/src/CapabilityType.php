<?php
// SPDX-License-Identifier: MIT
declare(strict_types=1);

namespace Ebremer\Lws;

/** Capability types of a storage description (`capability[].type`). */
final class CapabilityType
{
    /** Resources can move between containers by a change of their `up` link (see {@see LwsClient::move()}). */
    public const MOVE_RESOURCE = 'MoveResource';
    /**
     * Container listings carry properties from their members' description resources (lws10-core, #323; see
     * {@see Model\StorageDescription::exposedMetadataCapability()}).
     */
    public const EXPOSED_METADATA = 'ExposedMetadata';

    private function __construct()
    {
    }
}
