<?php
// SPDX-License-Identifier: MIT
declare(strict_types=1);

namespace Ebremer\Lws\Access;

use Ebremer\Lws\ResourceType;

/**
 * An access grant: a storage controller grants an agent access. Its policies are ODRL `Agreement`s, and every
 * permission of one built here names its assigner.
 */
final class AccessGrant extends AccessDocument
{
    protected static function documentType(): string
    {
        return ResourceType::ACCESS_GRANT;
    }
}
