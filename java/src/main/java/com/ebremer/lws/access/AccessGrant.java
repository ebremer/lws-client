// SPDX-License-Identifier: MIT
package com.ebremer.lws.access;

import com.ebremer.lws.Lws;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * A record, created by a storage controller, of access granted to an agent, whose policies are ODRL
 * {@code Agreement}s of the LWS ODRL Access Profile: every permission names its {@code assigner}. Creating or
 * revoking (deleting) a grant makes the server adjust its access policies.
 *
 * @param id the document's URL, when it has one
 * @param types the types (includes {@code AccessGrant})
 * @param storage the storage
 * @param inbox where to notify about the grant
 * @param access the granted access
 * @param raw the JSON document when parsed from a server, else null
 */
public record AccessGrant(Optional<URI> id, List<String> types, URI storage, Optional<URI> inbox, List<AccessPolicy> access,
                          ObjectNode raw) implements AccessDocument {
    public AccessGrant {
        Objects.requireNonNull(id, "id");
        types = List.copyOf(types);
        access = List.copyOf(access);
        Objects.requireNonNull(storage, "storage");
        if (access.isEmpty()) throw new IllegalArgumentException("An access grant needs at least one access policy");
    }

    /** Parses an access grant document (policies of the earlier shape too). */
    public static AccessGrant parse(JsonNode json) {
        Parts p = AccessDocument.parseParts(json, Lws.Type.ACCESS_GRANT);
        return new AccessGrant(p.id(), p.types(), p.storage(), p.inbox(), p.access(), p.raw());
    }

    /**
     * A grant mirroring an access request (same storage, inbox and permissions), every permission granted by
     * {@code assigner}.
     */
    public static AccessGrant approving(AccessRequest request, URI assigner) {
        Objects.requireNonNull(assigner, "assigner");
        return new AccessGrant(Optional.empty(), List.of(Lws.Type.ACCESS_GRANT), request.storage(), request.inbox(),
                request.access().stream().map(p -> p.withAssigner(assigner)).toList(), null);
    }

    public static Builder builder() {
        return new Builder();
    }

    /** Builder for {@link AccessGrant}. */
    public static final class Builder {
        private URI storage;
        private URI inbox;
        private final List<AccessPolicy> access = new ArrayList<>();

        private Builder() {}

        public Builder storage(URI storage) {
            this.storage = storage;
            return this;
        }

        public Builder inbox(URI inbox) {
            this.inbox = inbox;
            return this;
        }

        public Builder access(AccessPolicy policy) {
            access.add(policy);
            return this;
        }

        /** Builds the grant; every permission must have a target and name its assigner. */
        public AccessGrant build() {
            if (storage == null) throw new IllegalStateException("storage is required");
            if (access.isEmpty()) throw new IllegalStateException("at least one access policy is required");
            for (AccessPolicy p : access) {
                if (p.permissions().isEmpty()) throw new IllegalStateException("every access policy needs a permission");
                for (Permission x : p.permissions()) {
                    if (x.targets().isEmpty()) throw new IllegalStateException("every permission needs a target");
                    if (x.assigner().isEmpty()) throw new IllegalStateException("every permission of an access grant needs an assigner");
                }
            }
            return new AccessGrant(Optional.empty(), List.of(Lws.Type.ACCESS_GRANT), storage, Optional.ofNullable(inbox), access, null);
        }
    }
}
