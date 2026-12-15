// SPDX-License-Identifier: MIT
package com.ebremer.lws.access;

import com.ebremer.lws.Lws;
import com.ebremer.lws.internal.Json;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * An access policy of the LWS ODRL Access Profile (lws10-odrl-profile, an ODRL profile since 15 December 2026):
 * an ODRL {@code Request} in an access request, an {@code Agreement} in a grant, made of permissions.
 *
 * <p>A policy of the drafts before 15 December 2026 ({@code AccessPolicy}, with its own {@code action},
 * {@code assignee}, {@code target} and {@code constraint}) is read as a policy of one permission whose targets are
 * the URIs of its {@code target.value}, single resources; written again, it takes the new shape.
 *
 * @param types the policy types as given or read; {@code Request} or {@code Agreement} is added when written
 * @param uid the policy's identifier
 * @param profile the ODRL profile; {@link Lws#ODRL_PROFILE} when written without
 * @param permissions the permissions
 */
public record AccessPolicy(List<String> types, Optional<URI> uid, Optional<String> profile, List<Permission> permissions) {
    public AccessPolicy {
        types = List.copyOf(types);
        java.util.Objects.requireNonNull(uid, "uid");
        java.util.Objects.requireNonNull(profile, "profile");
        permissions = List.copyOf(permissions);
    }

    public static Builder builder() {
        return new Builder();
    }

    /** This policy with every permission granted by {@code assigner}, as an access grant needs. */
    AccessPolicy withAssigner(URI assigner) {
        return new AccessPolicy(types, uid, profile, permissions.stream().map(p -> p.withAssigner(assigner)).toList());
    }

    /** The JSON of this policy in an access request ({@code grant} false) or grant. */
    ObjectNode toJson(boolean grant) {
        ObjectNode o = Json.object();
        String policyType = grant ? Lws.Type.AGREEMENT : Lws.Type.REQUEST;
        List<String> written = new ArrayList<>();
        for (String t : types) {
            if (!Lws.hasType(List.of(t), Lws.Type.ACCESS_POLICY) && !written.contains(t)) written.add(t);
        }
        if (!written.contains(policyType)) written.add(0, policyType);
        o.set("type", Json.stringArray(written));
        uid.ifPresent(u -> o.put("uid", u.toString()));
        o.put("profile", profile.orElse(Lws.ODRL_PROFILE));
        ArrayNode a = o.putArray("permission");
        for (Permission p : permissions) a.add(p.toJson());
        return o;
    }

    static AccessPolicy parse(JsonNode n) {
        List<String> types = Json.stringOrArray(n.get("type"));
        JsonNode permission = n.get("permission");
        if (permission != null && permission.isArray()) {
            List<Permission> permissions = new ArrayList<>();
            permission.forEach(p -> {
                if (p.isObject()) permissions.add(Permission.parse(p));
            });
            String uid = Json.text(n, "uid");
            return new AccessPolicy(types, Optional.ofNullable(uid).map(URI::create),
                    Optional.ofNullable(Json.text(n, "profile")), permissions);
        }
        // The drafts before 15 December 2026: the policy is its one permission, its target values single resources.
        String assignee = Json.text(n, "assignee");
        if (assignee == null) throw new IllegalArgumentException("An access policy has no assignee");
        List<AccessTarget> targets = new ArrayList<>();
        JsonNode target = n.get("target");
        if (target != null && target.isObject()) {
            for (String v : Json.stringOrArray(target.get("value"))) targets.add(AccessTarget.resource(URI.create(v)));
        }
        Permission only = new Permission(Json.stringOrArray(n.get("action")), URI.create(assignee), Optional.empty(), targets,
                Constraint.parseList(n.get("constraint")));
        return new AccessPolicy(types, Optional.empty(), Optional.empty(), List.of(only));
    }

    /** Builder for {@link AccessPolicy}: {@code Request} or {@code Agreement} and the profile are filled in when written. */
    public static final class Builder {
        private URI uid;
        private final List<Permission> permissions = new ArrayList<>();

        private Builder() {}

        /** The policy's identifier. */
        public Builder uid(URI uid) {
            this.uid = uid;
            return this;
        }

        /** Adds a permission. */
        public Builder permission(Permission permission) {
            permissions.add(permission);
            return this;
        }

        public AccessPolicy build() {
            if (permissions.isEmpty()) throw new IllegalStateException("at least one permission is required");
            return new AccessPolicy(List.of(), Optional.ofNullable(uid), Optional.empty(), permissions);
        }
    }
}
