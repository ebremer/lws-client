// SPDX-License-Identifier: MIT
package com.ebremer.lws.access;

import com.ebremer.lws.internal.Json;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * An ODRL permission of an access policy (the LWS ODRL Access Profile, lws10-odrl-profile): who
 * ({@code assignee}) may do what ({@code actions}) to what ({@code targets}) under which {@code constraints}, and,
 * in a grant, who grants it ({@code assigner}).
 *
 * @param actions {@code read}, {@code modify}, {@code create}, {@code delete}
 * @param assignee the agent ({@link com.ebremer.lws.Lws#PUBLIC_AGENT} for every agent)
 * @param assigner the party granting the access (REQUIRED in a grant)
 * @param targets the targets (one or more)
 * @param constraints the constraints (all must hold)
 */
public record Permission(List<String> actions, URI assignee, Optional<URI> assigner, List<AccessTarget> targets,
                         List<Constraint> constraints) {
    public Permission {
        actions = List.copyOf(actions);
        Objects.requireNonNull(assignee, "assignee");
        Objects.requireNonNull(assigner, "assigner");
        targets = List.copyOf(targets);
        constraints = List.copyOf(constraints);
        if (actions.isEmpty()) throw new IllegalArgumentException("A permission needs at least one action");
    }

    public static Builder builder() {
        return new Builder();
    }

    /** This permission with {@code assigner} as the party granting it. */
    public Permission withAssigner(URI assigner) {
        return new Permission(actions, assignee, Optional.of(assigner), targets, constraints);
    }

    ObjectNode toJson() {
        ObjectNode o = Json.object();
        o.set("action", Json.stringArray(actions));
        assigner.ifPresent(a -> o.put("assigner", a.toString()));
        o.put("assignee", assignee.toString());
        if (targets.size() == 1) {
            o.set("target", targets.get(0).toJson());
        } else if (!targets.isEmpty()) {
            ArrayNode a = o.putArray("target");
            for (AccessTarget t : targets) a.add(t.toJson());
        }
        if (!constraints.isEmpty()) o.set("constraint", Constraint.toJson(constraints));
        return o;
    }

    static Permission parse(JsonNode n) {
        String assignee = Json.text(n, "assignee");
        if (assignee == null) throw new IllegalArgumentException("A permission has no assignee");
        String assigner = Json.text(n, "assigner");
        return new Permission(Json.stringOrArray(n.get("action")), URI.create(assignee),
                Optional.ofNullable(assigner).map(URI::create), AccessTarget.parseList(n.get("target")),
                Constraint.parseList(n.get("constraint")));
    }

    /** Builder for {@link Permission}. */
    public static final class Builder {
        private final List<String> actions = new ArrayList<>();
        private URI assignee;
        private URI assigner;
        private final List<AccessTarget> targets = new ArrayList<>();
        private final List<Constraint> constraints = new ArrayList<>();

        private Builder() {}

        /** Adds actions ({@code read}, {@code modify}, {@code create}, {@code delete}). */
        public Builder actions(String... actions) {
            this.actions.addAll(List.of(actions));
            return this;
        }

        public Builder assignee(URI assignee) {
            this.assignee = assignee;
            return this;
        }

        /** The party granting the access (REQUIRED in a grant, OPTIONAL in a request). */
        public Builder assigner(URI assigner) {
            this.assigner = assigner;
            return this;
        }

        /** Adds a target. */
        public Builder target(AccessTarget target) {
            targets.add(target);
            return this;
        }

        /** Adds a constraint. */
        public Builder constraint(Constraint constraint) {
            constraints.add(constraint);
            return this;
        }

        public Permission build() {
            if (assignee == null) throw new IllegalStateException("assignee is required");
            if (actions.isEmpty()) throw new IllegalStateException("at least one action is required");
            if (targets.isEmpty()) throw new IllegalStateException("at least one target is required");
            return new Permission(actions, assignee, Optional.ofNullable(assigner), targets, constraints);
        }
    }
}
