// SPDX-License-Identifier: MIT
package com.ebremer.lws.access;

import com.ebremer.lws.Lws;
import com.ebremer.lws.internal.Json;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * What a permission applies to (the LWS ODRL Access Profile, lws10-odrl-profile): either one Storage Resource,
 * written as its URI (a container as a single resource does not cover its members), or the asset collection of a
 * container, written {@code {"type": "AssetCollection", "source": …, "refinement": […]}}, which covers the container
 * and everything in it that satisfies every refinement.
 *
 * @param resource the single Storage Resource, when the target is one
 * @param source the container of the asset collection, when the target is one
 * @param refinements the collection's refinements (none for a single resource)
 */
public record AccessTarget(Optional<URI> resource, Optional<URI> source, List<Constraint> refinements) {
    public AccessTarget {
        Objects.requireNonNull(resource, "resource");
        Objects.requireNonNull(source, "source");
        refinements = List.copyOf(refinements);
        if (resource.isPresent() == source.isPresent()) {
            throw new IllegalArgumentException("An access target is either a resource or an asset collection");
        }
    }

    /** One Storage Resource. */
    public static AccessTarget resource(URI resource) {
        return new AccessTarget(Optional.of(resource), Optional.empty(), List.of());
    }

    /** The asset collection of {@code container}, narrowed by {@code refinements}. */
    public static AccessTarget collection(URI container, Constraint... refinements) {
        return new AccessTarget(Optional.empty(), Optional.of(container), List.of(refinements));
    }

    /** Whether this is an asset collection. */
    public boolean isCollection() {
        return source.isPresent();
    }

    JsonNode toJson() {
        if (resource.isPresent()) return TextNode.valueOf(resource.get().toString());
        ObjectNode o = Json.object();
        o.put("type", Lws.Type.ASSET_COLLECTION);
        o.put("source", source.orElseThrow().toString());
        if (!refinements.isEmpty()) o.set("refinement", Constraint.toJson(refinements));
        return o;
    }

    /** The targets of a {@code target} member: one value or an array; entries of neither kind are skipped. */
    static List<AccessTarget> parseList(JsonNode n) {
        List<AccessTarget> out = new ArrayList<>();
        if (n == null || n.isNull() || n.isMissingNode()) return out;
        for (JsonNode t : n.isArray() ? n : List.of(n)) {
            if (t.isTextual()) {
                out.add(resource(URI.create(t.textValue())));
            } else if (t.isObject() && isAssetCollection(Json.stringOrArray(t.get("type"))) && Json.text(t, "source") != null) {
                out.add(new AccessTarget(Optional.empty(), Optional.of(URI.create(Json.text(t, "source"))),
                        Constraint.parseList(t.get("refinement"))));
            }
        }
        return out;
    }

    private static boolean isAssetCollection(List<String> types) {
        String t = Lws.Type.ASSET_COLLECTION;
        return types.contains(t) || types.contains("http://www.w3.org/ns/odrl/2/" + t) || types.contains("odrl:" + t);
    }
}
