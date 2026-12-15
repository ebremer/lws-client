// SPDX-License-Identifier: MIT
package com.ebremer.lws;

import com.ebremer.lws.internal.Json;
import com.ebremer.lws.internal.Uris;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.net.URI;
import java.time.Instant;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.regex.Pattern;

/**
 * One member of a container listing (or of a type search result).
 *
 * @param id the absolute URI of the member
 * @param types the raw type values
 * @param representations the representations of a data resource, in the listing's order (see {@link Representation});
 *     none for a container
 * @param modified the last modification time, when parseable
 * @param modifiedRaw the {@code modified} value as sent
 * @param raw the JSON object
 */
public record ContainedResource(URI id, List<String> types, List<Representation> representations,
                                Optional<Instant> modified, Optional<String> modifiedRaw, ObjectNode raw) {
    public ContainedResource {
        types = List.copyOf(types);
        representations = List.copyOf(representations);
    }

    /** Parses a contained resource description, resolving its id against {@code base}. */
    public static ContainedResource parse(JsonNode node, URI base) {
        ObjectNode o = Json.requireObject(node, "Contained resource description");
        String idText = Json.text(o, "id");
        if (idText == null) throw new LwsProtocolException("Contained resource description without id");
        URI id = Uris.resolveOrNull(base, idText);
        if (id == null) throw new LwsProtocolException("Invalid contained resource id: " + idText);
        String modifiedRaw = Json.text(o, "modified");
        return new ContainedResource(id, Json.stringOrArray(o.get("type")), Representation.listOf(o),
                Json.instant(modifiedRaw), Optional.ofNullable(modifiedRaw), o);
    }

    private static final Pattern ABSOLUTE_IRI = Pattern.compile("^[A-Za-z][A-Za-z0-9+.-]*:.*", Pattern.DOTALL);

    /**
     * Exposed metadata (lws10-core "Enriching contained resource descriptions"): the members whose names are
     * absolute IRIs, in order, each with its JSON-LD value as received.
     */
    public Map<String, JsonNode> properties() {
        Map<String, JsonNode> out = new LinkedHashMap<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = raw.properties().iterator(); it.hasNext(); ) {
            Map.Entry<String, JsonNode> e = it.next();
            if (ABSOLUTE_IRI.matcher(e.getKey()).matches()) out.put(e.getKey(), e.getValue());
        }
        return Collections.unmodifiableMap(out);
    }

    /** The value of the member named {@code iri} (an exposed property), as received. */
    public Optional<JsonNode> property(String iri) {
        return Optional.ofNullable(raw.get(iri));
    }

    /** The media type of the first representation (lws10-core requires one for a data resource). */
    public Optional<String> format() {
        return representations.isEmpty() ? Optional.empty() : Optional.of(representations.get(0).format());
    }

    /** The size in bytes of the first representation. */
    public OptionalLong size() {
        return representations.isEmpty() ? OptionalLong.empty() : representations.get(0).size();
    }

    /** Whether the member declares {@code type} (LWS short terms match their full IRIs). */
    public boolean hasType(String type) {
        return Lws.hasType(types, type);
    }

    /** Whether the member is a container. */
    public boolean isContainer() {
        return hasType(Lws.Type.CONTAINER);
    }

    /** Whether the member is a data resource. */
    public boolean isDataResource() {
        return hasType(Lws.Type.DATA_RESOURCE);
    }
}
