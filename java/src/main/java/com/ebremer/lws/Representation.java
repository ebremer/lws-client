// SPDX-License-Identifier: MIT
package com.ebremer.lws;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.OptionalLong;

/**
 * One representation of a data resource, as a container listing describes it (lws10-core since 23 November 2026,
 * #277): its media type and, when the server gives it, its size.
 *
 * @param format the media type
 * @param size the size in bytes (absent unless the server gave a non-negative integer)
 * @param raw the JSON object (for a member of the drafts before 23 November 2026, the member itself)
 */
public record Representation(String format, OptionalLong size, ObjectNode raw) {
    public Representation {
        Objects.requireNonNull(format, "format");
        Objects.requireNonNull(size, "size");
    }

    /**
     * The representations of a listed member, in order. A {@code representations} member that is a single object
     * counts as a list of one, and an entry that is not an object or has no string {@code format} is skipped. A
     * member without {@code representations} but with a string {@code format} of its own (the drafts before
     * 23 November 2026) has one representation, of that format and its {@code size}. Otherwise (a container) none.
     */
    static List<Representation> listOf(ObjectNode item) {
        JsonNode node = item.get("representations");
        if (node != null && !node.isNull()) {
            List<Representation> out = new ArrayList<>();
            if (node.isArray()) {
                for (JsonNode entry : node) of(entry, out);
            } else {
                of(node, out);
            }
            return Collections.unmodifiableList(out);
        }
        JsonNode format = item.get("format");
        if (format != null && format.isTextual()) return List.of(new Representation(format.textValue(), size(item), item));
        return List.of();
    }

    private static void of(JsonNode entry, List<Representation> out) {
        if (entry == null || !entry.isObject()) return;
        JsonNode format = entry.get("format");
        if (format == null || !format.isTextual()) return;
        out.add(new Representation(format.textValue(), size(entry), (ObjectNode) entry));
    }

    /** {@code size}, when it is a non-negative integer (a JSON number with no fraction). */
    private static OptionalLong size(JsonNode o) {
        JsonNode v = o.get("size");
        if (v == null || !v.isNumber()) return OptionalLong.empty();
        if (v.isIntegralNumber()) {
            return v.canConvertToLong() && v.longValue() >= 0 ? OptionalLong.of(v.longValue()) : OptionalLong.empty();
        }
        double d = v.doubleValue();
        return d >= 0 && d == Math.floor(d) && d < 9.0e18 ? OptionalLong.of((long) d) : OptionalLong.empty();
    }
}
