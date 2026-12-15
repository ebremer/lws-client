// SPDX-License-Identifier: MIT
package com.ebremer.lws.access;

import com.ebremer.lws.Lws;
import com.ebremer.lws.LwsProtocolException;
import com.ebremer.lws.internal.Json;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.net.URI;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

/**
 * An ODRL constraint limiting a permission ({@code leftOperand operator rightOperand}), or a refinement of an
 * asset collection, which has the same shape (the LWS ODRL Access Profile, lws10-odrl-profile). All constraints
 * of a permission must be satisfied, as must all refinements of a collection by a member it covers.
 *
 * <p>A right operand that is a URI is a node object {@code {"id": uri}}, a plain string an {@code xsd:string}, and
 * other values value objects {@code {"@value": lexical, "type": datatype}}; it is kept as received.
 *
 * @param leftOperand {@code client}, {@code purpose}, {@code dateTime} (constraints); {@code format}, {@code type}
 *     (refinements); …
 * @param operator {@code eq}, {@code isAnyOf}, {@code gteq}, {@code lteq}, …
 * @param rightOperand the comparison value
 */
public record Constraint(String leftOperand, String operator, JsonNode rightOperand) {
    public Constraint {
        Objects.requireNonNull(leftOperand, "leftOperand");
        Objects.requireNonNull(operator, "operator");
        Objects.requireNonNull(rightOperand, "rightOperand");
    }

    /** A generic constraint; {@code rightOperand} may be any Jackson-serialisable value. */
    public static Constraint of(String leftOperand, String operator, Object rightOperand) {
        return new Constraint(leftOperand, operator, Json.valueToTree(rightOperand));
    }

    /** {@code purpose eq {"id": purpose}}: the intended use of the access. */
    public static Constraint purpose(URI purpose) {
        return new Constraint(Lws.Access.OPERAND_PURPOSE, Lws.Access.OPERATOR_EQ, node(purpose));
    }

    /** {@code purpose isAnyOf [{"id": purpose}, …]}. */
    public static Constraint purposeAnyOf(Collection<URI> purposes) {
        return new Constraint(Lws.Access.OPERAND_PURPOSE, Lws.Access.OPERATOR_IS_ANY_OF, nodes(purposes));
    }

    /** {@code client eq <client identifier>}: the client application, by the identifier in the agent's credential. */
    public static Constraint client(URI clientId) {
        return of(Lws.Access.OPERAND_CLIENT, Lws.Access.OPERATOR_EQ, clientId.toString());
    }

    /** A refinement of an asset collection: {@code format eq <mediaType>}. */
    public static Constraint format(String mediaType) {
        return of(Lws.Access.OPERAND_FORMAT, Lws.Access.OPERATOR_EQ, mediaType);
    }

    /** A refinement of an asset collection: {@code format isAnyOf [mediaTypes]}. */
    public static Constraint formatAnyOf(Collection<String> mediaTypes) {
        return of(Lws.Access.OPERAND_FORMAT, Lws.Access.OPERATOR_IS_ANY_OF, List.copyOf(mediaTypes));
    }

    /** A refinement of an asset collection: {@code type eq {"id": type}}, matching the member's {@code rel="type"} links. */
    public static Constraint type(URI type) {
        return new Constraint(Lws.Access.OPERAND_TYPE, Lws.Access.OPERATOR_EQ, node(type));
    }

    /** A refinement of an asset collection: {@code type isAnyOf [{"id": type}, …]}. */
    public static Constraint typeAnyOf(Collection<URI> types) {
        return new Constraint(Lws.Access.OPERAND_TYPE, Lws.Access.OPERATOR_IS_ANY_OF, nodes(types));
    }

    /** {@code dateTime gteq {"@value": instant, "type": "xsd:dateTime"}}: access starts at {@code instant}. */
    public static Constraint notBefore(Instant instant) {
        return new Constraint(Lws.Access.OPERAND_DATE_TIME, Lws.Access.OPERATOR_GTEQ, dateTime(instant));
    }

    /** {@code dateTime lteq {"@value": instant, "type": "xsd:dateTime"}}: access ends at {@code instant}. */
    public static Constraint notAfter(Instant instant) {
        return new Constraint(Lws.Access.OPERAND_DATE_TIME, Lws.Access.OPERATOR_LTEQ, dateTime(instant));
    }

    ObjectNode toJson() {
        ObjectNode o = Json.object();
        o.put("leftOperand", leftOperand);
        o.put("operator", operator);
        o.set("rightOperand", rightOperand);
        return o;
    }

    static Constraint parse(JsonNode n) {
        String l = Json.text(n, "leftOperand");
        String op = Json.text(n, "operator");
        JsonNode r = n.get("rightOperand");
        if (l == null || op == null || r == null) throw new LwsProtocolException("Incomplete constraint");
        return new Constraint(l, op, r);
    }

    /** The constraints of a {@code constraint} or {@code refinement} member (none when it is absent). */
    static List<Constraint> parseList(JsonNode n) {
        if (n == null || !n.isArray()) return List.of();
        List<Constraint> out = new java.util.ArrayList<>();
        n.forEach(x -> out.add(parse(x)));
        return List.copyOf(out);
    }

    static ArrayNode toJson(List<Constraint> list) {
        ArrayNode a = Json.array();
        for (Constraint c : list) a.add(c.toJson());
        return a;
    }

    private static ObjectNode node(URI uri) {
        ObjectNode o = Json.object();
        o.put("id", uri.toString());
        return o;
    }

    private static ArrayNode nodes(Collection<URI> uris) {
        ArrayNode a = Json.array();
        for (URI u : uris) a.add(node(u));
        return a;
    }

    private static ObjectNode dateTime(Instant instant) {
        ObjectNode o = Json.object();
        o.put("@value", instant.toString());
        o.put("type", Lws.XSD_DATE_TIME);
        return o;
    }
}
