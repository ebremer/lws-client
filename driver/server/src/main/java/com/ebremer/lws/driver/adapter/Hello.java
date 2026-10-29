// SPDX-License-Identifier: MIT
package com.ebremer.lws.driver.adapter;

import java.util.ArrayList;
import java.util.List;
import tools.jackson.databind.JsonNode;

/**
 * What an adapter announces when it starts (driver/PROTOCOL.md section 3): the protocol it speaks, the client under
 * test, the kinds of {@code configure} authentication the client supports, and the operations it implements.
 *
 * @param client the client under test
 * @param language the client's language; informative only, and null when the hello gives none
 * @param auth the kinds of authentication the client supports: {@code none}, {@code bearer}, {@code cid},
 *     {@code openid}, {@code saml}
 * @param operations the operations the adapter lists
 */
public record Hello(String protocol, Client client, String language, List<String> auth, List<String> operations) {

    public Hello {
        auth = List.copyOf(auth);
        operations = List.copyOf(operations);
    }

    /**
     * The client under test, as the hello names it.
     *
     * @param name its name, never blank
     * @param version its version, or null
     * @param homepage its homepage, or null
     */
    public record Client(String name, String version, String homepage) {

        /** The name, followed by the version when there is one: {@code lws-client (Go) 0.1.0}. */
        public String nameAndVersion() {
            return version == null ? name : name + " " + version;
        }
    }

    static Hello of(JsonNode hello) {
        String protocol = text(hello, "protocol");
        JsonNode client = hello.get("client");
        if (client == null || !client.isObject()) {
            throw new IllegalArgumentException("client is not an object");
        }
        String name = text(client, "name");
        if (name.isBlank()) {
            throw new IllegalArgumentException("client's name is blank");
        }
        return new Hello(protocol, new Client(name, optionalText(client, "version"), optionalText(client, "homepage")),
                optionalText(hello, "language"), texts(hello, "auth"), texts(hello, "operations"));
    }

    /** Whether the adapter implements an operation: one it lists, and {@code configure} and {@code shutdown} always. */
    public boolean supports(String operation) {
        return operation.equals("configure") || operation.equals("shutdown") || operations.contains(operation);
    }

    private static String text(JsonNode node, String name) {
        JsonNode value = node.get(name);
        if (value == null || !value.isString()) {
            throw new IllegalArgumentException(name + " is not a string");
        }
        return value.asString();
    }

    private static String optionalText(JsonNode node, String name) {
        JsonNode value = node.get(name);
        if (value == null || value.isNull()) {
            return null;
        }
        if (!value.isString()) {
            throw new IllegalArgumentException(name + " is not a string");
        }
        return value.asString();
    }

    private static List<String> texts(JsonNode node, String name) {
        JsonNode values = node.get(name);
        if (values == null || !values.isArray()) {
            throw new IllegalArgumentException(name + " is not a list");
        }
        List<String> list = new ArrayList<>();
        for (JsonNode value : values) {
            if (!value.isString()) {
                throw new IllegalArgumentException("an entry of " + name + " is not a string");
            }
            list.add(value.asString());
        }
        return list;
    }
}
