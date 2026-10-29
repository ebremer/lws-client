// SPDX-License-Identifier: MIT
package com.ebremer.lws.driver;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * An adapter for the tests: it speaks touchstone-driver/1 but drives no client. It answers {@code read},
 * {@code create}, {@code delete} and {@code verify_notification} with canned results, so that the server's
 * plumbing can be tested without any language toolchain. Its hello leaves out {@code configure} and
 * {@code shutdown}, which an adapter implements whether it lists them or not. It writes the value of
 * {@code LWS_DRIVER_INSECURE_HTTP} it was started with to its log.
 */
public final class FakeAdapter {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private FakeAdapter() {
    }

    public static void main(String[] args) throws Exception {
        PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        System.setOut(System.err);
        System.err.println("fake adapter started");
        System.err.println("LWS_DRIVER_INSECURE_HTTP=" + System.getenv("LWS_DRIVER_INSECURE_HTTP"));
        ObjectNode hello = JSON.createObjectNode();
        ObjectNode h = hello.putObject("hello");
        h.put("protocol", "touchstone-driver/1");
        ObjectNode client = h.putObject("client");
        client.put("name", "lws-client (Fake)");
        client.put("version", "0.0.1");
        client.put("homepage", "https://github.com/ebremer/lws-client");
        h.put("language", "fake");
        List.of("none", "bearer", "cid").forEach(h.putArray("auth")::add);
        List.of("read", "create", "delete", "verify_notification").forEach(h.putArray("operations")::add);
        out.println(JSON.writeValueAsString(hello));

        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String line;
        while ((line = in.readLine()) != null) {
            JsonNode request = JSON.readTree(line);
            long id = request.get("id").asLong();
            String op = request.get("op").asString();
            JsonNode a = request.path("args");
            ObjectNode response = JSON.createObjectNode();
            response.put("id", id);
            switch (op) {
                case "configure" -> {
                    String type = a.path("auth").path("type").asString();
                    switch (type) {
                        case "none", "bearer" -> ok(response);
                        case "cid" -> ok(response).put("agent", a.path("auth").path("agent").asString());
                        case "openid", "saml" -> error(response, "unsupported", 0, "this client has no " + type + " credentials");
                        default -> error(response, "invalidArguments", 0, "unknown auth type '" + type + "'");
                    }
                }
                case "read" -> {
                    String url = a.path("url").asString();
                    if (url.isEmpty()) {
                        error(response, "invalidArguments", 0, "missing argument 'url'");
                    } else if (url.endsWith("/missing")) {
                        error(response, "http", 404, "GET " + url + " -> 404");
                    } else {
                        ObjectNode result = ok(response);
                        ObjectNode metadata = result.putObject("metadata");
                        metadata.put("url", url);
                        metadata.put("status", 200);
                        result.put("notModified", false);
                        result.putObject("body").put("text", "hello " + url);
                    }
                }
                case "create" -> {
                    ObjectNode result = ok(response);
                    result.put("location", a.path("container").asString() + a.path("slug").asString("x"));
                    result.set("echo", a);
                }
                case "delete" -> {
                    if (a.path("url").asString().contains("slow")) {
                        Thread.sleep(30_000);
                    }
                    ok(response);
                }
                case "verify_notification" -> {
                    String body = new String(Base64.getDecoder().decode(a.path("bodyBase64").asString()), StandardCharsets.UTF_8);
                    if (body.contains("forged")) {
                        error(response, "verification", 0, "signature does not verify");
                    } else if (body.contains("garbled")) {
                        error(response, "protocol", 0, "not a notification");
                    } else {
                        ObjectNode result = ok(response);
                        result.put("storage", "https://storage.example/");
                        result.put("keyid", "https://storage.example/#key");
                        result.put("inboxUrl", a.path("url").asString());
                        result.set("headers", a.path("headers"));
                        result.putArray("activities");
                    }
                }
                case "shutdown" -> ok(response);
                default -> error(response, "unsupported", 0, "unknown operation '" + op + "'");
            }
            out.println(JSON.writeValueAsString(response));
            if (op.equals("shutdown")) {
                return;
            }
        }
    }

    private static ObjectNode ok(ObjectNode response) {
        response.put("ok", true);
        return response.putObject("result");
    }

    private static void error(ObjectNode response, String kind, int status, String message) {
        response.put("ok", false);
        ObjectNode error = response.putObject("error");
        error.put("kind", kind);
        if (status > 0) {
            error.put("status", status);
        }
        error.put("message", message);
    }
}
