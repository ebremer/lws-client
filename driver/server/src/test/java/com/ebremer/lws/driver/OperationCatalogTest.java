// SPDX-License-Identifier: MIT
package com.ebremer.lws.driver;

import static org.assertj.core.api.Assertions.assertThat;

import com.ebremer.lws.driver.mcp.OperationCatalog;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

/** The catalog covers PROTOCOL.md section 5, in its order, and each tool's schema is well formed. */
class OperationCatalogTest {

    /** The operations of PROTOCOL.md section 5 (touchstone-driver/1) that are tools: all but configure and shutdown. */
    static final List<String> PROTOCOL_OPERATIONS = List.of("discover_storage", "head", "read", "list_container", "create",
            "create_container", "update", "patch", "delete", "read_linkset", "update_linkset", "patch_linkset", "move",
            "request_access", "get_access_request", "list_access_requests", "cancel_access_request", "grant_access",
            "get_access_grant", "list_access_grants", "revoke_access_grant", "subscribe", "list_subscriptions",
            "get_subscription", "unsubscribe", "verify_notification", "list_types", "search");

    private final OperationCatalog catalog = new OperationCatalog(JsonMapper.builder().build());

    @Test
    void everyProtocolOperationIsATool() {
        assertThat(catalog.names()).containsExactlyElementsOf(PROTOCOL_OPERATIONS);
    }

    @Test
    void theProtocolDocumentListsTheSameOperations() throws Exception {
        String protocol = Files.readString(Path.of(System.getProperty("lws.driver.home", ".."), "PROTOCOL.md"));
        assertThat(protocol).contains("`touchstone-driver/1`");
        for (String op : PROTOCOL_OPERATIONS) {
            assertThat(protocol).contains("| `" + op + "` |");
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void eachSchemaTakesTheClientAndResolvesItsDefinitions() {
        for (OperationCatalog.Operation op : catalog.operations()) {
            Map<String, Object> schema = op.inputSchema();
            assertThat(schema.get("type")).isEqualTo("object");
            Map<String, Object> properties = (Map<String, Object>) schema.get("properties");
            assertThat(properties).containsKey("client");
            List<String> required = (List<String>) schema.get("required");
            assertThat(required.get(0)).isEqualTo("client");
            assertThat(properties.keySet()).containsAll(required);
            assertThat(schema.toString()).doesNotContain("$def");
            assertThat(op.description()).isNotBlank();
        }
    }
}
