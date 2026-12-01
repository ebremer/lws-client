// SPDX-License-Identifier: MIT
package com.ebremer.lws.driver;

import static org.assertj.core.api.Assertions.assertThat;

import io.modelcontextprotocol.spec.McpSchema.Tool;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;

/** The driver over MCP, with the fake adapter: tools, clients, outcomes, failures and the inbox. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"lws.driver.operation-timeout=5s", "lws.driver.max-clients=3", "lws.driver.insecure-http=true"})
class DriverMcpTest {

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        FakeLanguage.register(registry);
    }

    @LocalServerPort
    int port;

    McpTestClient mcp;

    @BeforeEach
    void connect() {
        mcp = new McpTestClient(port, null);
    }

    @AfterEach
    void disconnect() {
        for (JsonNode c : mcp.call("list_clients", Map.of()).get("clients")) {
            mcp.call("stop_client", Map.of("client", c.get("client").asString()));
        }
        mcp.close();
    }

    @Test
    @SuppressWarnings("unchecked")
    void theToolsAreTheDriversOwnAndOnePerOperation() {
        List<String> names = mcp.tools().stream().map(Tool::name).toList();
        assertThat(names).contains("list_languages", "start_client", "list_clients", "stop_client", "client_log",
                "open_inbox", "inbox_deliveries");
        assertThat(names).containsAll(OperationCatalogTest.PROTOCOL_OPERATIONS);
        assertThat(names).doesNotContain("get_storage_description", "linkset_url", "read_container", "read_type_index",
                "search_types", "search_all", "accepted_query_formats");
        Tool read = tool("read");
        assertThat((List<String>) read.inputSchema().get("required")).containsExactly("client", "url");
        assertThat((Map<String, Object>) read.inputSchema().get("properties"))
                .containsKeys("client", "url", "ifNoneMatch", "rangeStart").doesNotContainKey("prefer");
        assertThat(read.annotations().readOnlyHint()).isTrue();
        Tool delete = tool("delete");
        assertThat(delete.annotations().destructiveHint()).isTrue();
        assertThat((Map<String, Object>) tool("update").inputSchema().get("properties")).containsKey("links");
        Tool search = tool("search");
        assertThat((List<String>) search.inputSchema().get("required")).containsExactly("client", "serviceUrl", "query");
        assertThat((Map<String, Object>) search.inputSchema().get("properties")).containsKey("limit");
        Map<String, Object> start = (Map<String, Object>) tool("start_client").inputSchema().get("properties");
        assertThat(start).containsKeys("authType", "token", "agent", "privateJwk", "kid", "idToken", "assertion")
                .doesNotContainKeys("realm", "algorithm", "allowInsecureHttp", "headers");
    }

    @Test
    void aClientRunsOperationsAndReportsOutcomes() {
        JsonNode started = mcp.call("start_client", Map.of("language", "fake", "authType", "cid",
                "agent", "https://storage.example/id/alice", "privateJwk", Map.of("kty", "EC", "crv", "P-256"),
                "label", "alice"));
        String client = started.get("client").asString();
        assertThat(client).startsWith("fake-");
        assertThat(started.get("name").asString()).isEqualTo("lws-client (Fake)");
        assertThat(started.get("version").asString()).isEqualTo("0.0.1");
        assertThat(started.get("auth")).extracting(JsonNode::asString).containsExactly("none", "bearer", "cid");
        assertThat(started.get("agent").asString()).isEqualTo("https://storage.example/id/alice");
        assertThat(started.has("library")).isFalse();
        assertThat(started.get("unsupported")).extracting(JsonNode::asString).contains("patch", "subscribe", "search")
                .doesNotContain("read", "create");

        JsonNode read = mcp.call("read", Map.of("client", client, "url", "https://storage.example/a.txt"));
        assertThat(read.get("ok").asBoolean()).isTrue();
        assertThat(read.at("/result/body/text").asString()).isEqualTo("hello https://storage.example/a.txt");

        JsonNode missing = mcp.call("read", Map.of("client", client, "url", "https://storage.example/missing"));
        assertThat(missing.get("ok").asBoolean()).isFalse();
        assertThat(missing.at("/error/kind").asString()).isEqualTo("http");
        assertThat(missing.at("/error/status").asInt()).isEqualTo(404);

        JsonNode unsupported = mcp.call("patch", Map.of("client", client, "url", "https://storage.example/a.json",
                "patch", List.of(Map.of("op", "remove", "path", "/a"))));
        assertThat(unsupported.at("/error/kind").asString()).isEqualTo("unsupported");

        JsonNode created = mcp.call("create", Map.of("client", client, "container", "https://storage.example/c/",
                "slug", "x.json", "body", Map.of("json", Map.of("n", 1)), "types", List.of("https://schema.org/Thing")));
        assertThat(created.at("/result/location").asString()).isEqualTo("https://storage.example/c/x.json");
        assertThat(created.at("/result/echo/body/json/n").asInt()).isEqualTo(1);
        assertThat(created.at("/result/echo/types/0").asString()).isEqualTo("https://schema.org/Thing");
        assertThat(created.at("/result/echo/client").isMissingNode()).isTrue();

        JsonNode clients = mcp.call("list_clients", Map.of()).get("clients");
        assertThat(clients).hasSize(1);
        assertThat(clients.get(0).get("label").asString()).isEqualTo("alice");
        assertThat(clients.get(0).get("name").asString()).isEqualTo("lws-client (Fake)");
        assertThat(mcp.call("client_log", Map.of("client", client)).get("lines"))
                .extracting(JsonNode::asString).contains("fake adapter started");
    }

    @Test
    void insecureHttpReachesTheAdapter() {
        String client = mcp.call("start_client", Map.of("language", "fake")).get("client").asString();
        mcp.call("read", Map.of("client", client, "url", "https://storage.example/a.txt"));
        assertThat(mcp.call("client_log", Map.of("client", client)).get("lines"))
                .extracting(JsonNode::asString).contains("LWS_DRIVER_INSECURE_HTTP=1");
    }

    @Test
    void driverFailuresAreToolErrors() {
        assertThat(mcp.failure("read", Map.of("client", "fake-nope", "url", "https://storage.example/"))).contains("no client fake-nope");
        assertThat(mcp.failure("start_client", Map.of("language", "cobol"))).contains("no language cobol");
        assertThat(mcp.failure("start_client", Map.of("language", "fake", "authType", "explode"))).contains("configure failed");
        assertThat(mcp.failure("start_client", Map.of("language", "fake", "authType", "saml", "assertion", "PHNhbWw-")))
                .contains("configure failed").contains("unsupported");
        assertThat(mcp.failure("start_client", Map.of("language", "fake", "authType", "bearer", "agent", "https://a.example/")))
                .contains("agent is an argument of authType cid, not bearer");
        assertThat(mcp.call("list_clients", Map.of()).get("clients")).isEmpty();
    }

    @Test
    void anAdapterThatDoesNotAnswerIsStopped() {
        String client = mcp.call("start_client", Map.of("language", "fake")).get("client").asString();
        assertThat(mcp.failure("delete", Map.of("client", client, "url", "https://storage.example/slow")))
                .contains("gave no answer to delete within 5 s");
        assertThat(mcp.failure("read", Map.of("client", client, "url", "https://storage.example/a")))
                .contains("not running");
    }

    @Test
    void theClientLimitHolds() {
        for (int i = 0; i < 3; i++) {
            mcp.call("start_client", Map.of("language", "fake"));
        }
        assertThat(mcp.failure("start_client", Map.of("language", "fake"))).contains("its limit");
    }

    @Test
    void theInboxVerifiesDeliveriesWithTheClientsLibrary() throws Exception {
        String client = mcp.call("start_client", Map.of("language", "fake")).get("client").asString();
        assertThat(mcp.failure("inbox_deliveries", Map.of("client", client))).contains("has no inbox");
        String inbox = mcp.call("open_inbox", Map.of("client", client)).get("inbox").asString();
        assertThat(inbox).startsWith("http://127.0.0.1:" + port + "/inbox/" + client + "/");
        assertThat(mcp.call("open_inbox", Map.of("client", client)).get("inbox").asString()).isEqualTo(inbox);

        HttpClient http = HttpClient.newHttpClient();
        assertThat(post(http, inbox, "{\"type\": \"Notification\"}").statusCode()).isEqualTo(202);
        assertThat(post(http, inbox, "{\"type\": \"Notification\", \"forged\": true}").statusCode()).isEqualTo(401);
        assertThat(post(http, inbox, "{\"garbled\": true}").statusCode()).isEqualTo(401);
        assertThat(post(http, inbox.substring(0, inbox.lastIndexOf('/') + 1) + "wrong-key", "{}").statusCode()).isEqualTo(404);

        JsonNode deliveries = mcp.call("inbox_deliveries", Map.of("client", client)).get("deliveries");
        assertThat(deliveries).hasSize(3);
        JsonNode first = deliveries.get(0);
        assertThat(first.get("verified").asBoolean()).isTrue();
        assertThat(first.get("answer").asInt()).isEqualTo(202);
        assertThat(first.at("/outcome/result/inboxUrl").asString()).isEqualTo(inbox);
        assertThat(first.at("/outcome/result/headers/x-test/0").asString()).isEqualTo("yes");
        assertThat(first.at("/headers/content-type/0").asString()).isEqualTo(DELIVERY_TYPE);
        JsonNode second = deliveries.get(1);
        assertThat(second.get("verified").asBoolean()).isFalse();
        assertThat(second.at("/outcome/error/kind").asString()).isEqualTo("verification");
        assertThat(deliveries.get(2).at("/outcome/error/kind").asString()).isEqualTo("protocol");
        assertThat(mcp.call("inbox_deliveries", Map.of("client", client, "after", 1)).get("deliveries")).hasSize(2);
    }

    @Test
    void listLanguagesSaysWhichAdaptersAreReady() {
        JsonNode languages = mcp.call("list_languages", Map.of("probe", true)).get("languages");
        JsonNode fake = null;
        for (JsonNode l : languages) {
            if (l.get("language").asString().equals("fake")) {
                fake = l;
            }
        }
        assertThat(fake).isNotNull();
        assertThat(fake.get("available").asBoolean()).isTrue();
        assertThat(fake.get("name").asString()).isEqualTo("lws-client (Fake)");
        assertThat(fake.get("version").asString()).isEqualTo("0.0.1");
        assertThat(fake.get("auth")).extracting(JsonNode::asString).contains("cid").doesNotContain("saml");
        assertThat(fake.get("unsupported")).extracting(JsonNode::asString).contains("patch").doesNotContain("read");
        assertThat(languages).extracting(l -> l.get("language").asString()).contains("java", "js", "python", "go", "rust", "cpp", "csharp", "swift", "php", "kotlin", "wasm");
    }

    /** The media type of a webhook delivery: JSON-LD in the LWS profile. */
    private static final String DELIVERY_TYPE = "application/ld+json; profile=\"https://www.w3.org/ns/lws/v1\"";

    private Tool tool(String name) {
        return mcp.tools().stream().filter(t -> t.name().equals(name)).findFirst().orElseThrow();
    }

    private static HttpResponse<String> post(HttpClient http, String url, String body) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create(url))
                .header("Content-Type", DELIVERY_TYPE)
                .header("X-Test", "yes")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }
}
