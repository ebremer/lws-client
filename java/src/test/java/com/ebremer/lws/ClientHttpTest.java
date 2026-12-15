// SPDX-License-Identifier: MIT
package com.ebremer.lws;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.ebremer.lws.access.AccessGrant;
import com.ebremer.lws.access.AccessPolicy;
import com.ebremer.lws.access.AccessRequest;
import com.ebremer.lws.access.AccessTarget;
import com.ebremer.lws.access.Constraint;
import com.ebremer.lws.access.Permission;
import com.ebremer.lws.auth.BearerTokenAuthenticator;
import com.ebremer.lws.auth.Jwt;
import com.ebremer.lws.auth.KeyPairs;
import com.ebremer.lws.auth.SelfSignedCredentials;
import com.ebremer.lws.auth.TokenExchangeAuthenticator;
import com.ebremer.lws.http.Link;
import com.ebremer.lws.index.TypeQuery;
import com.ebremer.lws.notify.Subscription;
import com.ebremer.lws.notify.WebhookSubscriptionRequest;
import com.ebremer.lws.patch.JsonPatch;
import com.ebremer.lws.patch.JsonPointer;
import com.ebremer.lws.internal.Json;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.InputStream;
import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.stream.IntStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** End-to-end client tests against the in-process {@link MockLwsServer}. */
class ClientHttpTest {
    private MockLwsServer server;
    private SelfSignedCredentials credentials;
    private LwsClient client;

    @BeforeEach
    void start() throws Exception {
        server = new MockLwsServer(true, 2);
        credentials = SelfSignedCredentials.didKey(KeyPairs.generateP256());
        client = LwsClient.builder().authenticator(TokenExchangeAuthenticator.of(credentials)).build();
    }

    @AfterEach
    void stop() {
        server.close();
    }

    @Test
    void discoveryRunsTheTokenExchangeFlow() {
        StorageDescription sd = client.discoverStorage(server.uri("/root/"));
        assertEquals(server.uri("/root/"), sd.storageRoot());
        assertEquals(server.uri("/"), sd.id());
        assertTrue(sd.notificationService().isPresent());
        StorageDescription.MoveCapability move = sd.moveCapability().orElseThrow();
        assertTrue(move.movesDataResources() && move.movesContainers());
        assertEquals(Optional.of(false), move.preservesIdentifier());
        assertEquals(1, server.tokenRequests.get());
        assertEquals(1, server.resourceMetadataRequests.get(), "the protected resource metadata the 401 named");
        assertTrue(server.requestLog.indexOf("GET " + Lws.WELL_KNOWN_OAUTH_PROTECTED_RESOURCE + "/root/")
                < server.requestLog.indexOf("POST /as/token"));
        assertEquals(1, server.metadataRequests.get(), "metadata at RFC 8414 path-inserted URL");
        assertEquals(server.base + "/", server.lastTokenResource, "the token is for the storage the 401 linked to");
        // the subject token is the self-signed did:key credential for this AS
        ObjectNode claims = Jwt.claims(server.lastSubjectToken);
        assertEquals(credentials.agent().toString(), claims.get("sub").asText());
        assertEquals(server.base + "/as", claims.get("aud").get(0).asText());
    }

    @Test
    void anonymousDiscoveryUsesTheStorageLinkOn401() {
        StorageDescription sd = LwsClient.create().discoverStorage(server.uri("/root/"));
        assertEquals(server.uri("/root/"), sd.storageRoot());
    }

    @Test
    void tokenIsReusedProactively() {
        client.head(server.uri("/root/"));
        int before = server.requestLog.size();
        for (int i = 0; i < 5; i++) client.readContainer(server.uri("/root/"));
        assertEquals(1, server.tokenRequests.get());
        assertEquals(before + 5, server.requestLog.size(), "no extra 401 round trips");
        assertTrue(server.lastHeaders.get("GET /root/").get("Authorization").get(0).startsWith("Bearer tok-"));
    }

    @Test
    void expiredOrRevokedTokenIsReplacedOnce() {
        client.head(server.uri("/root/"));
        server.tokens.clear(); // server forgets tokens (e.g. revoked)
        client.head(server.uri("/root/"));
        assertEquals(2, server.tokenRequests.get());
        assertEquals(1, server.requestLog.stream().filter("GET /"::equals).count(), "the storage description is cached");
        assertEquals(1, server.metadataRequests.get());
    }

    @Test
    void aDecoyChallengeIsNotActedOnAndTheCachedTokenIsKept() {
        AuthenticationException e = assertThrows(AuthenticationException.class, () -> client.read(server.uri("/elsewhere/x")));
        assertTrue(e.getMessage().contains("not on the origin"), e.getMessage());
        assertEquals(0, server.tokenRequests.get(), "no credential was sent");
        client.head(server.uri("/root/"));
        assertThrows(AuthenticationException.class, () -> client.read(server.uri("/elsewhere/x")));
        assertEquals(1, server.tokenRequests.get(), "no token was asked for the decoy's storage");
        int before = server.requestLog.size();
        client.head(server.uri("/root/"));
        assertEquals(before + 1, server.requestLog.size(), "the cached token is still sent");
        assertEquals(1, server.tokenRequests.get());
    }

    @Test
    void untrustedAuthorizationServerIsRejected() {
        List<URI> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
        LwsClient c = LwsClient.builder().authenticator(TokenExchangeAuthenticator.builder(credentials)
                .authorizationServerFilter((issuer, storage) -> {
                    seen.add(issuer);
                    seen.add(storage);
                    return issuer.getHost().equals("as.example");
                }).build()).build();
        assertThrows(AuthenticationException.class, () -> c.head(server.uri("/root/")));
        assertEquals(0, server.tokenRequests.get());
        assertEquals(List.of(server.uri("/as"), server.uri("/")), seen);
    }

    @Test
    void anonymousRequestsFailWithUnauthorized() {
        UnauthorizedException e = assertThrows(UnauthorizedException.class, () -> LwsClient.create().read(server.uri("/root/")));
        assertEquals(server.uri(Lws.WELL_KNOWN_OAUTH_PROTECTED_RESOURCE + "/root/"),
                e.challenges().get(0).resourceMetadata().orElseThrow());
    }

    @Test
    void crudLifecycle() {
        URI root = server.uri("/root/");
        CreateResult folder = client.createContainer(root, CreateOptions.slug("notes"));
        assertEquals(server.uri("/root/notes/"), folder.location());
        assertTrue(folder.metadata().isContainer());
        assertEquals("<" + Lws.Type.CONTAINER + ">; rel=\"type\"", server.lastHeaders.get("POST /root/").get("Link").get(0));

        CreateResult text = client.create(folder.location(), Body.of("Hello, LWS!"), "text/plain",
                CreateOptions.builder().slug("hello.txt").link(Link.of("https://example.org/license", "license")).build());
        assertEquals(server.uri("/root/notes/hello.txt"), text.location());
        assertEquals("hello.txt", server.lastHeaders.get("POST /root/notes/").get("Slug").get(0));
        assertEquals(server.uri("/root/notes/hello.txt.meta"), text.linkset().orElseThrow());

        Resource r = client.read(text.location());
        assertEquals("Hello, LWS!", r.text());
        assertTrue(r.metadata().isDataResource());
        assertEquals(folder.location(), r.metadata().parent().orElseThrow());
        assertEquals(server.uri("/"), r.metadata().storage().orElseThrow());
        String etag = r.etag().orElseThrow();

        Resource same = client.read(text.location(), ReadOptions.ifNoneMatch(etag));
        assertTrue(same.notModified());
        assertEquals(0, same.bytes().length);

        Resource part = client.read(text.location(), ReadOptions.builder().range(0, 4L).build());
        assertEquals(206, part.status());
        assertEquals("Hello", part.text());
        assertEquals("bytes 0-4/11", part.contentRange().orElseThrow());

        UpdateResult u = client.update(text.location(), Body.of("Hello again"), "text/plain", UpdateOptions.ifMatch(etag));
        assertEquals(204, u.status());
        assertThrows(PreconditionFailedException.class,
                () -> client.update(text.location(), Body.of("stale"), "text/plain", UpdateOptions.ifMatch(etag)));
        assertEquals("Hello again", client.read(text.location()).text());

        try (ResourceStream s = client.readStream(text.location())) {
            assertEquals("Hello again", new String(s.body().readAllBytes()));
        } catch (java.io.IOException e) {
            throw new AssertionError(e);
        }

        ConflictException conflict = assertThrows(ConflictException.class, () -> client.delete(folder.location()));
        assertEquals(409, conflict.status());
        client.delete(folder.location(), DeleteOptions.recursive());
        assertEquals("infinity", server.lastHeaders.get("DELETE /root/notes/").get("Depth").get(0));
        assertThrows(NotFoundException.class, () -> client.read(text.location()));
    }

    @Test
    void jsonPatchAndLinksets() {
        CreateResult p = client.createJson(server.uri("/root/"), Map.of("name", "Alice", "age", 30),
                CreateOptions.builder().slug("profile.json").type("https://schema.org/Person").build());
        Resource before = client.read(p.location());
        client.patch(p.location(), JsonPatch.builder().replace("/age", 31).add("/city", "Boston").build(),
                UpdateOptions.ifMatch(before.etag().orElseThrow()));
        JsonNode after = client.read(p.location()).json();
        assertEquals(31, after.get("age").asInt());
        assertEquals("Boston", after.get("city").asText());
        assertEquals(Lws.MediaType.JSON_PATCH, server.lastHeaders.get("PATCH /root/profile.json").get("Content-Type").get(0));
        assertTrue(client.head(p.location()).hasType("https://schema.org/Person"));

        UnsupportedMediaTypeException ume = assertThrows(UnsupportedMediaTypeException.class,
                () -> client.patch(p.location(), Body.of("x"), "application/sparql-update", UpdateOptions.DEFAULT));
        assertEquals(List.of(Lws.MediaType.JSON_PATCH), ume.acceptPatch());

        LinksetDocument ls = client.readLinkset(p.location());
        assertEquals(server.uri("/root/profile.json.meta"), ls.url());
        assertEquals(p.location().toString(), ls.linkset().contexts().get(0).anchor());
        String pointer = JsonPointer.of("linkset", "0", "http://www.w3.org/ns/ldp#constrainedBy");
        assertEquals("/linkset/0/http:~1~1www.w3.org~1ns~1ldp#constrainedBy", pointer);
        client.patchLinkset(ls.url(), JsonPatch.builder()
                .add(pointer, List.of(Map.of("href", "https://example.org/shapes/person"))).build(),
                UpdateOptions.ifMatch(ls.etag().orElseThrow()));
        LinksetDocument again = client.readLinkset(p.location());
        assertEquals("https://example.org/shapes/person",
                again.linkset().targets("http://www.w3.org/ns/ldp#constrainedBy").get(0).href());
        assertThrows(PreconditionFailedException.class, () -> client.patchLinkset(ls.url(),
                JsonPatch.builder().remove(pointer).build(), UpdateOptions.ifMatch(ls.etag().orElseThrow())));
    }

    @Test
    void descriptionResource() {
        URI root = server.uri("/root/");
        URI h = client.create(root, Body.of("Hello"), "text/plain", CreateOptions.slug("described.txt")).location();
        ResourceMetadata md = client.head(h);
        assertEquals(Optional.of(server.uri("/root/described.txt.desc")), md.describedBy(), "the resource's own describedby");
        assertEquals(2, md.links().stream().filter(l -> l.rel().equals("describedby")).count(), "every link is kept");
        URI description = client.descriptionUrl(h);
        assertEquals(server.uri("/root/described.txt.desc"), description);

        String turtle = "<" + h + "> <http://purl.org/dc/terms/title> \"Greeting\" .\n";
        client.update(description, Body.of(turtle), Lws.MediaType.TURTLE, UpdateOptions.DEFAULT);
        Resource d = client.readDescription(h);
        assertEquals(description, d.url());
        assertEquals(turtle, d.text());
        assertEquals(List.of(Lws.MediaType.TURTLE), server.lastHeaders.get("GET /root/described.txt.desc").get("Accept"));
        assertThrows(NotAcceptableException.class, () -> client.readDescription(h, ReadOptions.accept("application/ld+json")));
        assertEquals(List.of("application/ld+json"), server.lastHeaders.get("GET /root/described.txt.desc").get("Accept"));
        assertThrows(LwsProtocolException.class, () -> client.descriptionUrl(server.uri("/root/described.txt.desc")));
    }

    @Test
    void moveGivesTheResourceANewIdentifier() {
        URI root = server.uri("/root/");
        URI folder = client.createContainer(root, CreateOptions.slug("folder")).location();
        URI archive = client.createContainer(folder, CreateOptions.slug("archive")).location();
        URI m = client.create(folder, Body.of("Move me"), "text/plain", CreateOptions.slug("move-me.txt")).location();
        String etag = client.readLinkset(m).etag().orElseThrow();

        MoveResult r = client.move(m, archive);
        assertEquals(200, r.status());
        assertEquals(server.uri("/root/folder/archive/move-me.txt"), r.location());
        assertEquals(server.uri("/root/folder/archive/move-me.txt.meta"), r.linkset());
        assertFalse(r.identifierPreserved());
        assertTrue(r.etag().isPresent());
        assertEquals(r.location().toString(), r.document().orElseThrow().contexts().get(0).anchor());
        Map<String, List<String>> sent = server.lastHeaders.get("PATCH /root/folder/move-me.txt.meta");
        assertEquals(Lws.MediaType.JSON_PATCH, sent.get("Content-Type").get(0));
        assertEquals(etag, sent.get("If-Match").get(0), "conditional on the linkset's ETag");

        assertEquals("Move me", client.read(r.location()).text());
        assertEquals(List.of(r.location()), client.listContainer(archive).map(ContainedResource::id).toList());
        assertEquals(List.of(archive), client.listContainer(folder).map(ContainedResource::id).toList());
        assertThrows(NotFoundException.class, () -> client.read(m));

        assertThrows(ConflictException.class, () -> client.move(folder, archive), "a container into its own descendant");
        assertThrows(PreconditionFailedException.class, () -> client.move(r.location(), folder, MoveOptions.ifMatch("\"stale\"")));
        assertThrows(LwsProtocolException.class, () -> client.move(root, folder), "the root has no up link");
    }

    @Test
    void moveAsync() {
        URI root = server.uri("/root/");
        URI folder = client.createContainer(root, CreateOptions.slug("folder")).location();
        URI archive = client.createContainer(folder, CreateOptions.slug("archive")).location();
        URI m = client.create(folder, Body.of("Move me"), "text/plain", CreateOptions.slug("move-me.txt")).location();

        MoveResult r = client.moveAsync(m, archive).join();
        assertEquals(server.uri("/root/folder/archive/move-me.txt"), r.location());
        assertEquals(server.uri("/root/folder/archive/move-me.txt.meta"), r.linkset());
        assertFalse(r.identifierPreserved());
        assertEquals("Move me", client.readAsync(r.location()).join().text());
        assertEquals(1, server.tokenRequests.get());

        CompletionException stale = assertThrows(CompletionException.class,
                () -> client.moveAsync(r.location(), folder, MoveOptions.ifMatch("\"stale\"")).join());
        assertInstanceOf(PreconditionFailedException.class, stale.getCause());
        CompletionException conflict = assertThrows(CompletionException.class, () -> client.moveAsync(folder, archive).join());
        assertInstanceOf(ConflictException.class, conflict.getCause());
        CompletionException noUp = assertThrows(CompletionException.class, () -> client.moveAsync(root, folder).join());
        assertInstanceOf(LwsProtocolException.class, noUp.getCause());
    }

    @Test
    void paginationAcrossThreePagesIsLazy() {
        URI root = server.uri("/root/");
        IntStream.range(0, 5).forEach(i -> client.create(root, Body.of("item " + i), "text/plain", CreateOptions.slug("item" + i + ".txt")));
        ContainerPage first = client.readContainer(root);
        assertEquals(5, first.totalItems().orElseThrow());
        assertEquals(2, first.items().size());
        assertTrue(first.hasNext());
        assertEquals(server.uri("/root/?page=3"), first.last().orElseThrow());

        int before = server.requestLog.size();
        List<ContainedResource> firstTwo = client.listContainer(root).limit(2).toList();
        assertEquals(2, firstTwo.size());
        assertEquals(before + 1, server.requestLog.size(), "only the first page was fetched");

        List<URI> all = client.listContainer(root).map(ContainedResource::id).toList();
        assertEquals(5, all.size());
        assertEquals(server.uri("/root/item0.txt"), all.get(0));
        assertEquals(server.uri("/root/item4.txt"), all.get(4));
        assertTrue(client.listContainer(root).allMatch(ContainedResource::isDataResource));
    }

    @Test
    void asyncOperations() {
        URI root = server.uri("/root/");
        CreateResult c = client.createAsync(root, Body.of("async"), "text/plain", CreateOptions.slug("a.txt")).join();
        Resource r = client.readAsync(c.location()).join();
        assertEquals("async", r.text());
        assertEquals(1, server.tokenRequests.get());
        UpdateResult u = client.updateAsync(c.location(), Body.of("async2"), "text/plain", UpdateOptions.ifMatch(r.etag().orElseThrow())).join();
        assertEquals(204, u.status());
        assertEquals(1, client.readContainerAsync(root).join().items().size());
        client.deleteAsync(c.location(), DeleteOptions.DEFAULT).join();
        CompletionException e = assertThrows(CompletionException.class, () -> client.readAsync(c.location()).join());
        assertInstanceOf(NotFoundException.class, e.getCause());
        assertEquals(server.uri("/root/"), client.discoverStorageAsync(root).join().storageRoot());
    }

    @Test
    void asyncAuthenticationFlow() {
        CompletableFuture<ContainerPage> f = client.readContainerAsync(server.uri("/root/"));
        assertEquals(0, f.join().items().size());
        assertEquals(1, server.tokenRequests.get());
    }

    @Test
    void typeIndexAndSearch() {
        URI root = server.uri("/root/");
        client.createJson(root, Map.of("n", 1), CreateOptions.builder().slug("p1.json").type("https://schema.org/Person").build());
        client.createJson(root, Map.of("n", 2), CreateOptions.builder().slug("p2.json").type("https://schema.org/Person").build());
        client.createJson(root, Map.of("n", 3), CreateOptions.builder().slug("e1.json").type("https://schema.org/Event").build());
        assertTrue(client.listTypes(server.uri("/types/index")).toList().contains("https://schema.org/Person"));

        ContainerPage first = client.searchTypes(server.uri("/types/search"), TypeQuery.allOf("https://schema.org/Person"));
        assertEquals(2, first.totalItems().orElseThrow());
        List<URI> all = client.searchAll(server.uri("/types/search"), TypeQuery.allOf("https://schema.org/Person"))
                .map(ContainedResource::id).toList();
        assertEquals(List.of(server.uri("/root/p1.json"), server.uri("/root/p2.json")), all);
        assertTrue(server.requestLog.contains("GET /types/search?cursor=abc"), "next page dereferenced with GET");
        assertEquals(List.of("application/lws-query+json"), client.acceptedQueryFormats(server.uri("/types/search")));
        assertEquals(Lws.MediaType.LWS_QUERY_JSON, server.lastHeaders.get("QUERY /types/search").get("Content-Type").get(0));
    }

    @Test
    void notificationsSubscriptionLifecycle() {
        StorageDescription sd = client.discoverStorage(server.uri("/root/"));
        Subscription s = client.subscribe(sd, WebhookSubscriptionRequest.of(URI.create("https://receiver.example/hooks/lws"), sd.storageRoot())
                .withExpires(Instant.parse("2030-01-01T00:00:00Z")));
        assertEquals(Lws.Subscription.WEBHOOK, s.type());
        assertTrue(s.subscription().toString().startsWith(server.base + "/notifications/"));
        assertEquals(Instant.parse("2030-01-01T00:00:00Z"), s.expires().orElseThrow());
        assertEquals(1, client.listSubscriptions(sd.notificationService().orElseThrow().serviceEndpoint()).count());
        assertEquals(s.subscription(), client.getSubscription(s.subscription()).subscription());
        client.unsubscribe(s.subscription());
        assertEquals(0, client.listSubscriptions(sd.notificationService().orElseThrow().serviceEndpoint()).count());
    }

    @Test
    void accessRequestsAndGrants() {
        URI requests = server.uri("/access/requests/");
        AccessRequest req = AccessRequest.builder().storage(server.uri("/"))
                .access(AccessPolicy.builder()
                        .permission(Permission.builder().actions("read").assignee(credentials.agent())
                                .target(AccessTarget.collection(server.uri("/root/")))
                                .constraint(Constraint.purpose(URI.create("https://purpose.example/x"))).build())
                        .build())
                .build();
        URI created = client.requestAccess(requests, req);
        JsonNode sent = req.toJson(); // what requestAccess posts; the round trip below checks the server kept it
        assertEquals(Json.parse("[\"" + Lws.LWS_CONTEXT + "\", \"" + Lws.ODRL_CONTEXT + "\"]"), sent.get("@context"));
        assertEquals(Lws.ODRL_PROFILE, sent.get("access").get(0).get("profile").asText());
        assertEquals("Request", sent.get("access").get(0).get("type").get(0).asText());
        assertEquals(req.toJson(), client.getAccessRequest(created).toJson());
        assertEquals(List.of(created), client.listAccessRequests(requests).map(ContainedResource::id).toList());
        URI grant = client.grantAccess(server.uri("/access/grants/"), AccessGrant.approving(req, credentials.agent()));
        AccessGrant fetchedGrant = client.getAccessGrant(grant);
        assertEquals(List.of("Agreement"), fetchedGrant.access().get(0).types());
        assertEquals(List.of("read"), fetchedGrant.access().get(0).permissions().get(0).actions());
        assertEquals(credentials.agent(), fetchedGrant.access().get(0).permissions().get(0).assigner().orElseThrow());
        client.revokeAccessGrant(grant);
        client.cancelAccessRequest(created);
        assertEquals(0, client.listAccessRequests(requests).count());
    }

    @Test
    void errorMappingWithProblemDetails() {
        ConflictException e = assertThrows(ConflictException.class, () -> client.read(server.uri("/problem")));
        assertEquals("Container not empty", e.problem().orElseThrow().title().orElseThrow());
        assertTrue(e.getMessage().contains("Container not empty"));
        assertThrows(NotFoundException.class, () -> client.head(server.uri("/root/missing")));
        assertThrows(MethodNotAllowedException.class, () -> client.update(server.uri("/root/"), Body.of("x"), "text/plain"));
    }

    @Test
    void redirectsAreFollowedAndReauthorized() {
        ContainerPage page = client.readContainer(server.uri("/redirect-me"));
        assertEquals(server.uri("/root/"), page.id().orElseThrow());
    }

    @Test
    void bearerTokenAuthenticatorIsScopedToItsRealm() {
        client.head(server.uri("/root/"));
        String token = server.tokens.iterator().next();
        LwsClient bearer = LwsClient.builder().authenticator(BearerTokenAuthenticator.of(token, server.uri("/"))).build();
        assertEquals(0, bearer.readContainer(server.uri("/root/")).items().size());
        LwsClient wrongRealm = LwsClient.builder().authenticator(BearerTokenAuthenticator.of(token, URI.create("https://elsewhere.example/"))).build();
        assertThrows(UnauthorizedException.class, () -> wrongRealm.readContainer(server.uri("/root/")));
    }

    private static final String LWS_JSONLD = "application/ld+json; profile=\"https://www.w3.org/ns/lws/v1\"";
    private static final String ACCEPT_LWS_JSONLD = LWS_JSONLD + ", application/lws+json;q=0.9";

    private String sent(String request, String header) {
        return server.lastHeaders.get(request).get(header).get(0);
    }

    @Test
    void readsAskForJsonLdInTheLwsProfile() {
        URI root = server.uri("/root/");
        StorageDescription sd = client.discoverStorage(root);
        assertEquals("application/cid, application/lws+cid;q=0.9, application/ld+json;q=0.8, application/json;q=0.7", sent("GET /", "Accept"));
        client.create(root, Body.of("Hello"), "text/plain", CreateOptions.builder().slug("hello.txt").type("https://schema.org/Note").build());

        ContainerPage page = client.readContainer(root);
        assertEquals(ACCEPT_LWS_JSONLD, sent("GET /root/", "Accept"));
        assertEquals(LWS_JSONLD, page.metadata().contentType().orElseThrow());
        ContainedResource item = page.items().get(0);
        assertEquals(1, item.representations().size());
        assertEquals("text/plain", item.representations().get(0).format());
        assertEquals(5, item.representations().get(0).size().orElseThrow());
        assertEquals(Optional.of("text/plain"), item.format());
        assertEquals(5, item.size().orElseThrow());

        Subscription s = client.subscribe(sd, WebhookSubscriptionRequest.of(URI.create("https://receiver.example/hooks/lws"), root));
        assertEquals(ACCEPT_LWS_JSONLD, sent("POST /notifications/", "Accept"));
        client.getSubscription(s.subscription());
        assertEquals(ACCEPT_LWS_JSONLD, sent("GET " + s.subscription().getPath(), "Accept"));
        client.listTypes(server.uri("/types/index")).toList();
        assertEquals(ACCEPT_LWS_JSONLD, sent("GET /types/index", "Accept"));
        client.searchAll(server.uri("/types/search"), TypeQuery.allOf("https://schema.org/Note")).toList();
        assertEquals(ACCEPT_LWS_JSONLD, sent("QUERY /types/search", "Accept"));
    }

    @Test
    void bodiesAreSentAsJsonLdInTheLwsProfile() {
        StorageDescription sd = client.discoverStorage(server.uri("/root/"));
        client.subscribe(sd, WebhookSubscriptionRequest.of(URI.create("https://receiver.example/hooks/lws"), sd.storageRoot()));
        assertEquals(LWS_JSONLD, sent("POST /notifications/", "Content-Type"));
        assertEquals(LWS_JSONLD, Lws.MediaType.LWS_JSONLD);

        AccessRequest req = AccessRequest.builder().storage(server.uri("/"))
                .access(AccessPolicy.builder()
                        .permission(Permission.builder().actions("read").assignee(credentials.agent())
                                .target(AccessTarget.collection(server.uri("/root/"))).build())
                        .build())
                .build();
        URI created = client.requestAccess(server.uri("/access/requests/"), req);
        assertEquals(LWS_JSONLD, sent("POST /access/requests/", "Content-Type"));
        assertEquals(ACCEPT_LWS_JSONLD, sent("POST /access/requests/", "Accept"));
        client.getAccessRequest(created);
        assertEquals(ACCEPT_LWS_JSONLD, sent("GET " + created.getPath(), "Accept"));
        client.grantAccess(server.uri("/access/grants/"), AccessGrant.approving(req, credentials.agent()));
        assertEquals(LWS_JSONLD, sent("POST /access/grants/", "Content-Type"));
    }

    @Test
    void aServerOfTheEarlierDraftsIsStillRead() {
        server.earlierDrafts = true;
        URI root = server.uri("/root/");
        StorageDescription sd = client.discoverStorage(root);
        assertEquals(root, sd.storageRoot());
        assertEquals(root, client.getStorageDescription(server.uri("/")).storageRoot());

        client.create(root, Body.of("Hello"), "text/plain", CreateOptions.slug("hello.txt"));
        ContainerPage page = client.readContainer(root);
        assertEquals("application/lws+json", page.metadata().contentType().orElseThrow());
        ContainedResource item = page.items().get(0);
        assertEquals(Optional.of("text/plain"), item.format());
        assertEquals(5, item.size().orElseThrow());
        assertEquals(1, item.representations().size());
        assertEquals("text/plain", item.representations().get(0).format());
        assertEquals(5, item.representations().get(0).size().orElseThrow());

        Subscription s = client.subscribe(sd, WebhookSubscriptionRequest.of(URI.create("https://receiver.example/hooks/lws"), root));
        assertEquals(s.subscription(), client.getSubscription(s.subscription()).subscription());
        assertTrue(client.listTypes(server.uri("/types/index")).toList().contains(Lws.Type.CONTAINER));
    }

    @Test
    void lowLevelRequest() {
        Resource r = client.request("GET", server.uri("/"), Body.empty(), null, RequestOptions.header("Accept", "application/lws+cid"));
        assertEquals("application/lws+cid", r.contentType().orElseThrow());
        assertFalse(r.notModified());
        try (InputStream in = new java.io.ByteArrayInputStream(r.bytes())) {
            assertTrue(in.readAllBytes().length > 0);
        } catch (java.io.IOException e) {
            throw new AssertionError(e);
        }
    }
}
