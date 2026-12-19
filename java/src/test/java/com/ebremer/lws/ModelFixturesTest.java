// SPDX-License-Identifier: MIT
package com.ebremer.lws;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.ebremer.lws.access.AccessDocument;
import com.ebremer.lws.access.AccessGrant;
import com.ebremer.lws.access.AccessPolicy;
import com.ebremer.lws.access.AccessRequest;
import com.ebremer.lws.access.AccessTarget;
import com.ebremer.lws.access.Constraint;
import com.ebremer.lws.access.Permission;
import com.ebremer.lws.auth.AccessToken;
import com.ebremer.lws.auth.AuthorizationServerMetadata;
import com.ebremer.lws.auth.ProtectedResourceMetadata;
import com.ebremer.lws.http.ProblemDetails;
import com.ebremer.lws.index.TypeIndexPage;
import com.ebremer.lws.internal.Json;
import com.ebremer.lws.internal.Uris;
import com.ebremer.lws.notify.Notification;
import com.ebremer.lws.notify.Subscription;
import com.ebremer.lws.notify.WebhookSubscriptionRequest;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.NullNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** Model parsing tests driven by {@code conformance/fixtures/responses}. */
class ModelFixturesTest {

    static HttpHeaders headers(JsonNode h) {
        Map<String, List<String>> map = new LinkedHashMap<>();
        Iterator<Map.Entry<String, JsonNode>> it = h.properties().iterator();
        while (it.hasNext()) {
            Map.Entry<String, JsonNode> e = it.next();
            List<String> values = new ArrayList<>();
            if (e.getValue().isArray()) e.getValue().forEach(v -> values.add(v.asText()));
            else values.add(e.getValue().asText());
            map.put(e.getKey(), values);
        }
        return HttpHeaders.of(map, (a, b) -> true);
    }

    static ResourceMetadata metadata(JsonNode response) {
        return ResourceMetadata.of(URI.create(response.get("url").asText()), response.path("status").asInt(200), headers(response.get("headers")));
    }

    private static Optional<String> opt(JsonNode n) {
        return n == null || n.isNull() ? Optional.empty() : Optional.of(n.asText());
    }

    @Test
    void storageDescription() {
        JsonNode f = Fixtures.json("responses/storage-description.json");
        StorageDescription d = StorageDescription.parse(f.get("body"), URI.create(f.get("url").asText()));
        JsonNode e = f.get("expected");
        assertEquals(e.get("id").asText(), d.id().toString());
        assertEquals(List.of("Storage"), d.types());
        assertEquals(e.get("storageRoot").asText(), d.storageRoot().toString());
        assertEquals(e.get("notificationService").asText(), d.notificationService().orElseThrow().serviceEndpoint().toString());
        assertEquals(List.of("WebhookSubscription"), d.notificationService().orElseThrow().subscriptionTypes());
        assertEquals(e.get("typeIndexService").asText(), d.typeIndexService().orElseThrow().serviceEndpoint().toString());
        assertEquals(e.get("typeSearchService").asText(), d.typeSearchService().orElseThrow().serviceEndpoint().toString());
        assertEquals(e.get("accessRequestService").asText(), d.accessRequestService().orElseThrow().serviceEndpoint().toString());
        assertEquals(e.get("accessGrantService").asText(), d.accessGrantService().orElseThrow().serviceEndpoint().toString());
        assertEquals(List.of(Lws.ODRL_PROFILE), d.accessGrantService().orElseThrow().conformsTo());
        assertEquals(e.get("serviceCount").asInt(), d.services().size());
        List<String> capabilityTypes = new ArrayList<>();
        e.get("capabilityTypes").forEach(t -> capabilityTypes.add(t.asText()));
        assertEquals(capabilityTypes, d.capabilities().stream().map(c -> c.types().get(0)).toList());
        assertMoveCapability(e.get("moveCapability"), d.moveCapability());
        StorageDescription.Service custom = d.service("DataSharingService").orElseThrow();
        assertEquals(e.get("customService").get("id").asText(), custom.id().orElseThrow().toString());
        assertEquals(e.get("customService").get("serviceEndpoint").asText(), custom.serviceEndpoint().toString());

        JsonNode invalid = f.get("invalid");
        assertThrows(LwsProtocolException.class, () -> StorageDescription.parse(invalid.get("notStorage"), URI.create("https://storage.example/")));
        StorageDescription noRoot = StorageDescription.parse(invalid.get("noRoot"), URI.create("https://storage.example/"));
        assertThrows(LwsProtocolException.class, noRoot::storageRoot);

        for (JsonNode c : f.get("moveCapabilities")) {
            ObjectNode body = f.get("body").deepCopy();
            if (c.get("capability").isNull()) body.remove("capability");
            else body.set("capability", c.get("capability"));
            assertMoveCapability(c.get("expected"), StorageDescription.parse(body, URI.create(f.get("url").asText())).moveCapability());
        }

        assertExposedMetadataCapability(e.get("exposedMetadataCapability"), d.exposedMetadataCapability());
        assertEquals(d.capability("ExposedMetadata").orElseThrow().raw(), d.exposedMetadataCapability().orElseThrow().raw());
        for (JsonNode c : f.get("exposedMetadataCapabilities")) {
            ObjectNode body = f.get("body").deepCopy();
            if (c.get("capability").isNull()) body.remove("capability");
            else body.set("capability", c.get("capability"));
            assertExposedMetadataCapability(c.get("expected"),
                    StorageDescription.parse(body, URI.create(f.get("url").asText())).exposedMetadataCapability());
        }

        assertConformsTo(e.get("conformsTo"), d, "expected");
        assertEquals(List.of(Lws.SPEC_CORE), d.service(Lws.Service.STORAGE_ROOT).orElseThrow().conformsTo());
        assertEquals(List.of(Lws.SPEC_WEBHOOK), d.notificationService().orElseThrow().conformsTo());
        for (JsonNode c : f.get("specificationVersions")) {
            String name = c.get("name").asText();
            ObjectNode body = f.get("body").deepCopy();
            body.set("service", c.get("service"));
            if (c.get("capability").isNull()) body.remove("capability");
            else body.set("capability", c.get("capability"));
            StorageDescription sd = StorageDescription.parse(body, URI.create(f.get("url").asText()));
            JsonNode x = c.get("expected");
            assertEquals(x.get("serviceCount").asInt(), sd.services().size(), name);
            if (x.get("storageRoot").isNull()) assertThrows(LwsProtocolException.class, sd::storageRoot, name);
            else assertEquals(x.get("storageRoot").asText(), sd.storageRoot().toString(), name);
            assertConformsTo(x.get("conformsTo"), sd, name);
        }
    }

    private static void assertConformsTo(JsonNode expected, StorageDescription sd, String name) {
        expected.get("services").fields().forEachRemaining(s ->
                assertEquals(texts(s.getValue()), sd.service(s.getKey()).orElseThrow().conformsTo(), name + ": " + s.getKey()));
        expected.get("capabilities").fields().forEachRemaining(c ->
                assertEquals(texts(c.getValue()), sd.capability(c.getKey()).orElseThrow().conformsTo(), name + ": " + c.getKey()));
        assertEquals(texts(expected.get("moveCapability")),
                sd.moveCapability().map(StorageDescription.MoveCapability::conformsTo).orElse(null), name);
        assertEquals(texts(expected.get("exposedMetadataCapability")),
                sd.exposedMetadataCapability().map(StorageDescription.ExposedMetadataCapability::conformsTo).orElse(null), name);
    }

    /** A JSON array's strings; null for JSON null. */
    private static List<String> texts(JsonNode array) {
        if (array.isNull()) return null;
        List<String> out = new ArrayList<>();
        array.forEach(t -> out.add(t.asText()));
        return out;
    }

    private static void assertExposedMetadataCapability(JsonNode expected, Optional<StorageDescription.ExposedMetadataCapability> actual) {
        if (expected.isNull()) {
            assertTrue(actual.isEmpty());
            return;
        }
        StorageDescription.ExposedMetadataCapability x = actual.orElseThrow();
        List<String> properties = new ArrayList<>();
        expected.get("properties").forEach(t -> properties.add(t.asText()));
        assertEquals(properties, x.properties());
        if (!expected.get("exposes").isNull()) assertTrue(x.exposes(expected.get("exposes").asText()));
        assertFalse(x.exposes(expected.get("notExposed").asText()));
    }

    private static void assertMoveCapability(JsonNode expected, Optional<StorageDescription.MoveCapability> actual) {
        if (expected.isNull()) {
            assertTrue(actual.isEmpty());
            return;
        }
        StorageDescription.MoveCapability m = actual.orElseThrow();
        List<String> appliesTo = new ArrayList<>();
        expected.get("appliesTo").forEach(t -> appliesTo.add(t.asText()));
        assertEquals(appliesTo, m.appliesTo());
        JsonNode preserves = expected.get("preservesIdentifier");
        assertEquals(preserves.isNull() ? Optional.empty() : Optional.of(preserves.asBoolean()), m.preservesIdentifier());
        assertEquals(expected.get("movesDataResources").asBoolean(), m.movesDataResources());
        assertEquals(expected.get("movesContainers").asBoolean(), m.movesContainers());
    }

    @Test
    void containerPage() {
        JsonNode f = Fixtures.json("responses/container-page.json");
        ResourceMetadata md = metadata(f);
        ContainerPage page = ContainerPage.parse((ObjectNode) f.get("body"), md);
        JsonNode e = f.get("expected");
        assertEquals(e.get("id").asText(), page.id().orElseThrow().toString());
        assertTrue(page.isContainer());
        assertEquals(e.get("totalItems").asLong(), page.totalItems().orElseThrow());
        assertEquals(e.get("etag").asText(), page.etag().orElseThrow());
        assertEquals(e.get("linkset").asText(), md.linkset().orElseThrow().toString());
        assertEquals(e.get("parent").asText(), md.parent().orElseThrow().toString());
        assertEquals(e.get("storage").asText(), md.storage().orElseThrow().toString());
        assertEquals(opt(e.get("first")), page.first().map(URI::toString));
        assertEquals(opt(e.get("next")), page.next().map(URI::toString));
        assertEquals(opt(e.get("prev")), page.prev().map(URI::toString));
        assertEquals(opt(e.get("last")), page.last().map(URI::toString));
        assertEquals(e.get("items").size(), page.items().size());
        for (int i = 0; i < page.items().size(); i++) {
            ContainedResource item = page.items().get(i);
            JsonNode ei = e.get("items").get(i);
            assertEquals(ei.get("id").asText(), item.id().toString());
            assertEquals(ei.get("isContainer").asBoolean(), item.isContainer());
            assertEquals(ei.get("isDataResource").asBoolean(), item.isDataResource());
            assertEquals(opt(ei.get("format")), item.format());
            assertEquals(ei.get("size") == null || ei.get("size").isNull() ? null : ei.get("size").asLong(),
                    item.size().isPresent() ? item.size().getAsLong() : null);
            JsonNode er = ei.get("representations");
            assertEquals(er.size(), item.representations().size(), "representations of " + item.id());
            for (int j = 0; j < er.size(); j++) {
                Representation r = item.representations().get(j);
                assertEquals(er.get(j).get("format").asText(), r.format());
                assertEquals(er.get(j).get("size").isNull() ? null : er.get(j).get("size").asLong(),
                        r.size().isPresent() ? r.size().getAsLong() : null, "size of " + item.id() + " representation " + j);
            }
            if (ei.has("modified") && !ei.get("modified").isNull()) {
                assertEquals(Instant.parse(ei.get("modified").asText()), item.modified().orElseThrow());
            } else {
                assertTrue(item.modified().isEmpty());
            }
            if (ei.has("modifiedRaw")) assertEquals(ei.get("modifiedRaw").asText(), item.modifiedRaw().orElseThrow());
            List<String> types = new ArrayList<>();
            ei.get("types").forEach(t -> types.add(t.asText()));
            assertEquals(types, item.types());
            if (ei.has("hasType")) assertTrue(item.hasType(ei.get("hasType").asText()));
            Map<String, JsonNode> properties = new LinkedHashMap<>();
            ei.get("properties").properties().forEach(p -> properties.put(p.getKey(), p.getValue()));
            assertEquals(List.copyOf(properties.keySet()), List.copyOf(item.properties().keySet()), "properties of " + item.id());
            assertEquals(properties, item.properties(), "properties of " + item.id());
            properties.forEach((iri, value) -> assertEquals(Optional.of(value), item.property(iri)));
            assertTrue(item.property("http://purl.org/dc/terms/description").isEmpty());
        }
    }

    @Test
    void linksetLinksResolveAgainstTheLinksetUrlNeverTheAnchor() {
        Linkset ls = Linkset.parse(Json.parse("{\"linkset\":[{\"anchor\":\"/bob/album/\",\"license\":[{\"href\":\"photo.jpg\"}]}]}"));
        URI url = URI.create("https://storage.example/alice/notes/list.txt.meta");
        LinksetDocument doc = new LinksetDocument(url, ls, ResourceMetadata.of(url, 200, HttpHeaders.of(Map.of(), (a, b) -> true)));
        com.ebremer.lws.http.Link resolved = doc.links().get(0);
        assertEquals(URI.create("https://storage.example/alice/notes/photo.jpg"), resolved.href());
        assertEquals(Optional.of("https://storage.example/bob/album/"), resolved.anchor());
        com.ebremer.lws.http.Link asWritten = ls.links().get(0);
        assertEquals(URI.create("photo.jpg"), asWritten.href(), "without a base a relative reference stays as written");
        assertEquals(Optional.of("/bob/album/"), asWritten.anchor());
    }

    @Test
    void resourceMetadata() {
        JsonNode f = Fixtures.json("responses/resource-metadata.json");
        for (JsonNode c : f.get("cases")) {
            String name = c.get("name").asText();
            ResourceMetadata md = metadata(c);
            JsonNode e = c.get("expected");
            assertEquals(opt(e.get("linkset")), md.linkset().map(URI::toString), name);
            assertEquals(opt(e.get("describedBy")), md.describedBy().map(URI::toString), name);
            assertEquals(opt(e.get("parent")), md.parent().map(URI::toString), name);
            assertEquals(opt(e.get("storage")), md.storage().map(URI::toString), name);
            List<String> types = new ArrayList<>();
            e.get("types").forEach(t -> types.add(t.asText()));
            assertEquals(types, md.types(), name);
            assertEquals(e.get("isContainer").asBoolean(), md.isContainer(), name);
            assertEquals(e.get("isDataResource").asBoolean(), md.isDataResource(), name);
            assertEquals(e.get("linkCount").asInt(), md.links().size(), name);
            e.get("link").properties().forEach(l ->
                    assertEquals(opt(l.getValue()), md.link(l.getKey()).map(x -> x.href().toString()), name + ": link " + l.getKey()));
            e.get("links").properties().forEach(l -> {
                List<String> hrefs = new ArrayList<>();
                l.getValue().forEach(h -> hrefs.add(h.asText()));
                assertEquals(hrefs, md.links(l.getKey()).stream().map(x -> x.href().toString()).toList(), name + ": links " + l.getKey());
            });
        }
    }

    @Test
    void representationsOfAListedMember() {
        URI base = URI.create("https://s.example/");
        ContainedResource item = ContainedResource.parse(Json.parse("{\"id\":\"a\",\"type\":\"DataResource\",\"format\":\"text/old\","
                + "\"representations\":[\"text/plain\",{\"format\":\"text/plain\",\"size\":-1},{\"format\":\"text/html\",\"size\":1.5},"
                + "{\"format\":7},{\"format\":\"text/csv\",\"size\":\"12\"},{\"format\":\"text/xml\",\"size\":0}]}"), base);
        assertEquals(List.of("text/plain -", "text/html -", "text/csv -", "text/xml 0"), item.representations().stream()
                .map(r -> r.format() + " " + (r.size().isPresent() ? r.size().getAsLong() : "-")).toList());
        assertEquals(Optional.of("text/plain"), item.format());
        assertTrue(item.size().isEmpty());
        // A representations member, even an empty one, is read instead of a format of the member's own.
        ContainedResource none = ContainedResource.parse(Json.parse("{\"id\":\"b\",\"format\":\"text/old\",\"size\":3,\"representations\":[]}"), base);
        assertEquals(List.of(), none.representations());
        assertTrue(none.format().isEmpty());
    }

    @Test
    void linkset() {
        JsonNode f = Fixtures.json("responses/linkset.json");
        ResourceMetadata md = metadata(f);
        Linkset ls = Linkset.parse(f.get("body"));
        LinksetDocument doc = new LinksetDocument(md.url(), ls, md);
        JsonNode e = f.get("expected");
        assertEquals(e.get("etag").asText(), doc.etag().orElseThrow());
        assertEquals(List.of("GET", "HEAD", "PUT", "PATCH"), doc.allow());
        assertTrue(doc.supportsPut());
        assertEquals(List.of("application/json-patch+json"), doc.acceptPatch());
        assertEquals(e.get("contexts").asInt(), ls.contexts().size());
        assertEquals(e.get("anchor").asText(), ls.contexts().get(0).anchor());
        assertEquals(e.get("linkCount").asInt(), ls.links().size());
        e.get("targets").properties().forEach(t -> {
            List<String> hrefs = ls.targets(t.getKey()).stream().map(Linkset.LinkTarget::href).toList();
            List<String> exp = new ArrayList<>();
            t.getValue().forEach(x -> exp.add(x.asText()));
            assertEquals(exp, hrefs);
        });
        assertEquals(f.get("body"), ls.toJson(), "round trip");
        JsonNode op = e.get("afterAdd").get("operation");
        Linkset added = ls.add(op.get("anchor").asText(), op.get("rel").asText(), op.get("href").asText(), Map.of());
        List<String> exp = new ArrayList<>();
        e.get("afterAdd").get("licenseTargets").forEach(x -> exp.add(x.asText()));
        assertEquals(exp, added.targets(op.get("anchor").asText(), "license").stream().map(Linkset.LinkTarget::href).toList());
        assertEquals(f.get("body"), ls.toJson(), "original unchanged");
        Linkset removed = added.remove(op.get("anchor").asText(), "license", "https://example.org/license-2");
        assertEquals(f.get("body"), removed.toJson());
    }

    @Test
    void notifications() {
        JsonNode f = Fixtures.json("responses/notification.json");
        for (String which : List.of("single", "batch", "move")) {
            Notification n = Notification.parse(f.get(which));
            JsonNode e = f.get(which + "Expected");
            assertEquals(e.get("storage").asText(), n.storage().toString());
            assertEquals(e.get("activities").size(), n.activities().size());
            for (int i = 0; i < n.activities().size(); i++) {
                Notification.Activity a = n.activities().get(i);
                JsonNode ea = e.get("activities").get(i);
                assertEquals(ea.get("id").asText(), a.id());
                List<String> types = new ArrayList<>();
                ea.get("types").forEach(t -> types.add(t.asText()));
                assertEquals(types, a.types());
                assertEquals(ea.get("objectId").asText(), a.object().id().toString());
                if (ea.has("isCreate")) assertEquals(ea.get("isCreate").asBoolean(), a.isCreate());
                if (ea.has("isUpdate")) assertEquals(ea.get("isUpdate").asBoolean(), a.isUpdate());
                if (ea.has("isDelete")) assertEquals(ea.get("isDelete").asBoolean(), a.isDelete());
                if (ea.has("isMove")) assertEquals(ea.get("isMove").asBoolean(), a.isMove());
                if (ea.has("objectTypes")) assertEquals(ea.get("objectTypes").get(0).asText(), a.object().types().get(0));
                if (ea.has("target")) assertEquals(ea.get("target").asText(), a.target().orElseThrow().toString());
                if (ea.has("origin")) assertEquals(ea.get("origin").asText(), a.origin().orElseThrow().toString());
                if (ea.has("actor")) assertEquals(ea.get("actor").asText(), a.actor().orElseThrow().toString());
                if (ea.has("published")) assertEquals(Instant.parse(ea.get("published").asText()), a.published().orElseThrow());
            }
        }
        assertThrows(LwsProtocolException.class, () -> Notification.parse(f.get("invalid")));
    }

    /** The first policy and its first permission of a document, in the shape of access.json's expectations. */
    private static ObjectNode describeAccess(AccessDocument doc) {
        AccessPolicy policy = doc.access().get(0);
        Permission permission = policy.permissions().get(0);
        ObjectNode o = Json.object();
        o.set("id", doc.id().map(i -> (JsonNode) TextNode.valueOf(i.toString())).orElse(NullNode.getInstance()));
        o.set("types", Json.stringArray(doc.types()));
        o.put("storage", doc.storage().toString());
        o.set("inbox", doc.inbox().map(i -> (JsonNode) TextNode.valueOf(i.toString())).orElse(NullNode.getInstance()));
        o.set("policyTypes", Json.stringArray(policy.types()));
        o.set("uid", policy.uid().map(u -> (JsonNode) TextNode.valueOf(u.toString())).orElse(NullNode.getInstance()));
        o.set("profile", policy.profile().map(pr -> (JsonNode) TextNode.valueOf(pr)).orElse(NullNode.getInstance()));
        o.set("actions", Json.stringArray(permission.actions()));
        o.put("assignee", permission.assignee().toString());
        o.set("assigner", permission.assigner().map(a -> (JsonNode) TextNode.valueOf(a.toString())).orElse(NullNode.getInstance()));
        ArrayNode targets = o.putArray("targets");
        for (AccessTarget t : permission.targets()) {
            ObjectNode to = targets.addObject();
            to.put("collection", t.isCollection());
            to.set("resource", t.resource().map(r -> (JsonNode) TextNode.valueOf(r.toString())).orElse(NullNode.getInstance()));
            to.set("source", t.source().map(r -> (JsonNode) TextNode.valueOf(r.toString())).orElse(NullNode.getInstance()));
            ArrayNode refinements = to.putArray("refinements");
            for (Constraint r : t.refinements()) refinements.addArray().add(r.leftOperand()).add(r.operator());
        }
        ArrayNode constraints = o.putArray("constraints");
        for (Constraint c : permission.constraints()) constraints.addArray().add(c.leftOperand()).add(c.operator());
        return o;
    }

    @Test
    void accessDocuments() {
        JsonNode f = Fixtures.json("responses/access.json");
        AccessRequest req = AccessRequest.parse(f.get("request"));
        assertEquals(f.get("expected").get("request"), describeAccess(req));
        assertEquals(f.get("request"), req.toJson(), "parsed request round-trips");

        AccessGrant grant = AccessGrant.parse(f.get("grant"));
        assertEquals(f.get("expected").get("grant"), describeAccess(grant));
        assertEquals(f.get("grant"), grant.toJson(), "parsed grant round-trips");
        assertThrows(LwsProtocolException.class, () -> AccessGrant.parse(f.get("request")));

        // A request of the drafts before 15 December 2026 still parses, and is written again in the new shape.
        AccessRequest earlier = AccessRequest.parse(f.get("earlierDrafts").get("request"));
        assertEquals(f.get("earlierDrafts").get("expected"), describeAccess(earlier));
        JsonNode rewritten = earlier.toJson().get("access").get(0);
        assertEquals(Json.parse("[\"Request\"]"), rewritten.get("type"));
        assertEquals(Lws.ODRL_PROFILE, rewritten.get("profile").asText());
        assertEquals(1, rewritten.get("permission").size());

        AccessRequest built = AccessRequest.builder()
                .storage(URI.create("https://storage.example/"))
                .inbox(URI.create("https://id.example/agent/inbox/"))
                .access(AccessPolicy.builder()
                        .uid(URI.create("https://id.example/agent/requests/1#policy"))
                        .permission(Permission.builder()
                                .actions(Lws.Access.ACTION_READ, Lws.Access.ACTION_CREATE)
                                .assignee(URI.create("https://id.example/agent"))
                                .target(AccessTarget.collection(URI.create("https://storage.example/root/projects/")))
                                .constraint(Constraint.purpose(URI.create("https://purpose.example/collaboration")))
                                .constraint(Constraint.notAfter(Instant.parse("2026-06-09T10:00:00Z")))
                                .build())
                        .build())
                .build();
        assertEquals(f.get("request"), built.toJson());
        AccessGrant approved = AccessGrant.approving(built, URI.create("https://id.example/owner"));
        assertEquals(List.of("AccessGrant"), approved.types());
        JsonNode approvedPolicy = approved.toJson().get("access").get(0);
        assertEquals(Json.parse("[\"Agreement\"]"), approvedPolicy.get("type"));
        assertEquals("https://id.example/owner", approvedPolicy.get("permission").get(0).get("assigner").asText());

        // A grant whose permission names no assigner cannot be built.
        AccessPolicy unassigned = AccessPolicy.builder()
                .permission(Permission.builder().actions("read").assignee(URI.create("https://id.example/agent"))
                        .target(AccessTarget.resource(URI.create("https://storage.example/a"))).build())
                .build();
        assertThrows(IllegalStateException.class,
                () -> AccessGrant.builder().storage(URI.create("https://storage.example/")).access(unassigned).build());
        assertThrows(IllegalStateException.class, () -> Permission.builder().actions("read").assignee(URI.create("https://x.example/")).build(),
                "a permission needs a target");

        // A malformed document from the server is a protocol error, not an argument error.
        ObjectNode badStorage = f.get("request").deepCopy();
        badStorage.put("storage", "not a uri");
        assertThrows(LwsProtocolException.class, () -> AccessRequest.parse(badStorage));
        ObjectNode noAction = f.get("grant").deepCopy();
        ((ObjectNode) noAction.withArray("access").get(0).withArray("permission").get(0)).putArray("action");
        assertThrows(LwsProtocolException.class, () -> AccessGrant.parse(noAction));
    }

    @Test
    void accessConstraintFactories() {
        for (JsonNode c : Fixtures.json("responses/access.json").get("factories")) {
            JsonNode arg = c.get("args").get(0);
            List<URI> uris = new ArrayList<>();
            List<String> strings = new ArrayList<>();
            if (arg.isArray()) arg.forEach(a -> {
                strings.add(a.asText());
                uris.add(URI.create(a.asText()));
            });
            Constraint built = switch (c.get("factory").asText()) {
                case "purpose" -> Constraint.purpose(URI.create(arg.asText()));
                case "purposeAnyOf" -> Constraint.purposeAnyOf(uris);
                case "client" -> Constraint.client(URI.create(arg.asText()));
                case "notBefore" -> Constraint.notBefore(Instant.parse(arg.asText()));
                case "notAfter" -> Constraint.notAfter(Instant.parse(arg.asText()));
                case "format" -> Constraint.format(arg.asText());
                case "formatAnyOf" -> Constraint.formatAnyOf(strings);
                case "type" -> Constraint.type(URI.create(arg.asText()));
                case "typeAnyOf" -> Constraint.typeAnyOf(uris);
                default -> throw new AssertionError("unknown factory " + c.get("factory"));
            };
            ObjectNode json = Json.object().put("leftOperand", built.leftOperand()).put("operator", built.operator());
            json.set("rightOperand", built.rightOperand());
            assertEquals(c.get("json"), json, c.get("factory").asText());
        }
    }

    @Test
    void typeIndexAndSearch() {
        JsonNode f = Fixtures.json("responses/type-index.json");
        JsonNode ti = f.get("typeIndex");
        TypeIndexPage page = TypeIndexPage.parse((ObjectNode) ti.get("body"), metadata(ti));
        assertEquals(ti.get("expected").get("totalItems").asLong(), page.totalItems().orElseThrow());
        assertEquals(List.of("https://schema.org/Person", "https://schema.org/Event", "https://schema.org/Message"), page.types());
        assertEquals(ti.get("expected").get("next").asText(), page.next().orElseThrow().toString());

        JsonNode s = f.get("search");
        ContainerPage results = ContainerPage.parse((ObjectNode) s.get("body"), metadata(s));
        assertEquals(27, results.totalItems().orElseThrow());
        List<String> ids = new ArrayList<>();
        s.get("expected").get("ids").forEach(x -> ids.add(x.asText()));
        assertEquals(ids, results.items().stream().map(i -> i.id().toString()).toList());
        assertEquals(s.get("expected").get("next").asText(), results.next().orElseThrow().toString());
        assertTrue(results.hasType("ContainerPage"));
        // The body names no id: the page's own URL stands in.
        assertEquals(URI.create(s.get("url").asText()), results.id().orElseThrow());
    }

    @Test
    void oauth() {
        JsonNode f = Fixtures.json("responses/oauth.json");
        AuthorizationServerMetadata md = AuthorizationServerMetadata.parse(f.get("metadata"), URI.create("https://authorization.example/.well-known/lws-configuration"));
        assertEquals("https://authorization.example", md.issuer());
        assertEquals(URI.create("https://authorization.example/token"), md.tokenEndpoint());
        assertTrue(md.supportsSubjectTokenType(Lws.TokenType.JWT));
        assertFalse(md.supportsSubjectTokenType(Lws.TokenType.SAML2));
        for (JsonNode m : f.get("metadataUrls")) {
            assertEquals(m.get("url").asText(), AuthorizationServerMetadata.metadataUrl(URI.create(m.get("issuer").asText())).toString());
        }
        Instant now = Instant.parse("2026-01-01T00:00:00Z");
        AccessToken t = AccessToken.fromTokenResponse(f.get("tokenResponse").get("body"), now);
        assertEquals(now.plusSeconds(f.get("tokenResponse").get("expectedExpiresIn").asLong()), t.expiresAt());
        AccessToken t2 = AccessToken.fromTokenResponse(f.get("tokenResponseNoExpiry").get("body"), now);
        assertEquals(Instant.ofEpochSecond(f.get("tokenResponseNoExpiry").get("expectedExp").asLong()), t2.expiresAt());
        for (JsonNode c : f.get("realmChecks")) {
            assertEquals(c.get("contained").asBoolean(), Uris.contains(URI.create(c.get("realm").asText()), URI.create(c.get("url").asText())),
                    c.toString());
        }
    }

    @Test
    void protectedResourceMetadata() {
        JsonNode f = Fixtures.json("responses/oauth.json");
        JsonNode valid = f.get("protectedResourceMetadata");
        ProtectedResourceMetadata prm = ProtectedResourceMetadata.parse(valid.get("body"));
        assertEquals(valid.get("expected").get("resource").asText(), prm.resource());
        List<String> servers = new ArrayList<>();
        valid.get("expected").get("authorizationServers").forEach(s -> servers.add(s.asText()));
        assertEquals(servers, prm.authorizationServers());
        assertEquals("Photos", prm.raw().get("resource_name").asText(), "unknown members are kept");
        assertTrue(prm.describes(URI.create(prm.resource())));

        f.get("protectedResourceMetadataInvalid").properties().forEach(c -> {
            if (c.getKey().equals("description")) return;
            assertThrows(LwsProtocolException.class, () -> ProtectedResourceMetadata.parse(c.getValue()), c.getKey());
        });
        for (JsonNode c : f.get("originChecks")) {
            assertEquals(c.get("sameOrigin").asBoolean(), Uris.sameOrigin(URI.create(c.get("a").asText()), URI.create(c.get("b").asText())),
                    c.toString());
        }
        for (JsonNode c : f.get("resourceChecks")) {
            assertEquals(c.get("identical").asBoolean(),
                    Uris.sameResource(URI.create(c.get("requested").asText()), URI.create(c.get("resource").asText())), c.toString());
            ProtectedResourceMetadata md = new ProtectedResourceMetadata(c.get("resource").asText(), List.of("https://as.example"), null);
            assertEquals(c.get("identical").asBoolean(), md.describes(URI.create(c.get("requested").asText())), c.toString());
        }
    }

    @Test
    void problemDetails() {
        JsonNode f = Fixtures.json("responses/problem-details.json");
        HttpStatusException ex = HttpStatusException.of("DELETE", URI.create("https://storage.example/alice/notes/"),
                f.get("status").asInt(), headers(f.get("headers")), Json.toBytes(f.get("body")));
        assertInstanceOf(ConflictException.class, ex);
        ProblemDetails p = ex.problem().orElseThrow();
        JsonNode e = f.get("expected");
        assertEquals(e.get("type").asText(), p.type().orElseThrow());
        assertEquals(e.get("title").asText(), p.title().orElseThrow());
        assertEquals(e.get("detail").asText(), p.detail().orElseThrow());
        assertEquals(e.get("instance").asText(), p.instance().orElseThrow());
        assertEquals(409, p.status().getAsInt());
        assertEquals(3, p.extensions().get("itemCount").asInt());
    }

    @Test
    void subscription() {
        JsonNode f = Fixtures.json("responses/subscription.json");
        JsonNode in = f.get("input");
        WebhookSubscriptionRequest req = new WebhookSubscriptionRequest(
                List.of(URI.create(in.get("topics").get(0).asText()), URI.create(in.get("topics").get(1).asText())),
                URI.create(in.get("inbox").asText()), Optional.of(Instant.parse(in.get("expires").asText())));
        assertEquals(f.get("expectedRequestBody"), req.toJson());
        JsonNode resp = f.get("response");
        Subscription s = Subscription.parse(resp.get("body"), URI.create("https://notification.example/subscriptions"), null);
        assertEquals(f.get("expected").get("type").asText(), s.type());
        assertEquals(f.get("expected").get("subscription").asText(), s.subscription().toString());
        assertEquals(Instant.parse(f.get("expected").get("expires").asText()), s.expires().orElseThrow());
    }

    @Test
    void uriResolution() {
        URI base = URI.create("https://example.org/dir/doc?x=1");
        assertEquals("https://example.org/dir/doc?page=2", Uris.resolve(base, "?page=2").toString());
        assertEquals("https://example.org/dir/doc?x=1", Uris.resolve(base, "").toString());
        assertEquals("https://example.org/dir/doc?x=1#f", Uris.resolve(base, "#f").toString());
        assertEquals("https://example.org/a", Uris.resolve(base, "../a").toString());
        assertEquals("https://example.org/g", Uris.resolve(base, "/./g").toString());
        assertEquals("https://other.example/p", Uris.resolve(base, "//other.example/p").toString());
    }
}
