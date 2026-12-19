// SPDX-License-Identifier: MIT
package com.ebremer.lws.kotlin

import com.ebremer.lws.kotlin.access.AccessDocument
import com.ebremer.lws.kotlin.access.AccessGrant
import com.ebremer.lws.kotlin.access.AccessPolicy
import com.ebremer.lws.kotlin.access.AccessRequest
import com.ebremer.lws.kotlin.access.AccessTarget
import com.ebremer.lws.kotlin.access.Constraint
import com.ebremer.lws.kotlin.access.Permission
import com.ebremer.lws.kotlin.auth.AccessToken
import com.ebremer.lws.kotlin.auth.AuthorizationServerMetadata
import com.ebremer.lws.kotlin.auth.ProtectedResourceMetadata
import com.ebremer.lws.kotlin.http.Headers
import com.ebremer.lws.kotlin.internal.JsonAccess
import com.ebremer.lws.kotlin.internal.Urls
import com.ebremer.lws.kotlin.notify.Notification
import com.ebremer.lws.kotlin.notify.Subscription
import com.ebremer.lws.kotlin.notify.WebhookSubscriptionRequest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonObject
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestFactory
import java.net.URI
import java.time.Instant
import java.time.temporal.ChronoUnit
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/** The shared response fixtures, parsed by the models. */
class ModelFixtureTest {
    private fun headers(o: JsonObject): Headers = Headers.of(
        o.entries.flatMap { (k, v) -> if (v is JsonArray) v.map { k to it.str } else listOf(k to v.str) },
    )

    private fun metadata(url: String, status: Int, headers: JsonObject): ResourceMetadata = ResourceMetadata(URI(url), status, headers(headers))

    private fun JsonObject.longOrNull(key: String): Long? = (this[key] as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toLongOrNull()

    private fun JsonObject.bool(key: String): Boolean = this[key]!!.str == "true"

    @Test
    fun storageDescriptionFixture() {
        val f = Fixtures.load("responses/storage-description.json")
        val sd = StorageDescription.parse(f.obj("body"), URI(f.str("url")))
        val e = f.obj("expected")
        assertEquals(e.str("id"), sd.id.toString())
        assertEquals(e.strings("types"), sd.types)
        assertEquals(e.str("storageRoot"), sd.storageRoot().toString())
        assertEquals(e.str("notificationService"), sd.notificationService()?.serviceEndpoint.toString())
        assertEquals(e.strings("notificationSubscriptionTypes"), sd.notificationService()?.subscriptionTypes)
        assertEquals(e.str("typeIndexService"), sd.typeIndexService()?.serviceEndpoint.toString())
        assertEquals(e.str("typeSearchService"), sd.typeSearchService()?.serviceEndpoint.toString())
        assertEquals(e.str("accessRequestService"), sd.accessRequestService()?.serviceEndpoint.toString())
        assertEquals(e.str("accessGrantService"), sd.accessGrantService()?.serviceEndpoint.toString())
        assertEquals(e.longOrNull("serviceCount")?.toInt(), sd.services.size)
        assertEquals(e.strings("capabilityTypes"), sd.capabilities.map { it.types[0] })
        val c = e.obj("customService")
        val custom = assertNotNull(sd.service(c.str("type")))
        assertEquals(c.str("id"), custom.id.toString())
        assertEquals(c.str("serviceEndpoint"), custom.serviceEndpoint.toString())
        assertNotNull(sd.capability("https://feature.example/PatchSupport"))
        assertTrue(sd.hasType("https://www.w3.org/ns/lws#Storage"))
        assertMoveCapability(e.obj("moveCapability"), sd.moveCapability(), "body")
        assertExposedMetadataCapability(e.obj("exposedMetadataCapability"), sd.exposedMetadataCapability(), "body")
        assertEquals(sd.capability(CapabilityType.EXPOSED_METADATA)?.raw, sd.exposedMetadataCapability()?.raw)
        assertConformsTo(e.obj("conformsTo"), sd, "body")
        assertEquals(listOf(Vocabulary.SPEC_CORE), sd.service(ServiceType.STORAGE_ROOT)?.conformsTo)
        assertEquals(listOf(Vocabulary.SPEC_WEBHOOK), sd.notificationService()?.conformsTo)
    }

    @Test
    fun specificationVersionsFixture() {
        for (c in Fixtures.load("responses/storage-description.json").arr("specificationVersions").map { it.jsonObject }) {
            val name = c.str("name")
            val members = mapOf("id" to JsonPrimitive("https://storage.example/"), "type" to JsonPrimitive("Storage"), "service" to c.arr("service"))
            val capability = c["capability"]?.takeIf { it != JsonNull }?.let { mapOf("capability" to it) } ?: emptyMap()
            val sd = StorageDescription.parse(JsonObject(members + capability))
            val x = c.obj("expected")
            assertEquals(x.longOrNull("serviceCount")?.toInt(), sd.services.size, name)
            val root = x.strOrNull("storageRoot")
            if (root == null) assertFailsWith<ProtocolException>(name) { sd.storageRoot() } else assertEquals(root, sd.storageRoot().toString(), name)
            assertConformsTo(x.obj("conformsTo"), sd, name)
        }
    }

    private fun assertConformsTo(x: JsonObject, sd: StorageDescription, name: String) {
        val services = x.obj("services")
        for (type in services.keys) assertEquals(services.strings(type), sd.service(type)?.conformsTo, "$name: $type")
        val capabilities = x.obj("capabilities")
        for (type in capabilities.keys) assertEquals(capabilities.strings(type), sd.capability(type)?.conformsTo, "$name: $type")
        fun uris(key: String): List<String>? = if (x[key] == JsonNull) null else x.strings(key)
        assertEquals(uris("moveCapability"), sd.moveCapability()?.conformsTo, name)
        assertEquals(uris("exposedMetadataCapability"), sd.exposedMetadataCapability()?.conformsTo, name)
    }

    @Test
    fun exposedMetadataCapabilitiesFixture() {
        for (c in Fixtures.load("responses/storage-description.json").arr("exposedMetadataCapabilities").map { it.jsonObject }) {
            val members = mapOf("id" to JsonPrimitive("https://storage.example/"), "type" to JsonPrimitive("Storage"))
            val capability = c["capability"]?.takeIf { it != JsonNull }?.let { mapOf("capability" to it) } ?: emptyMap()
            val exposed = StorageDescription.parse(JsonObject(members + capability)).exposedMetadataCapability()
            val x = c["expected"] as? JsonObject
            if (x == null) assertNull(exposed, c.str("name")) else assertExposedMetadataCapability(x, exposed, c.str("name"))
        }
    }

    private fun assertExposedMetadataCapability(x: JsonObject, exposed: ExposedMetadataCapability?, name: String) {
        assertNotNull(exposed, name)
        assertEquals(x.strings("properties"), exposed.properties, name)
        x.strOrNull("exposes")?.let { assertTrue(exposed.exposes(it), "$name: exposes $it") }
        assertFalse(exposed.exposes(x.str("notExposed")), "$name: does not expose ${x.str("notExposed")}")
    }

    @Test
    fun moveCapabilitiesFixture() {
        for (c in Fixtures.load("responses/storage-description.json").arr("moveCapabilities").map { it.jsonObject }) {
            val members = mapOf("id" to JsonPrimitive("https://storage.example/"), "type" to JsonPrimitive("Storage"))
            val capability = c["capability"]?.takeIf { it != JsonNull }?.let { mapOf("capability" to it) } ?: emptyMap()
            val move = StorageDescription.parse(JsonObject(members + capability)).moveCapability()
            val x = c["expected"] as? JsonObject
            if (x == null) assertNull(move, c.str("name")) else assertMoveCapability(x, move, c.str("name"))
        }
    }

    private fun assertMoveCapability(x: JsonObject, move: MoveCapability?, name: String) {
        assertNotNull(move, name)
        assertEquals(x.strings("appliesTo"), move.appliesTo, name)
        assertEquals((x["preservesIdentifier"] as? JsonPrimitive)?.booleanOrNull, move.preservesIdentifier, name)
        assertEquals(listOf(x.bool("movesDataResources"), x.bool("movesContainers")), listOf(move.movesDataResources, move.movesContainers), name)
    }

    @Test
    fun storageDescriptionInvalid() {
        val invalid = Fixtures.load("responses/storage-description.json").obj("invalid")
        assertFailsWith<ProtocolException> { StorageDescription.parse(invalid.obj("notStorage")) }
        val sd = StorageDescription.parse(invalid.obj("noRoot"))
        assertFailsWith<ProtocolException> { sd.storageRoot() }
    }

    @Test
    fun containerPageFixture() {
        val f = Fixtures.load("responses/container-page.json")
        val page = ContainerPage.parse(f.obj("body"), metadata(f.str("url"), 200, f.obj("headers")))
        val e = f.obj("expected")
        assertEquals(e.str("id"), page.id.toString())
        assertEquals(e.bool("isContainer"), page.metadata.isContainer)
        assertEquals(e.longOrNull("totalItems"), page.totalItems)
        assertEquals(e.str("etag"), page.etag)
        assertEquals(e.str("linkset"), page.metadata.linkset.toString())
        assertEquals(e.str("parent"), page.metadata.parent.toString())
        assertEquals(e.str("storage"), page.metadata.storage.toString())
        assertEquals(listOf("first", "next", "prev", "last").map { e.strOrNull(it) }, listOf(page.first, page.next, page.prev, page.last).map { it?.toString() })
        val items = e.arr("items").map { it.jsonObject }
        assertEquals(items.size, page.items.size)
        items.forEachIndexed { i, x ->
            val item = page.items[i]
            assertEquals(x.str("id"), item.id.toString())
            assertEquals(x.bool("isContainer"), item.isContainer)
            assertEquals(x.bool("isDataResource"), item.isDataResource)
            assertEquals(x.strOrNull("format"), item.format)
            assertEquals(x.longOrNull("size"), item.size)
            assertEquals(
                x.arr("representations").map { it.jsonObject.let { r -> r.str("format") to r.longOrNull("size") } },
                item.representations.map { it.format to it.size },
                "representations of ${item.id}",
            )
            assertEquals(x.strings("types"), item.types)
            if ("modified" in x) assertEquals(x.strOrNull("modified"), item.modified?.truncatedTo(ChronoUnit.SECONDS)?.toString())
            x.strOrNull("modifiedRaw")?.let { assertEquals(it, item.modifiedRaw) }
            x.strOrNull("hasType")?.let { assertTrue(item.hasType(it)) }
            val properties = x.obj("properties")
            assertEquals(properties.keys.toList(), item.properties.keys.toList(), "properties of ${item.id}")
            assertEquals<Map<String, JsonElement>>(properties, item.properties, "properties of ${item.id}")
            for ((iri, value) in properties) assertEquals(value, item.property(iri), "$iri of ${item.id}")
            assertNull(item.property("http://purl.org/dc/terms/description"))
        }
        // A page body that is not a page.
        assertFailsWith<ProtocolException> { ContainerPage.parse(json("""{"items":"nope"}"""), metadata(f.str("url"), 200, JsonObject(emptyMap()))) }
        assertFailsWith<ProtocolException> { ContainerPage.parse(json("[]"), metadata(f.str("url"), 200, JsonObject(emptyMap()))) }
    }

    @Test
    fun representationsOfAListedMember() {
        val base = URI("https://s.example/")
        val item = ContainedResource.parse(
            json(
                """{"id":"a","type":"DataResource","format":"text/old","representations":["text/plain",{"format":"text/plain","size":-1},""" +
                    """{"format":"text/html","size":1.5},{"format":7},{"format":"text/csv","size":"12"},{"format":"text/xml","size":0}]}""",
            ),
            base,
        )
        assertEquals(
            listOf<Pair<String, Long?>>("text/plain" to null, "text/html" to null, "text/csv" to null, "text/xml" to 0L),
            item.representations.map { it.format to it.size },
        )
        assertEquals("text/plain", item.format)
        assertNull(item.size)
        // A representations member, even an empty one, is read instead of a format of the member's own.
        val none = ContainedResource.parse(json("""{"id":"b","format":"text/old","size":3,"representations":[]}"""), base)
        assertEquals(emptyList(), none.representations)
        assertNull(none.format)
    }

    @Test
    fun containedResourceDates() {
        val item = ContainedResource.parse(json("""{"id":"x","modified":"2026-10-07T12:00:00.250+02:00","type":"Container"}"""), URI("https://s.example/"))
        assertEquals(URI("https://s.example/x"), item.id)
        assertEquals(Instant.parse("2026-10-07T10:00:00.250Z"), item.modified)
        assertEquals(listOf("Container"), item.types)
        assertTrue(item.isContainer)
        assertNull(ContainedResource.parse(json("""{"id":"y","modified":"2026-02-30T00:00:00Z"}"""), URI("https://s.example/")).modified)
        assertFailsWith<ProtocolException> { ContainedResource.parse(json("""{"type":"DataResource"}"""), URI("https://s.example/")) }
    }

    @Test
    fun linksetFixture() {
        val f = Fixtures.load("responses/linkset.json")
        val doc = LinksetDocument(URI(f.str("url")), Linkset.parse(f.obj("body")), metadata(f.str("url"), 200, f.obj("headers")))
        val e = f.obj("expected")
        assertEquals(e.str("url"), doc.url.toString())
        assertEquals(e.str("etag"), doc.etag)
        assertEquals(e.strings("allow"), doc.allow)
        assertEquals(e.strings("acceptPatch"), doc.acceptPatch)
        assertTrue(doc.supportsPut)
        assertEquals(e.longOrNull("contexts")?.toInt(), doc.linkset.contexts.size)
        assertEquals(e.str("anchor"), doc.linkset.contexts[0].anchor)
        assertEquals(e.longOrNull("linkCount")?.toInt(), doc.linkset.size)
        assertEquals(e.longOrNull("linkCount")?.toInt(), doc.linkset.links().size)
        for ((rel, targets) in e.obj("targets")) assertEquals((targets as JsonArray).map { it.str }, doc.linkset.hrefs(rel))
        // Lossless round trip, member order and the hreflang / title* members included.
        val original = JsonAccess.encode(f.obj("body"))
        assertEquals(original, doc.linkset.encode())
        val op = e.obj("afterAdd").obj("operation")
        doc.linkset.add(op.str("anchor"), op.str("rel"), op.str("href"))
        assertEquals(e.obj("afterAdd").strings("licenseTargets"), doc.linkset.hrefs("license", op.str("anchor")))
        assertEquals(1, doc.linkset.remove(op.str("anchor"), "license", op.str("href")))
        assertEquals(original, doc.linkset.encode())
        val links = doc.linkset.links()
        assertEquals(op.str("anchor"), links[0].anchor)
        assertEquals("linkset", links[0].rel)
        assertEquals("application/linkset+json", links[0].type)
        assertEquals("Bob", doc.linkset.targets("https://example.org/rel/reviewer")[0].attribute("title"))
        assertEquals(2, doc.linkset.remove(op.str("anchor"), "https://example.org/rel/reviewer"))
        assertEquals(emptyList(), doc.linkset.hrefs("https://example.org/rel/reviewer"))
        val fresh = Linkset().add("https://s.example/a", "license", "https://s.example/license", mapOf("type" to JsonPrimitive("text/html")))
        assertEquals("""{"linkset":[{"anchor":"https://s.example/a","license":[{"href":"https://s.example/license","type":"text/html"}]}]}""", fresh.encode())
        assertEquals(JsonObject(mapOf("href" to JsonPrimitive("x"), "type" to JsonPrimitive("t"))), LinkTarget("x", mapOf("href" to JsonPrimitive("ignored"), "type" to JsonPrimitive("t"))).toJson())
        assertFailsWith<ProtocolException> { Linkset.parse("""{"nolinkset": []}""") }
    }

    @Test
    fun notificationFixture() {
        val f = Fixtures.load("responses/notification.json")
        for (key in listOf("single", "batch", "move")) {
            val n = Notification.parse(f.obj(key))
            val e = f.obj(key + "Expected")
            assertEquals(e.str("storage"), n.storage.toString())
            val activities = e.arr("activities").map { it.jsonObject }
            assertEquals(activities.size, n.activities.size)
            activities.forEachIndexed { i, x ->
                val a = n.activities[i]
                assertEquals(x.strOrNull("id"), a.id)
                assertEquals(x.strings("types"), a.types)
                assertEquals(x.str("objectId"), a.`object`.id.toString())
                if ("isCreate" in x) assertEquals(x.bool("isCreate"), a.isCreate)
                if ("isUpdate" in x) assertEquals(x.bool("isUpdate"), a.isUpdate)
                if ("isDelete" in x) assertEquals(x.bool("isDelete"), a.isDelete)
                if ("isMove" in x) assertEquals(x.bool("isMove"), a.isMove)
                if ("objectTypes" in x) assertEquals(x.strings("objectTypes"), a.`object`.types)
                x.strOrNull("origin")?.let { assertEquals(it, a.origin.toString()) }
                x.strOrNull("target")?.let { assertEquals(it, a.target.toString()) }
                x.strOrNull("actor")?.let { assertEquals(it, a.actor.toString()) }
                x.strOrNull("published")?.let {
                    assertEquals(it, a.publishedRaw)
                    assertNotNull(a.published)
                }
            }
        }
        assertEquals(0, Notification.parse("""{"type":"Notification","storage":"https://s.example/","activity":[]}""").activities.size)
        assertFailsWith<ProtocolException> { Notification.parse(f.obj("invalid")) }
    }

    /** The first policy and its first permission of an access document, in the shape of access.json's expectations. */
    private fun describeAccess(doc: AccessDocument): JsonObject {
        val policy = doc.access[0]
        val permission = policy.permissions[0]
        val str = { v: String? -> v?.let(::JsonPrimitive) ?: JsonNull }
        val pairs = { list: List<Constraint> -> JsonArray(list.map { JsonArray(listOf(JsonPrimitive(it.leftOperand), JsonPrimitive(it.operator))) }) }
        return JsonObject(
            mapOf(
                "id" to str(doc.id?.toString()),
                "types" to JsonArray(doc.types.map(::JsonPrimitive)),
                "storage" to JsonPrimitive(doc.storage.toString()),
                "inbox" to str(doc.inbox?.toString()),
                "policyTypes" to JsonArray(policy.types.map(::JsonPrimitive)),
                "uid" to str(policy.uid),
                "profile" to str(policy.profile),
                "actions" to JsonArray(permission.actions.map(::JsonPrimitive)),
                "assignee" to JsonPrimitive(permission.assignee),
                "assigner" to str(permission.assigner),
                "targets" to JsonArray(
                    permission.targets.map { t ->
                        JsonObject(
                            mapOf(
                                "collection" to JsonPrimitive(t.isCollection),
                                "resource" to str(t.resource),
                                "source" to str(t.source),
                                "refinements" to pairs(t.refinements),
                            ),
                        )
                    },
                ),
                "constraints" to pairs(permission.constraints),
            ),
        )
    }

    @Test
    fun accessFixture() {
        val f = Fixtures.load("responses/access.json")
        val expected = f.obj("expected")
        val request = AccessRequest.parse(f.obj("request"))
        assertEquals(expected.obj("request"), describeAccess(request))
        assertEquals(f.obj("request"), request.toJson())
        assertEquals(JsonAccess.encode(f.obj("request")), JsonAccess.encode(request.document()))
        val grant = AccessGrant.parse(JsonAccess.encode(f.obj("grant")))
        assertEquals(expected.obj("grant"), describeAccess(grant))
        assertEquals(f.obj("grant"), grant.toJson())

        // The drafts before 15 December 2026: one permission, single-resource targets; written again in the new shape.
        val earlier = AccessRequest.parse(f.obj("earlierDrafts").obj("request"))
        assertEquals(f.obj("earlierDrafts").obj("expected"), describeAccess(earlier))
        val written = earlier.toJson().arr("access")[0].jsonObject
        assertEquals(json("""["Request"]"""), written["type"])
        assertEquals(JsonPrimitive(Vocabulary.ODRL_PROFILE), written["profile"])
        assertEquals(1, (written["permission"] as JsonArray).size)

        val built = AccessRequest(
            URI("https://storage.example/"),
            listOf(
                AccessPolicy(
                    listOf(
                        Permission(
                            listOf("read", "create"), "https://id.example/agent", listOf(AccessTarget.collection("https://storage.example/root/projects/")),
                            listOf(Constraint.purpose("https://purpose.example/collaboration"), Constraint.notAfter("2026-06-09T10:00:00Z")),
                        ),
                    ),
                    uid = "https://id.example/agent/requests/1#policy",
                ),
            ),
            URI("https://id.example/agent/inbox/"),
        )
        assertEquals(JsonAccess.encode(f.obj("request")), JsonAccess.encode(built.toJson()))
        assertNull(built.raw)
        val target = listOf(AccessTarget.resource("https://s.example/a"))
        val bad: List<() -> Any> = listOf(
            { AccessGrant.parse(f.obj("request")) },
            { AccessRequest.parse("""{"type":"AccessRequest","storage":"https://s.example/"}""") },
            { AccessRequest.parse("""{"type":"AccessRequest","storage":"https://s.example/","access":[{"action":["read"]}]}""") },
            { AccessRequest.parse("""{"type":"AccessRequest","storage":"https://s.example/","access":[{"type":["Request"],"permission":[]}]}""") },
        )
        for (b in bad) assertFailsWith<ProtocolException> { b() }
        val invalid: List<() -> Any> = listOf(
            { Permission(emptyList(), "https://id.example/agent", target) },
            { Permission(listOf("read"), "agent", target) },
            { Permission(listOf("read"), "https://id.example/agent", emptyList()) },
            { Permission(listOf("read"), "https://id.example/agent", target, assigner = "owner") },
            { AccessPolicy(emptyList()) },
            { AccessRequest(URI("https://storage.example/"), emptyList()) },
            { AccessTarget.resource("relative") },
            // Every permission of a grant names its assigner.
            { AccessGrant(URI("https://s.example/"), listOf(AccessPolicy(listOf(Permission(listOf("read"), "https://id.example/agent", target))))) },
        )
        for (b in invalid) assertFailsWith<IllegalArgumentException> { b() }
        val granted = AccessGrant(URI("https://s.example/"), listOf(AccessPolicy(listOf(Permission(listOf("read"), "https://id.example/agent", target, assigner = "https://id.example/owner")))))
        assertEquals(json("""["Agreement"]"""), granted.toJson().arr("access")[0].jsonObject["type"])
    }

    @Test
    fun constraintFactories() {
        val f = Fixtures.load("responses/access.json")
        for (e in f.arr("factories")) {
            val c = e.jsonObject
            val arg = c.arr("args")[0]
            val many = { (arg as JsonArray).map { it.str }.toTypedArray() }
            val made = when (val name = c.str("factory")) {
                "purpose" -> Constraint.purpose(arg.str)
                "purposeAnyOf" -> Constraint.purposeAnyOf(*many())
                "client" -> Constraint.client(arg.str)
                "notBefore" -> Constraint.notBefore(arg.str)
                "notAfter" -> Constraint.notAfter(arg.str)
                "format" -> Constraint.format(arg.str)
                "formatAnyOf" -> Constraint.formatAnyOf(*many())
                "type" -> Constraint.type(arg.str)
                "typeAnyOf" -> Constraint.typeAnyOf(*many())
                else -> fail("unknown factory $name")
            }
            assertEquals(c.obj("json"), made.toJson(), c.str("factory"))
        }
        assertEquals(
            json("""{"leftOperand":"dateTime","operator":"gteq","rightOperand":{"@value":"2026-03-09T12:00:00Z","type":"xsd:dateTime"}}"""),
            Constraint.notBefore(Instant.parse("2026-03-09T12:00:00Z")).toJson(),
        )
        assertFailsWith<IllegalArgumentException> { Constraint.notAfter("tomorrow") }
    }

    @Test
    fun typeIndexAndSearchFixture() {
        val f = Fixtures.load("responses/type-index.json")
        val ti = f.obj("typeIndex")
        val page = TypeIndexPage.parse(ti.obj("body"), metadata(ti.str("url"), 200, ti.obj("headers")))
        assertEquals(ti.obj("expected").longOrNull("totalItems"), page.totalItems)
        assertEquals(ti.obj("expected").strings("types"), page.types)
        assertEquals(ti.obj("expected").str("next"), page.next.toString())
        val se = f.obj("search")
        val sp = ContainerPage.parse(se.obj("body"), metadata(se.str("url"), 200, se.obj("headers")))
        assertEquals(se.obj("expected").longOrNull("totalItems"), sp.totalItems)
        assertEquals(se.obj("expected").strings("ids"), sp.items.map { it.id.toString() })
        assertEquals(se.obj("expected").str("next"), sp.next.toString())
        assertTrue(sp.items[2].isContainer)
        assertEquals(Urls.resolve(se.obj("body").strOrNull("id") ?: se.str("url"), se.str("url")), sp.id.toString())
    }

    @Test
    fun oauthFixture() {
        val f = Fixtures.load("responses/oauth.json")
        for (c in f.arr("metadataUrls").map { it.jsonObject }) assertEquals(c.str("url"), AuthorizationServerMetadata.metadataUrl(c.str("issuer")))
        for (c in f.arr("realmChecks").map { it.jsonObject }) assertEquals(c.bool("contained"), Urls.contains(c.str("realm"), c.str("url")), c.toString())
        val now = Instant.ofEpochSecond(1_700_000_000)
        val t = AccessToken.fromTokenResponse(f.obj("tokenResponse").obj("body"), now)
        assertEquals(now.plusSeconds(f.obj("tokenResponse").longOrNull("expectedExpiresIn")!!), t.expiresAt)
        assertTrue(t.isValid(now, kotlin.time.Duration.parse("30s")))
        assertEquals(
            Instant.ofEpochSecond(f.obj("tokenResponseNoExpiry").longOrNull("expectedExp")!!),
            AccessToken.fromTokenResponse(f.obj("tokenResponseNoExpiry").obj("body"), now).expiresAt,
        )
        assertEquals(now.plusSeconds(300), AccessToken.fromTokenResponse(json("""{"access_token":"opaque","token_type":"bearer"}""").jsonObject, now).expiresAt)
        assertFailsWith<AuthenticationException> { AccessToken.fromTokenResponse(json("""{"access_token":"x","token_type":"DPoP"}""").jsonObject, now) }
        val md = AuthorizationServerMetadata.parse(f.obj("metadata"), URI("https://authorization.example/.well-known/lws-configuration"))
        assertTrue(Urls.isHttp(md.tokenEndpoint.toString()))
        assertTrue(md.raw.isNotEmpty())
    }

    @Test
    fun protectedResourceMetadataFixture() {
        val f = Fixtures.load("responses/oauth.json")
        val prm = f.obj("protectedResourceMetadata")
        val parsed = ProtectedResourceMetadata.parse(prm.obj("body"))
        assertEquals(prm.obj("expected").str("resource"), parsed.resource)
        assertEquals(prm.obj("expected").strings("authorizationServers"), parsed.authorizationServers)
        assertEquals(prm.obj("body"), parsed.raw)
        for ((name, body) in f.obj("protectedResourceMetadataInvalid")) {
            if (name != "description") assertFailsWith<ProtocolException>(name) { ProtectedResourceMetadata.parse(body) }
        }
        assertFailsWith<ProtocolException> { ProtectedResourceMetadata.parse(json("""{"resource":"https://s.example/a","authorization_servers":["https://as.example",1]}""")) }
        // The comparisons of the discovery checks: the same origin, and the same resource.
        for (c in f.arr("originChecks").map { it.jsonObject }) assertEquals(c.bool("sameOrigin"), Urls.sameOrigin(c.str("a"), c.str("b")), c.toString())
        for (c in f.arr("resourceChecks").map { it.jsonObject }) assertEquals(c.bool("identical"), Urls.sameResource(c.str("requested"), c.str("resource")), c.toString())
    }

    @TestFactory
    fun movePatchFixture(): List<DynamicTest> = Fixtures.cases("move.json", "patches") { case ->
        val url = URI(case.str("linksetUrl"))
        val doc = LinksetDocument(url, Linkset.parse(case.obj("linkset")), ResourceMetadata(url, 200, Headers.EMPTY))
        val move = { doc.movePatch(URI(case.str("resource")), URI(case.str("destination"))) }
        if (case["expected"] is JsonArray) {
            assertEquals(case.arr("expected"), move().toJson())
        } else {
            assertEquals("ProtocolError", case.str("error"))
            assertFailsWith<ProtocolException> { move() }
        }
    }

    @TestFactory
    fun moveResponseFixture(): List<DynamicTest> = Fixtures.cases("move.json", "responses") { case ->
        val body = case["body"]?.takeIf { it != JsonNull }
        val metadata = metadata(case.str("linksetUrl"), case.longOrNull("status")!!.toInt(), case.obj("headers"))
        val r = MoveResult.fromResponse(URI(case.str("resource")), metadata, body?.let { JsonAccess.encode(it).toByteArray() } ?: ByteArray(0))
        val x = case.obj("expected")
        assertEquals(listOf(x.str("location"), x.str("linkset")), listOf(r.location.toString(), r.linkset.toString()))
        assertEquals(x.bool("identifierPreserved"), r.identifierPreserved)
        assertEquals(x.strOrNull("etag"), r.etag)
        assertEquals(case.longOrNull("status")!!.toInt(), r.status)
        assertEquals(body, r.document?.toJson())
    }

    @Test
    fun problemDetailsFixture() {
        val f = Fixtures.load("responses/problem-details.json")
        val e = HttpException.fromResponse(409, "DELETE", URI("https://storage.example/alice/notes/"), headers(f.obj("headers")), JsonAccess.encode(f.obj("body")).toByteArray())
        assertIs<ConflictException>(e)
        assertEquals(409, e.status)
        val x = f.obj("expected")
        val problem = assertNotNull(e.problem)
        assertEquals(listOf(x.str("type"), x.str("title"), x.str("detail"), x.str("instance")), listOf(problem.type, problem.title, problem.detail, problem.instance))
        assertEquals(x.obj("extension"), problem.extensions)
        assertTrue("container is not empty" in e.message!!)
        assertTrue("DELETE https://storage.example/alice/notes/" in e.message!!)
    }

    @Test
    fun subscriptionFixture() {
        val f = Fixtures.load("responses/subscription.json")
        val input = f.obj("input")
        val request = WebhookSubscriptionRequest(input.strings("topics").map(::URI), URI(input.str("inbox")), Instant.parse(input.str("expires")))
        assertEquals(JsonAccess.encode(f.obj("expectedRequestBody")), JsonAccess.encode(request.toJson()))
        val sub = Subscription.parse(f.obj("response").obj("body"))
        val x = f.obj("expected")
        assertEquals(listOf(x.str("type"), x.str("subscription"), x.str("expires")), listOf(sub.type, sub.url.toString(), sub.expiresRaw))
        assertNotNull(sub.expires)
        assertFailsWith<IllegalArgumentException> { WebhookSubscriptionRequest(emptyList(), URI(input.str("inbox"))) }
        assertFailsWith<IllegalArgumentException> { WebhookSubscriptionRequest(listOf(URI("/relative")), URI(input.str("inbox"))) }
    }

    @Test
    fun resourceMetadata() {
        val m = ResourceMetadata(
            URI("https://s.example/c/a.txt"), 200,
            Headers.of(
                "ETag" to "W/\"3\"",
                "Last-Modified" to "Tue, 06 Oct 2026 12:00:00 GMT",
                "Content-Type" to "text/plain; charset=utf-8",
                "Content-Length" to "11",
                "Link" to "<a.txt.meta>; rel=\"linkset\"; type=\"application/linkset+json\"",
                "Link" to "<./>; rel=\"up\"",
                "Link" to "</>; rel=\"https://www.w3.org/ns/lws#storage\"",
                "Link" to "<https://www.w3.org/ns/lws#DataResource>; rel=\"type\"",
                "Allow" to "GET, HEAD, PUT",
                "Accept-Patch" to "application/json-patch+json",
            ),
        )
        assertEquals("W/\"3\"", m.etag)
        assertEquals(Instant.parse("2026-10-06T12:00:00Z"), m.lastModifiedTime)
        assertEquals(11L, m.contentLength)
        assertEquals(URI("https://s.example/c/a.txt.meta"), m.linkset)
        assertEquals(URI("https://s.example/c/"), m.parent)
        assertEquals(URI("https://s.example/"), m.storage)
        assertTrue(m.isDataResource)
        assertFalse(m.isContainer)
        assertEquals(listOf("GET", "HEAD", "PUT"), m.allow)
        assertEquals(listOf("application/json-patch+json"), m.acceptPatch)
        assertEquals("application/linkset+json", m.link("linkset")?.type)
        assertEquals(1, m.links("up").size)
    }

    @Test
    fun linksetLinksResolveAgainstTheLinksetUrlNeverTheAnchor() {
        val ls = Linkset.parse("""{"linkset":[{"anchor":"/bob/album/","license":[{"href":"photo.jpg"}]}]}""")
        val url = URI("https://storage.example/alice/notes/list.txt.meta")
        val link = ls.links(url).single()
        assertEquals(URI("https://storage.example/alice/notes/photo.jpg"), link.href)
        assertEquals("https://storage.example/bob/album/", link.anchor)
        val asWritten = ls.links().single()
        assertEquals(URI("photo.jpg"), asWritten.href, "without a base, a relative reference stays as written")
        assertEquals("/bob/album/", asWritten.anchor)
        assertEquals(link, LinksetDocument(url, ls, ResourceMetadata(url, 200, Headers.EMPTY)).links().single())
    }

    @TestFactory
    fun resourceMetadataFixture(): List<DynamicTest> = Fixtures.cases("responses/resource-metadata.json") { case ->
        val m = metadata(case.str("url"), case.longOrNull("status")!!.toInt(), case.obj("headers"))
        val e = case.obj("expected")
        val name = case.str("name")
        assertEquals(e.strOrNull("linkset"), m.linkset?.toString(), name)
        assertEquals(e.strOrNull("describedBy"), m.describedBy?.toString(), name)
        assertEquals(e.strOrNull("parent"), m.parent?.toString(), name)
        assertEquals(e.strOrNull("storage"), m.storage?.toString(), name)
        assertEquals(e.strings("types"), m.types, name)
        assertEquals(e.bool("isContainer"), m.isContainer, name)
        assertEquals(e.bool("isDataResource"), m.isDataResource, name)
        assertEquals(e.longOrNull("linkCount")?.toInt(), m.links.size, name)
        for ((rel, href) in e.obj("link")) assertEquals((href as? JsonPrimitive)?.takeIf { it.isString }?.content, m.link(rel)?.href?.toString(), "$name: link($rel)")
        for ((rel, hrefs) in e.obj("links")) assertEquals((hrefs as JsonArray).map { it.str }, m.links(rel).map { it.href.toString() }, "$name: links($rel)")
    }

    @Test
    fun resourceBodies() {
        val m = ResourceMetadata(URI("https://s.example/a"), 200, Headers.of("Content-Type" to "text/plain; charset=ISO-8859-1"))
        val r = Resource(m, byteArrayOf(0x63, 0x61, 0x66, 0xe9.toByte()))
        assertEquals("café", r.text())
        assertEquals(4, r.size)
        val j = Resource(ResourceMetadata(URI("https://s.example/b"), 200, Headers.of("Content-Type" to "application/json")), """{"a":[1,2]}""".toByteArray())
        assertEquals<JsonElement>(json("""{"a":[1,2]}"""), j.json())
        assertFailsWith<ProtocolException> { r.json() }
    }
}
