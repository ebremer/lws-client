// SPDX-License-Identifier: MIT
package com.ebremer.lws.kotlin

import com.ebremer.lws.kotlin.access.AccessGrant
import com.ebremer.lws.kotlin.access.AccessPolicy
import com.ebremer.lws.kotlin.access.AccessRequest
import com.ebremer.lws.kotlin.access.AccessTarget
import com.ebremer.lws.kotlin.access.Permission
import com.ebremer.lws.kotlin.access.Constraint
import com.ebremer.lws.kotlin.auth.SelfSignedCredentials
import com.ebremer.lws.kotlin.auth.SigningKey
import com.ebremer.lws.kotlin.auth.TokenExchangeAuthenticator
import com.ebremer.lws.kotlin.json.JsonPointer
import com.ebremer.lws.kotlin.json.jsonPatch
import com.ebremer.lws.kotlin.notify.WebhookSubscriptionRequest
import com.ebremer.lws.kotlin.notify.WebhookVerifier
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import java.net.InetSocketAddress
import java.net.URI
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** The scenario of conformance/scenario.md against the mock server, when LWS_TEST_SERVER is set. */
class InteropTest {
    private class Delivery(val method: String, val headers: Map<String, List<String>>, val body: ByteArray)

    @Test
    fun scenario(): Unit = runBlocking {
        val server = System.getenv("LWS_TEST_SERVER")
        assumeTrue(!server.isNullOrEmpty(), "LWS_TEST_SERVER is not set")
        val base = server!!.trimEnd('/')
        val person = "https://schema.org/Person"
        val title = "http://purl.org/dc/terms/title"
        val ccBy = "https://creativecommons.org/licenses/by/4.0/"

        // 1. Authenticate and discover.
        val me = SelfSignedCredentials.didKey(SigningKey.generateP256())
        val client = LwsClient(authenticator = TokenExchangeAuthenticator(me))
        val storage = client.discoverStorage(URI("$base/root/"))
        assertEquals(URI("$base/root/"), storage.storageRoot())
        val notifications = assertNotNull(storage.notificationService())
        val requests = assertNotNull(storage.accessRequestService()).serviceEndpoint
        val grants = assertNotNull(storage.accessGrantService()).serviceEndpoint
        val typeIndex = assertNotNull(storage.typeIndexService()).serviceEndpoint
        val typeSearch = assertNotNull(storage.typeSearchService()).serviceEndpoint
        val move = assertNotNull(storage.moveCapability())
        assertTrue(move.movesDataResources && move.movesContainers)
        assertEquals(false, move.preservesIdentifier)
        assertTrue(assertNotNull(storage.exposedMetadataCapability()).exposes(title))
        assertTrue(Vocabulary.SPEC_CORE in assertNotNull(storage.service(ServiceType.STORAGE_ROOT)).conformsTo)
        assertTrue(Vocabulary.SPEC_CORE in move.conformsTo)
        assertTrue(Vocabulary.SPEC_WEBHOOK in notifications.conformsTo)
        val root = storage.storageRoot()

        // 2. A container for this run.
        val c = client.createContainer(root, slug = "interop-kotlin-${System.currentTimeMillis()}").location

        // 3, 4. Create and read text.
        val h = client.createText(c, "Hello, LWS!", slug = "hello.txt").location
        val read = client.read(h)
        assertEquals("Hello, LWS!", read.text())
        val etag = assertNotNull(read.etag)
        assertTrue(read.metadata.isDataResource)
        assertEquals(c, read.metadata.parent)
        assertNotNull(read.metadata.linkset)
        val describedBy = assertNotNull(read.metadata.describedBy)
        assertEquals(URI("$base/"), read.metadata.storage)

        // 5. Conditional read.
        assertTrue(client.read(h, ifNoneMatch = etag).notModified)

        // 6. Update with If-Match; the old ETag then fails.
        client.updateText(h, "Hello again", ifMatch = etag)
        assertFailsWith<PreconditionFailedException> { client.updateText(h, "stale", ifMatch = etag) }

        // 7. Create JSON with a type, patch it.
        val p = client.createJson(c, json("""{"name":"Alice","age":30}"""), slug = "profile.json", types = listOf(URI(person))).location
        client.patch(p, jsonPatch { replace("/age", 31); add("/city", "Boston") })
        assertEquals(json("""{"name":"Alice","age":31,"city":"Boston"}"""), client.read(p).json())

        // 8. Linkset: add a license to the first context, the resource's. Then the description resource.
        val doc = client.readLinkset(p)
        client.patchLinkset(doc.url, jsonPatch { add(JsonPointer.fromSegments("linkset", "0", "license"), json("""[{"href":"$ccBy"}]""")) }, ifMatch = doc.etag)
        assertTrue(ccBy in client.readLinkset(p).linkset.hrefs("license"))
        assertEquals(URI(ccBy), client.head(p).link("license")?.href)
        val description = client.descriptionUrl(h)
        assertEquals(describedBy, description)
        client.update(description, "<$h> <$title> \"Greeting\" .\n".toByteArray(), MediaType.TURTLE)
        val read8 = client.readDescription(h)
        assertEquals(MediaType.TURTLE, read8.contentType?.substringBefore(';')?.trim())
        assertTrue("Greeting" in read8.text())

        // 9. Pagination: eight members.
        repeat(6) { i -> client.createText(c, "item $i", slug = "item-$i.txt") }
        val page = client.readContainer(c)
        assertEquals(8L, page.totalItems)
        assertNotNull(page.next)
        val listed = client.listContainer(c).toList()
        val ids = listed.map { it.id }
        assertEquals(8, ids.size)
        assertTrue(h in ids && p in ids)
        assertEquals(JsonPrimitive("Greeting"), listed.first { it.id == h }.property(title))

        // 10. Type index and search.
        assertTrue(person in client.listTypes(typeIndex).toList())
        assertTrue(p in client.searchAll(typeSearch, TypeQuery().allOf(person)).map { it.id }.toList())
        assertTrue("application/lws-query+json" in client.acceptedQueryFormats(typeSearch))

        // 11. Notifications, with a local inbox.
        val delivery = CompletableDeferred<Delivery>()
        val inboxServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        inboxServer.createContext("/inbox") { exchange ->
            val body = exchange.requestBody.readAllBytes()
            delivery.complete(Delivery(exchange.requestMethod, exchange.requestHeaders.toMap(), body))
            exchange.sendResponseHeaders(204, -1)
            exchange.close()
        }
        inboxServer.start()
        try {
            val inbox = URI("http://127.0.0.1:${inboxServer.address.port}/inbox")
            val subscription = client.subscribe(notifications, WebhookSubscriptionRequest(listOf(c), inbox))
            client.updateText(h, "Hello, notifications")
            val d = withTimeout(5.seconds) { delivery.await() }
            val verified = WebhookVerifier(client, trustedStorages = listOf(URI("$base/"))).verify(d.method, inbox, d.headers, d.body)
            val update = verified.notification.activities.filter { it.isUpdate }
            assertTrue(update.isNotEmpty())
            assertEquals(h, update[0].`object`.id)
            assertTrue(subscription.url in client.listSubscriptions(notifications.serviceEndpoint).map { it.id }.toList())
            client.unsubscribe(subscription.url)
        } finally {
            inboxServer.stop(0)
        }

        // 12. Access requests and grants.
        val permission = Permission(listOf(AccessAction.READ), me.agent, listOf(AccessTarget.collection(c.toString())), listOf(Constraint.purpose("https://purpose.example/interop")))
        val requestUrl = client.requestAccess(requests, AccessRequest(URI("$base/"), listOf(AccessPolicy(listOf(permission)))))
        val got = client.getAccessRequest(requestUrl)
        assertEquals(URI("$base/"), got.storage)
        assertEquals(Vocabulary.ODRL_PROFILE, got.access[0].profile)
        assertEquals(me.agent, got.access[0].permissions[0].assignee)
        assertEquals(c.toString(), got.access[0].permissions[0].targets[0].source)
        assertTrue(requestUrl in client.listAccessRequests(requests).map { it.id }.toList())
        val agreement = Permission(listOf(AccessAction.READ), me.agent, listOf(AccessTarget.collection(c.toString())), assigner = me.agent)
        val grantUrl = client.grantAccess(grants, AccessGrant(URI("$base/"), listOf(AccessPolicy(listOf(agreement)))))
        val gotGrant = client.getAccessGrant(grantUrl)
        assertEquals(listOf("Agreement"), gotGrant.access[0].types)
        assertEquals(listOf("read"), gotGrant.access[0].permissions[0].actions)
        client.revokeAccessGrant(grantUrl)
        client.cancelAccessRequest(requestUrl)

        // 13. Move: the storage gives the moved resource a new URL; a container cannot move into its own descendant.
        val d = client.createContainer(c, slug = "archive").location
        val m = client.createText(c, "Move me", slug = "move-me.txt").location
        val moved = client.move(m, d)
        assertEquals(d.resolve("move-me.txt"), moved.location)
        assertEquals(false, moved.identifierPreserved)
        assertEquals(URI("${moved.location}.meta"), moved.linkset)
        assertEquals("Move me", client.read(moved.location).text())
        assertTrue(moved.location in client.listContainer(d).map { it.id }.toList())
        assertFalse(m in client.listContainer(c).map { it.id }.toList())
        assertFailsWith<ConflictException> { client.move(c, d) }

        // 14. Delete.
        assertFailsWith<ConflictException> { client.delete(c) }
        client.delete(c, recursive = true)
        assertFailsWith<NotFoundException> { client.read(h) }
    }
}
