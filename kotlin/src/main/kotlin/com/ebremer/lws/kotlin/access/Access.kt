// SPDX-License-Identifier: MIT
package com.ebremer.lws.kotlin.access

import com.ebremer.lws.kotlin.ConstraintOperand
import com.ebremer.lws.kotlin.ConstraintOperator
import com.ebremer.lws.kotlin.ProtocolException
import com.ebremer.lws.kotlin.ResourceType
import com.ebremer.lws.kotlin.Vocabulary
import com.ebremer.lws.kotlin.internal.Dates
import com.ebremer.lws.kotlin.internal.JsonAccess
import com.ebremer.lws.kotlin.internal.Urls
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.net.URI
import java.time.Instant

/** The ODRL namespace, for policy and target types written as full IRIs. */
private const val ODRL_NS = "http://www.w3.org/ns/odrl/2/"

/** The policy type of the drafts before 15 December 2026. */
private const val EARLIER_POLICY_TYPE = "AccessPolicy"

/** Whether [types] holds the ODRL term [term] (`Request`, `odrl:Request`, or its full IRI). */
private fun hasOdrlType(types: List<String>, term: String): Boolean =
    types.any { it == term || it == ODRL_NS + term || it == "odrl:$term" }

/**
 * A constraint of a permission (ODRL constraint model), such as `purpose eq {"id": <uri>}`, or a refinement of an
 * asset collection, which has the same shape.
 *
 * @property rightOperand a JSON value, kept as received: a URI as a node object `{"id": …}`, a plain string as an
 *     `xsd:string`, other values as value objects `{"@value": …, "type": …}`, or an array of them
 */
public class Constraint(public val leftOperand: String, public val operator: String, public val rightOperand: JsonElement) {
    public fun toJson(): JsonObject = JsonObject(
        linkedMapOf("leftOperand" to JsonPrimitive(leftOperand), "operator" to JsonPrimitive(operator), "rightOperand" to rightOperand),
    )

    override fun equals(other: Any?): Boolean =
        other is Constraint && other.leftOperand == leftOperand && other.operator == operator && other.rightOperand == rightOperand

    override fun hashCode(): Int = toJson().hashCode()

    override fun toString(): String = "$leftOperand $operator $rightOperand"

    /** The constraints and refinements of the LWS ODRL Access Profile. */
    public companion object {
        /** Use for one purpose (`purpose eq`). */
        public fun purpose(purpose: String): Constraint = Constraint(ConstraintOperand.PURPOSE, ConstraintOperator.EQ, node(purpose))

        /** Use for any of several purposes. */
        public fun purposeAnyOf(vararg purposes: String): Constraint =
            Constraint(ConstraintOperand.PURPOSE, ConstraintOperator.IS_ANY_OF, JsonArray(purposes.map(::node)))

        /** Use by one client application, named by the client identifier in the agent's credential (`client eq`). */
        public fun client(clientId: String): Constraint = Constraint(ConstraintOperand.CLIENT, ConstraintOperator.EQ, JsonPrimitive(clientId))

        /** A refinement: members of an asset collection of one media type. */
        public fun format(mediaType: String): Constraint = Constraint(ConstraintOperand.FORMAT, ConstraintOperator.EQ, JsonPrimitive(mediaType))

        /** A refinement: members of any of several media types. */
        public fun formatAnyOf(vararg mediaTypes: String): Constraint =
            Constraint(ConstraintOperand.FORMAT, ConstraintOperator.IS_ANY_OF, JsonArray(mediaTypes.map(::JsonPrimitive)))

        /** A refinement: members of one type (their `rel="type"` links). */
        public fun type(type: String): Constraint = Constraint(ConstraintOperand.TYPE, ConstraintOperator.EQ, node(type))

        /** A refinement: members of any of several types. */
        public fun typeAnyOf(vararg types: String): Constraint =
            Constraint(ConstraintOperand.TYPE, ConstraintOperator.IS_ANY_OF, JsonArray(types.map(::node)))

        /** Not before an instant (`dateTime gteq`). */
        public fun notBefore(instant: Instant): Constraint = dateTime(ConstraintOperator.GTEQ, Dates.formatRfc3339(instant))

        /** Not before an RFC 3339 date-time, kept as written. */
        public fun notBefore(dateTime: String): Constraint = dateTime(ConstraintOperator.GTEQ, checked(dateTime))

        /** Not after an instant (`dateTime lteq`). */
        public fun notAfter(instant: Instant): Constraint = dateTime(ConstraintOperator.LTEQ, Dates.formatRfc3339(instant))

        /** Not after an RFC 3339 date-time, kept as written. */
        public fun notAfter(dateTime: String): Constraint = dateTime(ConstraintOperator.LTEQ, checked(dateTime))

        private fun node(uri: String): JsonObject = JsonObject(mapOf("id" to JsonPrimitive(uri)))

        private fun dateTime(operator: String, value: String) = Constraint(
            ConstraintOperand.DATE_TIME,
            operator,
            JsonObject(linkedMapOf("@value" to JsonPrimitive(value), "type" to JsonPrimitive(Vocabulary.XSD_DATE_TIME))),
        )

        private fun checked(dateTime: String): String {
            require(Dates.parseRfc3339(dateTime) != null) { "Not an RFC 3339 date-time: $dateTime" }
            return dateTime
        }

        internal fun parse(json: JsonElement): Constraint {
            val o = json as? JsonObject ?: JsonObject(emptyMap())
            val left = JsonAccess.str(o, "leftOperand")
            val op = JsonAccess.str(o, "operator")
            val right = o["rightOperand"]
            if (left == null || op == null || right == null) throw ProtocolException("Incomplete constraint")
            return Constraint(left, op, right)
        }

        internal fun parseList(json: JsonElement?): List<Constraint> = (json as? JsonArray)?.map(::parse) ?: emptyList()
    }
}

/**
 * What a permission applies to: one Storage Resource ([resource]; a container as a single resource does not cover its
 * members), or the asset collection of a container ([source]): the container and everything in it that satisfies
 * every one of [refinements].
 */
public class AccessTarget private constructor(
    public val resource: String?,
    public val source: String?,
    public val refinements: List<Constraint>,
) {
    /** Whether this is an asset collection. */
    public val isCollection: Boolean get() = source != null

    /** A resource's URI, or `{"type": "AssetCollection", "source": …, "refinement": […]}`. */
    public fun toJson(): JsonElement {
        if (source == null) return JsonPrimitive(resource!!)
        val o = linkedMapOf<String, JsonElement>("type" to JsonPrimitive(ResourceType.ASSET_COLLECTION), "source" to JsonPrimitive(source))
        if (refinements.isNotEmpty()) o["refinement"] = JsonArray(refinements.map { it.toJson() })
        return JsonObject(o)
    }

    override fun equals(other: Any?): Boolean =
        other is AccessTarget && other.resource == resource && other.source == source && other.refinements == refinements

    override fun hashCode(): Int = toJson().hashCode()

    override fun toString(): String = JsonAccess.encode(toJson())

    public companion object {
        /**
         * A single Storage Resource.
         *
         * @throws IllegalArgumentException when [uri] is not an absolute IRI
         */
        public fun resource(uri: String): AccessTarget {
            require(Urls.hasScheme(uri)) { "An access target must be an absolute IRI: $uri" }
            return AccessTarget(uri, null, emptyList())
        }

        /**
         * The asset collection of a container, narrowed by [refinements].
         *
         * @throws IllegalArgumentException when [container] is not an absolute IRI
         */
        public fun collection(container: String, vararg refinements: Constraint): AccessTarget {
            require(Urls.hasScheme(container)) { "An asset collection's source must be an absolute IRI: $container" }
            return AccessTarget(null, container, refinements.asList())
        }

        /** The targets of a permission's `target`: one value or several; values of neither form are skipped. */
        internal fun parseAll(json: JsonElement?): List<AccessTarget> {
            val values = when (json) {
                null -> emptyList()
                is JsonArray -> json
                else -> listOf(json)
            }
            return values.mapNotNull { v ->
                when {
                    v is JsonPrimitive && v.isString -> AccessTarget(v.content, null, emptyList())
                    v is JsonObject && hasOdrlType(JsonAccess.types(v), ResourceType.ASSET_COLLECTION) && JsonAccess.str(v, "source") != null ->
                        AccessTarget(null, JsonAccess.str(v, "source"), Constraint.parseList(v["refinement"]))
                    else -> null
                }
            }
        }

        /** The targets of a policy of the drafts before 15 December 2026: its `target.value` URIs, single resources. */
        internal fun parseEarlier(json: JsonElement?): List<AccessTarget> =
            (json as? JsonObject)?.let { JsonAccess.strings(it, "value") }?.map { AccessTarget(it, null, emptyList()) } ?: emptyList()
    }
}

/**
 * An ODRL permission: who ([assignee]) may do what ([actions]) to which resources ([targets]), under [constraints];
 * in a grant, also who gives it ([assigner]).
 *
 * @property actions `read`, `modify`, `create`, `delete` (see [com.ebremer.lws.kotlin.AccessAction])
 * @property assignee the agent (an absolute IRI), or [Vocabulary.PUBLIC_AGENT] for every agent
 * @throws IllegalArgumentException without actions or targets, or with an assignee or assigner that is not an absolute IRI
 */
public class Permission private constructor(
    public val actions: List<String>,
    public val assignee: String,
    public val targets: List<AccessTarget>,
    public val constraints: List<Constraint>,
    public val assigner: String?,
    validate: Boolean,
) {
    public constructor(
        actions: List<String>,
        assignee: String,
        targets: List<AccessTarget>,
        constraints: List<Constraint> = emptyList(),
        assigner: String? = null,
    ) : this(actions, assignee, targets, constraints, assigner, true)

    init {
        require(actions.isNotEmpty()) { "A permission needs at least one action" }
        require(Urls.hasScheme(assignee)) { "The assignee must be an absolute IRI: $assignee" }
        require(assigner == null || Urls.hasScheme(assigner)) { "The assigner must be an absolute IRI: $assigner" }
        if (validate) require(targets.isNotEmpty()) { "A permission needs at least one target" }
    }

    public fun toJson(): JsonObject {
        require(targets.isNotEmpty()) { "A permission needs at least one target" }
        val o = linkedMapOf<String, JsonElement>("action" to JsonArray(actions.map(::JsonPrimitive)))
        if (assigner != null) o["assigner"] = JsonPrimitive(assigner)
        o["assignee"] = JsonPrimitive(assignee)
        o["target"] = if (targets.size == 1) targets[0].toJson() else JsonArray(targets.map { it.toJson() })
        if (constraints.isNotEmpty()) o["constraint"] = JsonArray(constraints.map { it.toJson() })
        return JsonObject(o)
    }

    internal companion object {
        fun parse(json: JsonElement): Permission {
            val o = JsonAccess.obj(json, "The permission")
            return read(o, AccessTarget.parseAll(o["target"]), JsonAccess.str(o, "assigner"))
        }

        /** The one permission of a policy of the drafts before 15 December 2026. */
        fun parseEarlier(o: JsonObject): Permission = read(o, AccessTarget.parseEarlier(o["target"]), null)

        private fun read(o: JsonObject, targets: List<AccessTarget>, assigner: String?): Permission {
            val assignee = JsonAccess.str(o, "assignee") ?: throw ProtocolException("The permission has no assignee")
            return try {
                Permission(JsonAccess.strings(o, "action"), assignee, targets, Constraint.parseList(o["constraint"]), assigner, false)
            } catch (e: IllegalArgumentException) {
                throw ProtocolException(e.message ?: "Invalid permission", e)
            }
        }
    }
}

/**
 * An access policy: an ODRL `Request` (in an access request) or `Agreement` (in a grant) of the LWS ODRL Access Profile,
 * made of [permissions].
 *
 * @property uid the policy's identifier
 * @property profile the ODRL profile; [Vocabulary.ODRL_PROFILE] when written without one
 * @property types the policy types as received; `Request` or `Agreement` when written without them
 * @throws IllegalArgumentException without permissions, or with a uid that is not an absolute IRI
 */
public class AccessPolicy(
    public val permissions: List<Permission>,
    public val uid: String? = null,
    public val profile: String? = null,
    public val types: List<String> = emptyList(),
) {
    init {
        require(permissions.isNotEmpty()) { "An access policy needs at least one permission" }
        require(uid == null || Urls.hasScheme(uid)) { "The policy uid must be an absolute IRI: $uid" }
    }

    /**
     * The policy as [policyType] (`Request` or `Agreement`). A policy read in the shape of the drafts before 15 December
     * 2026 is written in the new one: its `AccessPolicy` type gives way to [policyType], and it gets the profile.
     */
    public fun toJson(policyType: String = ResourceType.ODRL_REQUEST): JsonObject {
        val written = types.filterNot { Vocabulary.typeMatches(it, EARLIER_POLICY_TYPE) }.toMutableList()
        if (!hasOdrlType(written, policyType)) written.add(0, policyType)
        val o = linkedMapOf<String, JsonElement>("type" to JsonArray(written.map(::JsonPrimitive)))
        if (uid != null) o["uid"] = JsonPrimitive(uid)
        o["profile"] = JsonPrimitive(profile ?: Vocabulary.ODRL_PROFILE)
        o["permission"] = JsonArray(permissions.map { it.toJson() })
        return JsonObject(o)
    }

    internal companion object {
        fun parse(json: JsonElement): AccessPolicy {
            val o = JsonAccess.obj(json, "The access policy")
            val types = JsonAccess.types(o)
            return try {
                when (val permission = o["permission"]) {
                    is JsonArray -> AccessPolicy(permission.map(Permission::parse), JsonAccess.str(o, "uid"), JsonAccess.str(o, "profile"), types)
                    is JsonObject -> AccessPolicy(listOf(Permission.parse(permission)), JsonAccess.str(o, "uid"), JsonAccess.str(o, "profile"), types)
                    // The drafts before 15 December 2026: one policy with its own action, assignee, target and constraint.
                    else -> AccessPolicy(listOf(Permission.parseEarlier(o)), types = types)
                }
            } catch (e: IllegalArgumentException) {
                throw ProtocolException(e.message ?: "Invalid access policy", e)
            }
        }
    }
}

/**
 * An access request or grant (JSON-LD in the LWS profile, with the context of the LWS ODRL Access Profile).
 *
 * @property storage the storage (absolute)
 * @property access at least one policy
 * @property inbox where to send the answer
 * @property id the document's URL, when it has one (as read from a service)
 * @property types the document types (`AccessRequest` or `AccessGrant` by default)
 * @property raw the document as received (null for one built here)
 */
public sealed class AccessDocument(
    public val storage: URI,
    public val access: List<AccessPolicy>,
    public val inbox: URI?,
    types: List<String>,
    public val raw: JsonObject?,
    documentType: String,
    public val id: URI?,
) {
    public val types: List<String> = types.ifEmpty { listOf(documentType) }

    /** The type of this document's policies: `Agreement` in a grant, `Request` in a request. */
    private val policyType: String = if (documentType == ResourceType.ACCESS_GRANT) ResourceType.AGREEMENT else ResourceType.ODRL_REQUEST

    init {
        require(access.isNotEmpty()) { "At least one access policy is required" }
        require(storage.isAbsolute) { "Not an absolute URL: $storage" }
        require(inbox == null || inbox.isAbsolute) { "Not an absolute URL: $inbox" }
        require(id == null || id.isAbsolute) { "Not an absolute URL: $id" }
        if (raw == null && documentType == ResourceType.ACCESS_GRANT) {
            require(access.all { p -> p.permissions.all { it.assigner != null } }) { "Every permission of an access grant needs an assigner" }
        }
    }

    /** The document, built from the fields (see [raw] for the one received). */
    public fun toJson(): JsonObject {
        val o = linkedMapOf<String, JsonElement>(
            "@context" to JsonArray(listOf(JsonPrimitive(Vocabulary.LWS_CONTEXT), JsonPrimitive(Vocabulary.ODRL_CONTEXT))),
        )
        if (id != null) o["id"] = JsonPrimitive(id.toString())
        o["type"] = JsonArray(types.map(::JsonPrimitive))
        if (inbox != null) o["inbox"] = JsonPrimitive(inbox.toString())
        o["storage"] = JsonPrimitive(storage.toString())
        o["access"] = JsonArray(access.map { it.toJson(policyType) })
        return JsonObject(o)
    }

    /** The document as received, else as built. */
    public fun document(): JsonObject = raw ?: toJson()

    override fun toString(): String = JsonAccess.encode(document())

    internal class Parsed(val storage: URI, val access: List<AccessPolicy>, val inbox: URI?, val types: List<String>, val raw: JsonObject, val id: URI?)

    internal companion object {
        fun parse(json: JsonElement, documentType: String): Parsed {
            val what = "The $documentType"
            val o = JsonAccess.obj(json, what)
            val types = JsonAccess.types(o)
            if (!Vocabulary.hasType(types, documentType)) {
                throw ProtocolException("The document type [${types.joinToString(", ")}] does not include $documentType")
            }
            val storageText = JsonAccess.str(o, "storage") ?: throw ProtocolException("$what has no storage")
            val storage = Urls.resolve(storageText, null)?.let(Urls::toUri) ?: throw ProtocolException("$what storage is not an absolute URL")
            val inbox = JsonAccess.str(o, "inbox")?.let { Urls.resolve(it, null)?.let(Urls::toUri) ?: throw ProtocolException("$what inbox is not an absolute URL") }
            val id = JsonAccess.str(o, "id")?.let { Urls.resolve(it, null)?.let(Urls::toUri) }
            val policies = when (val a = o["access"]) {
                is JsonArray -> a.map(AccessPolicy::parse)
                is JsonObject -> listOf(AccessPolicy.parse(a))
                else -> emptyList()
            }
            if (policies.isEmpty()) throw ProtocolException("$what has no access")
            return Parsed(storage, policies, inbox, types, o, id)
        }

        fun text(json: String, documentType: String): JsonElement = JsonAccess.parse(json.toByteArray(Charsets.UTF_8), "The $documentType")
    }
}

/**
 * An access request: what an agent asks a storage's controller for, as ODRL `Request` policies.
 *
 * ```kotlin
 * val request = AccessRequest(
 *     storage = URI("https://storage.example/"),
 *     access = listOf(AccessPolicy(listOf(Permission(listOf(AccessAction.READ), me.agent, listOf(AccessTarget.collection("https://storage.example/photos/")))))),
 * )
 * val location = client.requestAccess(storage.accessRequestService()!!.serviceEndpoint, request)
 * ```
 */
public class AccessRequest(
    storage: URI,
    access: List<AccessPolicy>,
    inbox: URI? = null,
    types: List<String> = emptyList(),
    raw: JsonObject? = null,
    id: URI? = null,
) : AccessDocument(storage, access, inbox, types, raw, ResourceType.ACCESS_REQUEST, id) {
    public companion object {
        /**
         * Parses an access request; [raw] keeps it as received. Policies of the drafts before 15 December 2026 are read
         * as policies of one permission.
         *
         * @throws ProtocolException when it is not a valid access request
         */
        public fun parse(json: JsonElement): AccessRequest =
            AccessDocument.parse(json, ResourceType.ACCESS_REQUEST).let { AccessRequest(it.storage, it.access, it.inbox, it.types, it.raw, it.id) }

        /** Parses an access request from its JSON text. */
        public fun parse(json: String): AccessRequest = parse(AccessDocument.text(json, ResourceType.ACCESS_REQUEST))
    }
}

/**
 * An access grant: the access a storage's controller gives an agent, as ODRL `Agreement` policies, every permission of
 * which names its assigner.
 *
 * @throws IllegalArgumentException when built (not parsed) with a permission that has no assigner
 */
public class AccessGrant(
    storage: URI,
    access: List<AccessPolicy>,
    inbox: URI? = null,
    types: List<String> = emptyList(),
    raw: JsonObject? = null,
    id: URI? = null,
) : AccessDocument(storage, access, inbox, types, raw, ResourceType.ACCESS_GRANT, id) {
    public companion object {
        /**
         * Parses an access grant; [raw] keeps it as received.
         *
         * @throws ProtocolException when it is not a valid access grant
         */
        public fun parse(json: JsonElement): AccessGrant =
            AccessDocument.parse(json, ResourceType.ACCESS_GRANT).let { AccessGrant(it.storage, it.access, it.inbox, it.types, it.raw, it.id) }

        /** Parses an access grant from its JSON text. */
        public fun parse(json: String): AccessGrant = parse(AccessDocument.text(json, ResourceType.ACCESS_GRANT))
    }
}
