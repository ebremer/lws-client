// SPDX-License-Identifier: MIT
import Foundation

/// An ODRL constraint limiting a permission (`leftOperand operator rightOperand`), or a refinement of an asset
/// collection, which has the same shape. All constraints of a permission, and all refinements of a collection, must
/// hold.
///
/// A `rightOperand` that is a URI is a node object `{"id": …}`, a plain string an `xsd:string`, and any other value a
/// value object `{"@value": …, "type": …}` (LWS ODRL Access Profile since 15 December 2026). It is kept as received.
public struct Constraint: Sendable, Hashable {
    /// The left operand: `client`, `purpose`, `dateTime` (constraints); `format`, `type` (refinements); …
    public let leftOperand: String
    /// The operator: `eq`, `isAnyOf`, `gteq`, `lteq`, …
    public let `operator`: String
    /// The comparison value.
    public let rightOperand: JSONValue

    public init(leftOperand: String, operator: String, rightOperand: JSONValue) {
        self.leftOperand = leftOperand
        self.operator = `operator`
        self.rightOperand = rightOperand
    }

    /// A URI as a right operand: the node object `{"id": uri}`.
    static func node(_ uri: URL) -> JSONValue {
        .object(["id": .string(uri.absoluteString)])
    }

    /// An instant as a right operand: the value object `{"@value": …, "type": "xsd:dateTime"}`.
    static func dateTime(_ instant: Date) -> JSONValue {
        .object(["@value": .string(Dates.formatRFC3339(instant)), "type": .string(Vocabulary.xsdDateTime)])
    }

    /// `purpose eq {"id": purpose}`: the intended use of the access.
    public static func purpose(_ purpose: URL) -> Constraint {
        Constraint(leftOperand: ConstraintOperand.purpose, operator: ConstraintOperator.eq, rightOperand: node(purpose))
    }

    /// `purpose isAnyOf [{"id": purpose}, …]`.
    public static func purposeAnyOf(_ purposes: [URL]) -> Constraint {
        Constraint(leftOperand: ConstraintOperand.purpose, operator: ConstraintOperator.isAnyOf, rightOperand: .array(purposes.map(node)))
    }

    /// `client eq "<client>"`: restricts access to one client application, by the client identifier in the agent's
    /// credential.
    public static func client(_ clientID: URL) -> Constraint {
        Constraint(leftOperand: ConstraintOperand.client, operator: ConstraintOperator.eq, rightOperand: .string(clientID.absoluteString))
    }

    /// A refinement of an asset collection: `format eq "<mediaType>"`.
    public static func format(_ mediaType: String) -> Constraint {
        Constraint(leftOperand: ConstraintOperand.format, operator: ConstraintOperator.eq, rightOperand: .string(mediaType))
    }

    /// A refinement of an asset collection: `format isAnyOf ["<mediaType>", …]`.
    public static func formatAnyOf(_ mediaTypes: [String]) -> Constraint {
        Constraint(leftOperand: ConstraintOperand.format, operator: ConstraintOperator.isAnyOf, rightOperand: LWSJSON.strings(mediaTypes))
    }

    /// A refinement of an asset collection: `type eq {"id": type}`, matching a member's `rel="type"` links.
    public static func type(_ type: URL) -> Constraint {
        Constraint(leftOperand: ConstraintOperand.type, operator: ConstraintOperator.eq, rightOperand: node(type))
    }

    /// A refinement of an asset collection: `type isAnyOf [{"id": type}, …]`.
    public static func typeAnyOf(_ types: [URL]) -> Constraint {
        Constraint(leftOperand: ConstraintOperand.type, operator: ConstraintOperator.isAnyOf, rightOperand: .array(types.map(node)))
    }

    /// `dateTime gteq {"@value": instant, "type": "xsd:dateTime"}`: access starts at `instant`.
    public static func notBefore(_ instant: Date) -> Constraint {
        Constraint(leftOperand: ConstraintOperand.dateTime, operator: ConstraintOperator.gteq, rightOperand: dateTime(instant))
    }

    /// `dateTime lteq {"@value": instant, "type": "xsd:dateTime"}`: access ends at `instant`.
    public static func notAfter(_ instant: Date) -> Constraint {
        Constraint(leftOperand: ConstraintOperand.dateTime, operator: ConstraintOperator.lteq, rightOperand: dateTime(instant))
    }

    var json: JSONObject {
        ["leftOperand": .string(leftOperand), "operator": .string(`operator`), "rightOperand": rightOperand]
    }

    static func parse(_ value: JSONValue) throws -> Constraint {
        guard let left = value["leftOperand"]?.stringValue, let op = value["operator"]?.stringValue, let right = value["rightOperand"] else {
            throw LWSError.protocolError("Incomplete constraint")
        }
        return Constraint(leftOperand: left, operator: op, rightOperand: right)
    }
}

/// What a permission applies to: one Storage Resource (``resource``), or the asset collection of a container
/// (``source``): the container and everything in it, directly or not, that satisfies every refinement. A container as
/// a single resource does not cover its members.
public struct AccessTarget: Sendable, Hashable {
    /// The Storage Resource, when the target is a single one.
    public let resource: URL?
    /// The container, when the target is its asset collection.
    public let source: URL?
    /// The refinements of an asset collection (all must hold), each shaped like a ``Constraint``.
    public let refinements: [Constraint]

    private init(resource: URL?, source: URL?, refinements: [Constraint]) {
        self.resource = resource
        self.source = source
        self.refinements = refinements
    }

    /// Whether the target is an asset collection.
    public var isCollection: Bool { source != nil }

    /// A single Storage Resource.
    public static func resource(_ resource: URL) -> AccessTarget {
        AccessTarget(resource: resource, source: nil, refinements: [])
    }

    /// The asset collection of a container, narrowed by refinements (``Constraint/format(_:)``,
    /// ``Constraint/typeAnyOf(_:)``, …).
    public static func collection(_ container: URL, refinements: [Constraint] = []) -> AccessTarget {
        AccessTarget(resource: nil, source: container, refinements: refinements)
    }

    var json: JSONValue {
        if let source {
            var o: JSONObject = ["type": .string(ResourceType.assetCollection), "source": .string(source.absoluteString)]
            if !refinements.isEmpty { o["refinement"] = .array(refinements.map { .object($0.json) }) }
            return .object(o)
        }
        return .string(resource?.absoluteString ?? "")
    }

    /// A target as received: a URI string, or an object typed `AssetCollection` with a `source`; nil for anything else.
    static func parse(_ value: JSONValue) -> AccessTarget? {
        switch value {
        case .string(let s):
            return URLs.resolve(s, against: nil).map { AccessTarget.resource($0) }
        case .object(let o):
            let types = o.strings("type")
            let odrl = "http://www.w3.org/ns/odrl/2/"
            guard types.contains(where: { $0 == ResourceType.assetCollection || $0 == odrl + ResourceType.assetCollection
                    || $0 == "odrl:" + ResourceType.assetCollection }),
                  let source = o.url("source", base: nil)
            else { return nil }
            let refinements = (o["refinement"]?.arrayValue ?? []).compactMap { try? Constraint.parse($0) }
            return .collection(source, refinements: refinements)
        default:
            return nil
        }
    }
}

/// An ODRL permission of the LWS ODRL Access Profile: who (``assignee``) may do what (``actions``) to which resources
/// (``targets``) under which ``constraints``, granted by ``assigner``.
public struct Permission: Sendable, Hashable {
    /// The actions: `read`, `modify`, `create`, `delete`.
    public let actions: [String]
    /// The agent requesting or receiving access (a URL or a DID; ``Vocabulary/publicAgent`` for every agent).
    public let assignee: String
    /// The party granting access (REQUIRED in a grant, optional in a request).
    public let assigner: String?
    /// The targets (one or more).
    public let targets: [AccessTarget]
    /// The constraints (all must hold).
    public let constraints: [Constraint]

    /// Creates a permission.
    /// - Throws: ``LWSError/invalidArgument(_:)`` without actions or targets, or when the assignee or assigner is not
    ///   an absolute IRI.
    public init(actions: [String], assignee: String, assigner: String? = nil, targets: [AccessTarget], constraints: [Constraint] = []) throws {
        guard !actions.isEmpty else { throw LWSError.invalidArgument("A permission needs at least one action") }
        guard URLs.hasScheme(assignee) else { throw LWSError.invalidArgument("The assignee must be an absolute IRI: \(assignee)") }
        if let assigner, !URLs.hasScheme(assigner) { throw LWSError.invalidArgument("The assigner must be an absolute IRI: \(assigner)") }
        guard !targets.isEmpty else { throw LWSError.invalidArgument("A permission needs at least one target") }
        self.init(checked: actions, assignee, assigner, targets, constraints)
    }

    /// As received from a server (an empty target list kept, for policies of the earlier shape without one).
    private init(checked actions: [String], _ assignee: String, _ assigner: String?, _ targets: [AccessTarget], _ constraints: [Constraint]) {
        self.actions = actions
        self.assignee = assignee
        self.assigner = assigner
        self.targets = targets
        self.constraints = constraints
    }

    /// The same permission, granted by `assigner`.
    public func assigned(by assigner: String) throws -> Permission {
        guard URLs.hasScheme(assigner) else { throw LWSError.invalidArgument("The assigner must be an absolute IRI: \(assigner)") }
        return Permission(checked: actions, assignee, assigner, targets, constraints)
    }

    var json: JSONObject {
        var o: JSONObject = ["action": LWSJSON.strings(actions)]
        if let assigner { o["assigner"] = .string(assigner) }
        o["assignee"] = .string(assignee)
        o["target"] = targets.count == 1 ? targets[0].json : .array(targets.map(\.json))
        if !constraints.isEmpty { o["constraint"] = .array(constraints.map { .object($0.json) }) }
        return o
    }

    static func parse(_ value: JSONValue) throws -> Permission {
        let o = try LWSJSON.object(value, "Permission")
        guard let assignee = o.string("assignee") else { throw LWSError.protocolError("The permission has no assignee") }
        let actions = o.strings("action")
        guard !actions.isEmpty else { throw LWSError.protocolError("The permission has no action") }
        let targets: [AccessTarget]
        switch o["target"] {
        case .array(let a)?: targets = a.compactMap(AccessTarget.parse)
        case let v?: targets = AccessTarget.parse(v).map { [$0] } ?? []
        case nil: targets = []
        }
        let constraints = try (o["constraint"]?.arrayValue ?? []).map(Constraint.parse)
        return Permission(checked: actions, assignee, o.string("assigner"), targets, constraints)
    }

    /// A policy of the drafts before 15 December 2026, which had its own action, assignee, target and constraint: one
    /// permission, whose targets are the URIs of its `target.value`, read as single resources.
    static func parseEarlier(_ o: JSONObject) throws -> Permission {
        guard let assignee = o.string("assignee") else { throw LWSError.protocolError("The access policy has no assignee") }
        let actions = o.strings("action")
        guard !actions.isEmpty else { throw LWSError.protocolError("The access policy has no action") }
        let values = o["target"]?.objectValue?.strings("value") ?? []
        let targets = values.compactMap { value in URLs.resolve(value, against: nil).map { AccessTarget.resource($0) } }
        let constraints = try (o["constraint"]?.arrayValue ?? []).map(Constraint.parse)
        return Permission(checked: actions, assignee, nil, targets, constraints)
    }
}

/// An access policy of the LWS ODRL Access Profile (an ODRL profile since 15 December 2026): an ODRL `Request` in an
/// access request, an `Agreement` in an access grant, made of ``permissions``.
public struct AccessPolicy: Sendable, Hashable {
    /// The policy types as given or received; empty, or ``ResourceType/accessPolicy`` alone, for one written as a
    /// `Request` or `Agreement`.
    public let types: [String]
    /// The policy's identifier, if any.
    public let uid: String?
    /// The ODRL profile; ``Vocabulary/odrlProfile`` when written without one (absent in a policy of the earlier shape).
    public let profile: String?
    /// The permissions (one or more).
    public let permissions: [Permission]

    /// Creates a policy; it is written as a `Request` in an access request and an `Agreement` in an access grant, with
    /// the profile ``Vocabulary/odrlProfile``.
    /// - Throws: ``LWSError/invalidArgument(_:)`` without permissions.
    public init(permissions: [Permission], uid: String? = nil, profile: String? = nil, types: [String] = []) throws {
        guard !permissions.isEmpty else { throw LWSError.invalidArgument("An access policy needs at least one permission") }
        self.init(checked: types, uid, profile, permissions)
    }

    private init(checked types: [String], _ uid: String?, _ profile: String?, _ permissions: [Permission]) {
        self.types = types
        self.uid = uid
        self.profile = profile
        self.permissions = permissions
    }

    /// The same policy with every permission granted by `assigner` (a grant's permissions need one).
    public func assigned(by assigner: String) throws -> AccessPolicy {
        AccessPolicy(checked: types, uid, profile, try permissions.map { try $0.assigned(by: assigner) })
    }

    /// The JSON object, in a grant (`Agreement`) or a request (`Request`). A policy read in the earlier shape is written
    /// in the new one: its `AccessPolicy` type gives way to the ODRL type, and it gets the profile.
    func json(grant: Bool) -> JSONObject {
        let policyType = grant ? ResourceType.agreement : ResourceType.odrlRequest
        var types = self.types.filter { !Vocabulary.typeMatches($0, ResourceType.accessPolicy) }
        if !types.contains(policyType) { types.insert(policyType, at: 0) }
        var o: JSONObject = ["type": LWSJSON.strings(types)]
        if let uid { o["uid"] = .string(uid) }
        o["profile"] = .string(profile ?? Vocabulary.odrlProfile)
        o["permission"] = .array(permissions.map { .object($0.json) })
        return o
    }

    static func parse(_ value: JSONValue) throws -> AccessPolicy {
        let o = try LWSJSON.object(value, "Access policy")
        let permissions: [Permission]
        switch o["permission"] {
        case .array(let a)?: permissions = try a.map(Permission.parse)
        case .object(let p)?: permissions = [try Permission.parse(.object(p))]
        default:
            // The drafts before 15 December 2026.
            return AccessPolicy(checked: o.strings("type"), nil, nil, [try Permission.parseEarlier(o)])
        }
        return AccessPolicy(checked: o.strings("type"), o.string("uid"), o.string("profile"), permissions)
    }
}

/// The shared structure of ``AccessRequest`` and ``AccessGrant``.
public protocol AccessDocument: Sendable {
    /// The document's URL, when it has one (as read from a service).
    var id: URL? { get }
    /// The document types (they include `AccessRequest` or `AccessGrant`).
    var types: [String] { get }
    /// The storage the document is scoped to.
    var storage: URL { get }
    /// Where notifications about the document are delivered.
    var inbox: URL? { get }
    /// The requested or granted access.
    var access: [AccessPolicy] { get }
    /// The JSON document when it was parsed from a server, else nil.
    var raw: JSONObject? { get }
}

extension AccessDocument {
    /// The serialization in JSON-LD in the LWS profile (``MediaType/lwsJSONLD``), with the contexts of LWS and of the
    /// LWS ODRL Access Profile.
    public var json: JSONObject {
        var o: JSONObject = ["@context": .array([.string(Vocabulary.context), .string(Vocabulary.odrlContext)])]
        if let id { o["id"] = .string(id.absoluteString) }
        o["type"] = LWSJSON.strings(types)
        if let inbox { o["inbox"] = .string(inbox.absoluteString) }
        o["storage"] = .string(storage.absoluteString)
        let grant = Vocabulary.hasType(types, ResourceType.accessGrant)
        o["access"] = .array(access.map { .object($0.json(grant: grant)) })
        return o
    }
}

struct AccessParts {
    let id: URL?
    let types: [String]
    let storage: URL
    let inbox: URL?
    let access: [AccessPolicy]
    let raw: JSONObject

    static func parse(_ json: JSONValue, _ requiredType: String) throws -> AccessParts {
        let o = try LWSJSON.object(json, requiredType)
        let types = o.strings("type")
        guard Vocabulary.hasType(types, requiredType) else {
            throw LWSError.protocolError("Document type [\(types.joined(separator: ", "))] does not include \(requiredType)")
        }
        guard let storageText = o.string("storage") else { throw LWSError.protocolError("The \(requiredType) has no storage") }
        guard let storage = URLs.resolve(storageText, against: nil) else {
            throw LWSError.protocolError("The \(requiredType) storage is not an absolute URL")
        }
        var inbox: URL?
        if let i = o.string("inbox") {
            guard let u = URLs.resolve(i, against: nil) else { throw LWSError.protocolError("The \(requiredType) inbox is not an absolute URL") }
            inbox = u
        }
        var policies: [AccessPolicy] = []
        switch o["access"] {
        case .array(let a)?: policies = try a.map(AccessPolicy.parse)
        case .object(let p)?: policies = [try AccessPolicy.parse(.object(p))]
        default: break
        }
        guard !policies.isEmpty else { throw LWSError.protocolError("The \(requiredType) has no access") }
        return AccessParts(id: o.url("id", base: nil), types: types, storage: storage, inbox: inbox, access: policies, raw: o)
    }
}

/// A request by an agent for access to resources of a storage.
///
/// ```swift
/// let request = try AccessRequest(storage: storage.id, access: [AccessPolicy(permissions: [
///     Permission(actions: [AccessAction.read], assignee: agent, targets: [.collection(projects)],
///                constraints: [.purpose(URL(string: "https://purpose.example/collaboration")!)]),
/// ])], inbox: URL(string: "https://id.example/agent/inbox/"))
/// ```
public struct AccessRequest: AccessDocument, Hashable {
    public let id: URL?
    public let types: [String]
    public let storage: URL
    public let inbox: URL?
    public let access: [AccessPolicy]
    public let raw: JSONObject?

    /// Creates an access request; its policies are written as ODRL `Request`s.
    /// - Throws: ``LWSError/invalidArgument(_:)`` without access policies.
    public init(storage: URL, access: [AccessPolicy], inbox: URL? = nil) throws {
        guard !access.isEmpty else { throw LWSError.invalidArgument("At least one access policy is required") }
        self.init(id: nil, types: [ResourceType.accessRequest], storage: storage, inbox: inbox, access: access, raw: nil)
    }

    private init(id: URL?, types: [String], storage: URL, inbox: URL?, access: [AccessPolicy], raw: JSONObject?) {
        self.id = id
        self.types = types
        self.storage = storage
        self.inbox = inbox
        self.access = access
        self.raw = raw
    }

    /// Parses an access request document, its policies of the earlier shape included.
    /// - Throws: ``LWSError/protocolError(_:)`` when it is not a valid access request.
    public static func parse(_ json: JSONValue) throws -> AccessRequest {
        let p = try AccessParts.parse(json, ResourceType.accessRequest)
        return AccessRequest(id: p.id, types: p.types, storage: p.storage, inbox: p.inbox, access: p.access, raw: p.raw)
    }
}

/// A record, created by a storage controller, of access granted to an agent. Creating or revoking (deleting) a
/// grant makes the server adjust its access policies. Its policies are ODRL `Agreement`s, and every permission names
/// its assigner.
public struct AccessGrant: AccessDocument, Hashable {
    public let id: URL?
    public let types: [String]
    public let storage: URL
    public let inbox: URL?
    public let access: [AccessPolicy]
    public let raw: JSONObject?

    /// Creates an access grant.
    /// - Throws: ``LWSError/invalidArgument(_:)`` without access policies, or when a permission has no assigner.
    public init(storage: URL, access: [AccessPolicy], inbox: URL? = nil) throws {
        guard !access.isEmpty else { throw LWSError.invalidArgument("At least one access policy is required") }
        guard access.allSatisfy({ $0.permissions.allSatisfy { $0.assigner != nil } }) else {
            throw LWSError.invalidArgument("Every permission of an access grant needs an assigner")
        }
        self.init(id: nil, types: [ResourceType.accessGrant], storage: storage, inbox: inbox, access: access, raw: nil)
    }

    private init(id: URL?, types: [String], storage: URL, inbox: URL?, access: [AccessPolicy], raw: JSONObject?) {
        self.id = id
        self.types = types
        self.storage = storage
        self.inbox = inbox
        self.access = access
        self.raw = raw
    }

    /// A grant mirroring an access request (the same storage, inbox and permissions), granted by `assigner`.
    /// - Throws: ``LWSError/invalidArgument(_:)`` when `assigner` is not an absolute IRI.
    public static func approving(_ request: AccessRequest, assigner: String) throws -> AccessGrant {
        let access = try request.access.map { p in
            try AccessPolicy(permissions: p.permissions.map { try $0.assigned(by: assigner) }, profile: p.profile)
        }
        return try AccessGrant(storage: request.storage, access: access, inbox: request.inbox)
    }

    /// Parses an access grant document, its policies of the earlier shape included.
    /// - Throws: ``LWSError/protocolError(_:)`` when it is not a valid access grant.
    public static func parse(_ json: JSONValue) throws -> AccessGrant {
        let p = try AccessParts.parse(json, ResourceType.accessGrant)
        return AccessGrant(id: p.id, types: p.types, storage: p.storage, inbox: p.inbox, access: p.access, raw: p.raw)
    }
}
