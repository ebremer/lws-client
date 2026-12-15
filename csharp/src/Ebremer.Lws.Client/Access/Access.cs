// SPDX-License-Identifier: MIT
using System.Text.Json;
using System.Text.Json.Nodes;
using Ebremer.Lws.Internal;

namespace Ebremer.Lws.Access;

/// <summary>
/// An ODRL constraint qualifying a permission (<c>leftOperand operator rightOperand</c>), or a refinement of an asset
/// collection, which has the same shape. All constraints of a permission must hold. A <c>rightOperand</c> that is a URI
/// is a node object <c>{"id": …}</c>, a plain string an <c>xsd:string</c>, and other values value objects
/// <c>{"@value": …, "type": …}</c> (LWS ODRL Access Profile); it is kept as received.
/// </summary>
public sealed record Constraint
{
    /// <summary>Creates a constraint.</summary>
    /// <param name="leftOperand"><c>client</c>, <c>purpose</c>, <c>dateTime</c>, or for a refinement <c>format</c>, <c>type</c>.</param>
    /// <param name="operator"><c>eq</c>, <c>isAnyOf</c>, <c>gteq</c>, <c>lteq</c>, …</param>
    /// <param name="rightOperand">The comparison value, as JSON.</param>
    public Constraint(string leftOperand, string @operator, JsonElement rightOperand)
    {
        LeftOperand = leftOperand ?? throw new ArgumentNullException(nameof(leftOperand));
        Operator = @operator ?? throw new ArgumentNullException(nameof(@operator));
        RightOperand = rightOperand.Clone();
    }

    /// <summary>The left operand.</summary>
    public string LeftOperand { get; }

    /// <summary>The operator.</summary>
    public string Operator { get; }

    /// <summary>The right operand (raw JSON).</summary>
    public JsonElement RightOperand { get; }

    /// <summary>A constraint with any JSON right operand.</summary>
    /// <param name="leftOperand">The left operand.</param>
    /// <param name="operator">The operator.</param>
    /// <param name="rightOperand">The right operand.</param>
    /// <returns>The constraint.</returns>
    public static Constraint Of(string leftOperand, string @operator, JsonNode? rightOperand) =>
        new(leftOperand, @operator, LwsJson.ToElement(rightOperand));

    /// <summary><c>purpose eq {"id": purpose}</c>: the intended use of the access.</summary>
    /// <param name="purpose">The purpose IRI.</param>
    /// <returns>The constraint.</returns>
    public static Constraint Purpose(Uri purpose) => Of(Lws.Operands.Purpose, Lws.Operators.Eq, Node(purpose));

    /// <summary><c>purpose isAnyOf [{"id": purpose}, …]</c>.</summary>
    /// <param name="purposes">The purpose IRIs.</param>
    /// <returns>The constraint.</returns>
    public static Constraint PurposeAnyOf(IEnumerable<Uri> purposes) => Of(Lws.Operands.Purpose, Lws.Operators.IsAnyOf, Nodes(purposes));

    /// <summary><c>client eq "clientId"</c>: the client application, by the client identifier in the agent's credential.</summary>
    /// <param name="clientId">The client identifier.</param>
    /// <returns>The constraint.</returns>
    public static Constraint Client(Uri clientId) => Of(Lws.Operands.Client, Lws.Operators.Eq, Text(clientId));

    /// <summary>A refinement of an asset collection: <c>format eq "mediaType"</c>, the media type of a member.</summary>
    /// <param name="mediaType">The media type.</param>
    /// <returns>The refinement.</returns>
    public static Constraint Format(string mediaType) => Of(Lws.Operands.Format, Lws.Operators.Eq, mediaType);

    /// <summary>A refinement of an asset collection: <c>format isAnyOf ["mediaType", …]</c>.</summary>
    /// <param name="mediaTypes">The media types.</param>
    /// <returns>The refinement.</returns>
    public static Constraint FormatAnyOf(IEnumerable<string> mediaTypes) =>
        Of(Lws.Operands.Format, Lws.Operators.IsAnyOf, LwsJson.StringArray(mediaTypes ?? throw new ArgumentNullException(nameof(mediaTypes))));

    /// <summary>A refinement of an asset collection: <c>type eq {"id": type}</c>, a member's <c>rel="type"</c> links.</summary>
    /// <param name="type">The type IRI.</param>
    /// <returns>The refinement.</returns>
    public static Constraint Type(Uri type) => Of(Lws.Operands.Type, Lws.Operators.Eq, Node(type));

    /// <summary>A refinement of an asset collection: <c>type isAnyOf [{"id": type}, …]</c>.</summary>
    /// <param name="types">The type IRIs.</param>
    /// <returns>The refinement.</returns>
    public static Constraint TypeAnyOf(IEnumerable<Uri> types) => Of(Lws.Operands.Type, Lws.Operators.IsAnyOf, Nodes(types));

    /// <summary><c>dateTime gteq {"@value": instant, "type": "xsd:dateTime"}</c>: access starts at <paramref name="instant"/>.</summary>
    /// <param name="instant">The start.</param>
    /// <returns>The constraint.</returns>
    public static Constraint NotBefore(DateTimeOffset instant) => Of(Lws.Operands.DateTime, Lws.Operators.GtEq, DateTimeValue(instant));

    /// <summary><c>dateTime lteq {"@value": instant, "type": "xsd:dateTime"}</c>: access ends at <paramref name="instant"/>.</summary>
    /// <param name="instant">The end.</param>
    /// <returns>The constraint.</returns>
    public static Constraint NotAfter(DateTimeOffset instant) => Of(Lws.Operands.DateTime, Lws.Operators.LtEq, DateTimeValue(instant));

    private static string Text(Uri u) => Uris.ToText(u ?? throw new ArgumentNullException(nameof(u)));

    private static JsonObject Node(Uri u) => new() { ["id"] = Text(u) };

    private static JsonArray Nodes(IEnumerable<Uri> uris)
    {
        var a = new JsonArray();
        foreach (Uri u in uris ?? throw new ArgumentNullException(nameof(uris))) a.Add(Node(u));
        return a;
    }

    private static JsonObject DateTimeValue(DateTimeOffset instant) =>
        new() { ["@value"] = LwsJson.FormatDateTime(instant), ["type"] = Lws.XsdDateTime };

    internal JsonObject ToJson() => new()
    {
        ["leftOperand"] = LeftOperand,
        ["operator"] = Operator,
        ["rightOperand"] = LwsJson.ToNode(RightOperand),
    };

    internal static Constraint Parse(JsonElement n)
    {
        string? left = LwsJson.GetString(n, "leftOperand");
        string? op = LwsJson.GetString(n, "operator");
        JsonElement? right = LwsJson.Get(n, "rightOperand");
        if (left is null || op is null || right is null) throw new ProtocolException("Incomplete constraint");
        return new Constraint(left, op, right.Value);
    }

    internal static List<Constraint> ParseAll(JsonElement? value)
    {
        var list = new List<Constraint>();
        if (value is { ValueKind: JsonValueKind.Array } a)
        {
            foreach (JsonElement c in a.EnumerateArray()) list.Add(Parse(c));
        }
        return list;
    }

    internal static JsonArray ToJsonArray(IEnumerable<Constraint> list)
    {
        var a = new JsonArray();
        foreach (Constraint c in list) a.Add(c.ToJson());
        return a;
    }
}

/// <summary>
/// What a permission applies to: one Storage Resource (<see cref="Resource"/>; a container as a single resource does not
/// cover its members), or the asset collection of a container (<see cref="Source"/>): the container and everything in it
/// that satisfies every refinement.
/// </summary>
public sealed record AccessTarget
{
    private AccessTarget(Uri? resource, Uri? source, IEnumerable<Constraint>? refinements)
    {
        Resource = resource;
        Source = source;
        Refinements = (refinements ?? []).ToList().AsReadOnly();
    }

    /// <summary>The single Storage Resource, or null for an asset collection.</summary>
    public Uri? Resource { get; }

    /// <summary>The container of an asset collection, or null for a single resource.</summary>
    public Uri? Source { get; }

    /// <summary>The refinements of an asset collection (all must hold for a member).</summary>
    public IReadOnlyList<Constraint> Refinements { get; }

    /// <summary>Whether the target is an asset collection.</summary>
    public bool IsCollection => Source is not null;

    /// <summary>A single Storage Resource.</summary>
    /// <param name="resource">The resource.</param>
    /// <returns>The target.</returns>
    public static AccessTarget SingleResource(Uri resource) => new(Absolute(resource, nameof(resource)), null, null);

    /// <summary>The asset collection of a container, narrowed by refinements.</summary>
    /// <param name="container">The container.</param>
    /// <param name="refinements">The refinements (<see cref="Constraint.Format"/>, <see cref="Constraint.Type"/>, …).</param>
    /// <returns>The target.</returns>
    public static AccessTarget Collection(Uri container, params IEnumerable<Constraint> refinements) =>
        new(null, Absolute(container, nameof(container)), refinements);

    private static Uri Absolute(Uri? uri, string paramName)
    {
        ArgumentNullException.ThrowIfNull(uri, paramName);
        return uri.IsAbsoluteUri ? uri : throw new ArgumentException($"Not an absolute URI: {uri.OriginalString}", paramName);
    }

    internal JsonNode ToJson()
    {
        if (Source is null) return JsonValue.Create(Uris.ToText(Resource!))!;
        var o = new JsonObject { ["type"] = Lws.Types.AssetCollection, ["source"] = Uris.ToText(Source) };
        if (Refinements.Count > 0) o["refinement"] = Constraint.ToJsonArray(Refinements);
        return o;
    }

    /// <summary>A target from JSON: a URI string, or an asset collection object; anything else is skipped (null).</summary>
    internal static AccessTarget? Parse(JsonElement n)
    {
        if (n.ValueKind == JsonValueKind.String)
        {
            return Uris.Resolve(null, n.GetString()!) is { } u ? new AccessTarget(u, null, null) : null;
        }
        if (n.ValueKind != JsonValueKind.Object) return null;
        if (!LwsJson.StringOrArray(LwsJson.Get(n, "type")).Any(IsAssetCollection)) return null;
        if (LwsJson.GetString(n, "source") is not { } source || Uris.Resolve(null, source) is not { } container) return null;
        return new AccessTarget(null, container, Constraint.ParseAll(LwsJson.Get(n, "refinement")));
    }

    private static bool IsAssetCollection(string t) =>
        t is Lws.Types.AssetCollection or "odrl:" + Lws.Types.AssetCollection or "http://www.w3.org/ns/odrl/2/" + Lws.Types.AssetCollection;
}

/// <summary>
/// An ODRL permission: what may be done (<see cref="Actions"/>), by whom (<see cref="Assignee"/>), granted by whom
/// (<see cref="Assigner"/>), to what (<see cref="Targets"/>), under which <see cref="Constraints"/>.
/// </summary>
public sealed record Permission
{
    /// <summary>Creates a permission.</summary>
    /// <param name="actions"><c>read</c>, <c>modify</c>, <c>create</c>, <c>delete</c> (at least one).</param>
    /// <param name="assignee">The agent requesting or receiving access (<see cref="Lws.PublicAgent"/> for public access).</param>
    /// <param name="targets">The targets (at least one).</param>
    /// <param name="constraints">The constraints (all must hold).</param>
    /// <param name="assigner">The party granting access (REQUIRED in a grant).</param>
    public Permission(IEnumerable<string> actions, string assignee, IEnumerable<AccessTarget> targets, IEnumerable<Constraint>? constraints = null,
        string? assigner = null)
        : this(actions, assignee, targets, constraints, assigner, requireTargets: true)
    {
    }

    private Permission(IEnumerable<string> actions, string assignee, IEnumerable<AccessTarget> targets, IEnumerable<Constraint>? constraints,
        string? assigner, bool requireTargets)
    {
        Actions = (actions ?? throw new ArgumentNullException(nameof(actions))).ToList().AsReadOnly();
        if (Actions.Count == 0) throw new ArgumentException("A permission needs at least one action", nameof(actions));
        Assignee = assignee ?? throw new ArgumentNullException(nameof(assignee));
        if (!Uris.HasScheme(assignee)) throw new ArgumentException($"The assignee must be an absolute IRI: {assignee}", nameof(assignee));
        if (assigner is not null && !Uris.HasScheme(assigner)) throw new ArgumentException($"The assigner must be an absolute IRI: {assigner}", nameof(assigner));
        Assigner = assigner;
        Targets = (targets ?? throw new ArgumentNullException(nameof(targets))).ToList().AsReadOnly();
        if (requireTargets && Targets.Count == 0) throw new ArgumentException("A permission needs at least one target", nameof(targets));
        Constraints = (constraints ?? []).ToList().AsReadOnly();
    }

    /// <summary>The actions.</summary>
    public IReadOnlyList<string> Actions { get; }

    /// <summary>The agent the permission is for (a URL or a DID).</summary>
    public string Assignee { get; }

    /// <summary>The party granting access, or null (REQUIRED in a grant).</summary>
    public string? Assigner { get; }

    /// <summary>The targets.</summary>
    public IReadOnlyList<AccessTarget> Targets { get; }

    /// <summary>The constraints.</summary>
    public IReadOnlyList<Constraint> Constraints { get; }

    /// <summary>This permission with <paramref name="assigner"/> as its assigner.</summary>
    /// <param name="assigner">The party granting access.</param>
    /// <returns>The permission.</returns>
    public Permission WithAssigner(string assigner) =>
        new(Actions, Assignee, Targets, Constraints, assigner ?? throw new ArgumentNullException(nameof(assigner)), requireTargets: false);

    internal JsonObject ToJson(bool grant)
    {
        if (grant && Assigner is null) throw new InvalidOperationException("A permission of an access grant needs an assigner");
        var o = new JsonObject { ["action"] = LwsJson.StringArray(Actions) };
        if (Assigner is not null) o["assigner"] = Assigner;
        o["assignee"] = Assignee;
        if (Targets.Count == 1)
        {
            o["target"] = Targets[0].ToJson();
        }
        else
        {
            var a = new JsonArray();
            foreach (AccessTarget t in Targets) a.Add(t.ToJson());
            o["target"] = a;
        }
        if (Constraints.Count > 0) o["constraint"] = Constraint.ToJsonArray(Constraints);
        return o;
    }

    internal static Permission Parse(JsonElement n)
    {
        LwsJson.RequireObject(n, "Permission");
        string assignee = LwsJson.GetString(n, "assignee") ?? throw new ProtocolException("The permission has no assignee");
        var targets = new List<AccessTarget>();
        switch (LwsJson.Get(n, "target"))
        {
            case { ValueKind: JsonValueKind.Array } a:
                foreach (JsonElement t in a.EnumerateArray())
                {
                    if (AccessTarget.Parse(t) is { } each) targets.Add(each);
                }
                break;
            case { } single when AccessTarget.Parse(single) is { } one:
                targets.Add(one);
                break;
        }
        return AccessPolicy.Wrap(() => new Permission(LwsJson.StringOrArray(LwsJson.Get(n, "action")), assignee, targets,
            Constraint.ParseAll(LwsJson.Get(n, "constraint")), LwsJson.GetString(n, "assigner"), requireTargets: false));
    }

    /// <summary>A policy of the drafts before 15 December 2026, as one permission whose targets are its <c>target.value</c> URIs.</summary>
    internal static Permission ParseEarlier(JsonElement n)
    {
        string assignee = LwsJson.GetString(n, "assignee") ?? throw new ProtocolException("The access policy has no assignee");
        var targets = new List<AccessTarget>();
        if (LwsJson.Get(n, "target") is { ValueKind: JsonValueKind.Object } t)
        {
            foreach (string value in LwsJson.StringOrArray(LwsJson.Get(t, "value")))
            {
                if (Uris.Resolve(null, value) is { } u) targets.Add(AccessTarget.SingleResource(u));
            }
        }
        return AccessPolicy.Wrap(() => new Permission(LwsJson.StringOrArray(LwsJson.Get(n, "action")), assignee, targets,
            Constraint.ParseAll(LwsJson.Get(n, "constraint")), null, requireTargets: false));
    }
}

/// <summary>
/// An access policy of the LWS ODRL Access Profile: an ODRL <c>Request</c> (in an access request) or <c>Agreement</c>
/// (in an access grant) made of <see cref="Permissions"/>.
/// </summary>
public sealed record AccessPolicy
{
    /// <summary>Creates a policy. Written in a request it is a <c>Request</c>, in a grant an <c>Agreement</c>.</summary>
    /// <param name="permissions">The permissions (at least one).</param>
    /// <param name="uid">The policy's identifier.</param>
    /// <param name="types">Extra policy types.</param>
    /// <param name="profile">The ODRL profile (<see cref="Lws.OdrlProfile"/> when null).</param>
    public AccessPolicy(IEnumerable<Permission> permissions, string? uid = null, IEnumerable<string>? types = null, string? profile = null)
        : this(permissions, uid, types, profile, requirePermissions: true)
    {
    }

    private AccessPolicy(IEnumerable<Permission> permissions, string? uid, IEnumerable<string>? types, string? profile, bool requirePermissions)
    {
        Permissions = (permissions ?? throw new ArgumentNullException(nameof(permissions))).ToList().AsReadOnly();
        if (requirePermissions && Permissions.Count == 0) throw new ArgumentException("An access policy needs at least one permission", nameof(permissions));
        Uid = uid;
        Types = (types ?? []).ToList().AsReadOnly();
        Profile = profile;
    }

    /// <summary>The policy types as received (<c>Request</c>, <c>Agreement</c>, or <c>AccessPolicy</c> in the earlier drafts).</summary>
    public IReadOnlyList<string> Types { get; }

    /// <summary>The policy's identifier, or null.</summary>
    public string? Uid { get; }

    /// <summary>The ODRL profile, or null (a policy of the earlier drafts has none).</summary>
    public string? Profile { get; }

    /// <summary>The permissions.</summary>
    public IReadOnlyList<Permission> Permissions { get; }

    internal JsonObject ToJson(bool grant)
    {
        if (Permissions.Count == 0) throw new InvalidOperationException("An access policy needs at least one permission");
        // A policy read in the earlier shape is written in the new one: its AccessPolicy type gives way to the ODRL type.
        string policyType = grant ? Lws.Types.Agreement : Lws.Types.Request;
        var types = Types.Where(t => !Lws.HasType([t], Lws.Types.AccessPolicy)).ToList();
        if (!types.Contains(policyType)) types.Insert(0, policyType);
        var o = new JsonObject { ["type"] = LwsJson.StringArray(types) };
        if (Uid is not null) o["uid"] = Uid;
        o["profile"] = Profile ?? Lws.OdrlProfile;
        var a = new JsonArray();
        foreach (Permission p in Permissions) a.Add(p.ToJson(grant));
        o["permission"] = a;
        return o;
    }

    internal static AccessPolicy Parse(JsonElement n)
    {
        LwsJson.RequireObject(n, "Access policy");
        IReadOnlyList<string> types = LwsJson.StringOrArray(LwsJson.Get(n, "type"));
        if (LwsJson.Get(n, "permission") is { ValueKind: JsonValueKind.Array } permissions)
        {
            var list = new List<Permission>();
            foreach (JsonElement p in permissions.EnumerateArray()) list.Add(Permission.Parse(p));
            return new AccessPolicy(list, LwsJson.GetString(n, "uid"), types, LwsJson.GetString(n, "profile"), requirePermissions: false);
        }
        // The drafts before 15 December 2026: a policy with its own action, assignee, target and constraint.
        return new AccessPolicy([Permission.ParseEarlier(n)], null, types, null, requirePermissions: false);
    }

    internal static T Wrap<T>(Func<T> build)
    {
        try
        {
            return build();
        }
        catch (ArgumentException e)
        {
            throw new ProtocolException(e.Message, e);
        }
    }
}

/// <summary>Shared structure of <see cref="AccessRequest"/> and <see cref="AccessGrant"/>.</summary>
public abstract record AccessDocument
{
    private protected AccessDocument(IEnumerable<string> types, Uri storage, Uri? inbox, IEnumerable<AccessPolicy> access, Uri? id, JsonElement? raw)
    {
        Types = types.ToList().AsReadOnly();
        Storage = storage ?? throw new ArgumentNullException(nameof(storage));
        Inbox = inbox;
        Access = (access ?? throw new ArgumentNullException(nameof(access))).ToList().AsReadOnly();
        if (Access.Count == 0) throw new ArgumentException("At least one access policy is required", nameof(access));
        Id = id;
        Raw = raw?.Clone();
    }

    /// <summary>The document's URL, when it has one (as read from a service), else null.</summary>
    public Uri? Id { get; }

    /// <summary>The document types (they include <c>AccessRequest</c> or <c>AccessGrant</c>).</summary>
    public IReadOnlyList<string> Types { get; }

    /// <summary>The storage the document is scoped to.</summary>
    public Uri Storage { get; }

    /// <summary>Where notifications about the document are delivered.</summary>
    public Uri? Inbox { get; }

    /// <summary>The requested or granted access.</summary>
    public IReadOnlyList<AccessPolicy> Access { get; }

    /// <summary>The JSON document when it was parsed from a server, else null.</summary>
    public JsonElement? Raw { get; }

    private protected abstract bool IsGrant { get; }

    /// <summary>The serialization, JSON-LD in the LWS profile with the LWS ODRL Access Profile's context.</summary>
    /// <returns>The document.</returns>
    /// <exception cref="InvalidOperationException">A permission of a grant has no assigner.</exception>
    public JsonObject ToJson()
    {
        var o = new JsonObject { ["@context"] = new JsonArray(Lws.Context, Lws.OdrlContext) };
        if (Id is not null) o["id"] = Uris.ToText(Id);
        o["type"] = LwsJson.StringArray(Types);
        if (Inbox is not null) o["inbox"] = Uris.ToText(Inbox);
        o["storage"] = Uris.ToText(Storage);
        var a = new JsonArray();
        foreach (AccessPolicy p in Access) a.Add(p.ToJson(IsGrant));
        o["access"] = a;
        return o;
    }

    private protected static (IReadOnlyList<string> Types, Uri Storage, Uri? Inbox, List<AccessPolicy> Access, Uri? Id) ParseParts(JsonElement json, string requiredType)
    {
        LwsJson.RequireObject(json, requiredType);
        IReadOnlyList<string> types = LwsJson.StringOrArray(LwsJson.Get(json, "type"));
        if (!Lws.HasType(types, requiredType)) throw new ProtocolException($"Document type [{string.Join(", ", types)}] does not include {requiredType}");
        string storageText = LwsJson.GetString(json, "storage") ?? throw new ProtocolException($"The {requiredType} has no storage");
        Uri storage = Uris.Resolve(null, storageText) ?? throw new ProtocolException($"The {requiredType} storage is not an absolute URL");
        Uri? inbox = LwsJson.GetString(json, "inbox") is { } i
            ? Uris.Resolve(null, i) ?? throw new ProtocolException($"The {requiredType} inbox is not an absolute URL")
            : null;
        Uri? id = LwsJson.GetString(json, "id") is { } idText ? Uris.Resolve(null, idText) : null;
        var policies = new List<AccessPolicy>();
        switch (LwsJson.Get(json, "access"))
        {
            case { ValueKind: JsonValueKind.Array } a:
                foreach (JsonElement p in a.EnumerateArray()) policies.Add(AccessPolicy.Parse(p));
                break;
            case { ValueKind: JsonValueKind.Object } single:
                policies.Add(AccessPolicy.Parse(single));
                break;
        }
        if (policies.Count == 0) throw new ProtocolException($"The {requiredType} has no access");
        return (types, storage, inbox, policies, id);
    }
}

/// <summary>
/// A request by an agent for access to resources of a storage. Its policies are ODRL <c>Request</c>s.
/// <code>
/// var request = new AccessRequest(storage.Id,
///     [new AccessPolicy([new Permission([Lws.Actions.Read], agent, [AccessTarget.Collection(projects)],
///                                       [Constraint.Purpose(new Uri("https://purpose.example/collaboration"))])])],
///     inbox: new Uri("https://id.example/agent/inbox/"));
/// </code>
/// </summary>
public sealed record AccessRequest : AccessDocument
{
    /// <summary>Creates an access request.</summary>
    /// <param name="storage">The storage.</param>
    /// <param name="access">The requested access (at least one policy).</param>
    /// <param name="inbox">Where to notify the requester.</param>
    public AccessRequest(Uri storage, IEnumerable<AccessPolicy> access, Uri? inbox = null)
        : base([Lws.Types.AccessRequest], storage, inbox, access, null, null)
    {
    }

    private AccessRequest(IEnumerable<string> types, Uri storage, Uri? inbox, IEnumerable<AccessPolicy> access, Uri? id, JsonElement raw)
        : base(types, storage, inbox, access, id, raw)
    {
    }

    private protected override bool IsGrant => false;

    /// <summary>Parses an access request document (its policies in the shape of 15 December 2026, or the earlier one).</summary>
    /// <param name="json">The document.</param>
    /// <returns>The request.</returns>
    /// <exception cref="ProtocolException">It is not a valid access request.</exception>
    public static AccessRequest Parse(JsonElement json)
    {
        var p = ParseParts(json, Lws.Types.AccessRequest);
        return new AccessRequest(p.Types, p.Storage, p.Inbox, p.Access, p.Id, json);
    }
}

/// <summary>
/// A record, created by a storage controller, of access granted to an agent. Its policies are ODRL <c>Agreement</c>s,
/// every permission of which names its assigner. Creating or revoking (deleting) a grant makes the server adjust its
/// access policies.
/// </summary>
public sealed record AccessGrant : AccessDocument
{
    /// <summary>Creates an access grant.</summary>
    /// <param name="storage">The storage.</param>
    /// <param name="access">The granted access (at least one policy).</param>
    /// <param name="inbox">Where to notify about the grant.</param>
    /// <exception cref="ArgumentException">A permission has no assigner.</exception>
    public AccessGrant(Uri storage, IEnumerable<AccessPolicy> access, Uri? inbox = null)
        : base([Lws.Types.AccessGrant], storage, inbox, access, null, null)
    {
        if (Access.SelectMany(p => p.Permissions).Any(p => p.Assigner is null))
        {
            throw new ArgumentException("Every permission of an access grant needs an assigner", nameof(access));
        }
    }

    private AccessGrant(IEnumerable<string> types, Uri storage, Uri? inbox, IEnumerable<AccessPolicy> access, Uri? id, JsonElement raw)
        : base(types, storage, inbox, access, id, raw)
    {
    }

    private protected override bool IsGrant => true;

    /// <summary>A grant mirroring an access request (same storage, inbox and permissions), granted by <paramref name="assigner"/>.</summary>
    /// <param name="request">The request.</param>
    /// <param name="assigner">The party granting the access.</param>
    /// <returns>The grant.</returns>
    public static AccessGrant Approving(AccessRequest request, string assigner)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(assigner);
        var policies = request.Access.Select(p => new AccessPolicy(p.Permissions.Select(x => x.WithAssigner(assigner)), p.Uid, null, p.Profile));
        return new AccessGrant(request.Storage, policies, request.Inbox);
    }

    /// <summary>Parses an access grant document (its policies in the shape of 15 December 2026, or the earlier one).</summary>
    /// <param name="json">The document.</param>
    /// <returns>The grant.</returns>
    /// <exception cref="ProtocolException">It is not a valid access grant.</exception>
    public static AccessGrant Parse(JsonElement json)
    {
        var p = ParseParts(json, Lws.Types.AccessGrant);
        return new AccessGrant(p.Types, p.Storage, p.Inbox, p.Access, p.Id, json);
    }
}
