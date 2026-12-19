// SPDX-License-Identifier: MIT
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Ebremer.Lws.Access;
using Ebremer.Lws.Auth;
using Ebremer.Lws.Http;
using Ebremer.Lws.Internal;
using Ebremer.Lws.Notifications;
using Ebremer.Lws.Tests.Support;

namespace Ebremer.Lws.Tests;

/// <summary>The shared response fixtures (<c>conformance/fixtures/responses</c>) and the models they parse into.</summary>
public sealed class ModelFixtureTests
{
    private static HeaderMap HeadersOf(JsonElement headers) => HeaderMap.From(headers.EnumerateObject().SelectMany(p =>
        p.Value.ValueKind == JsonValueKind.Array
            ? p.Value.EnumerateArray().Select(v => new KeyValuePair<string, string>(p.Name, v.GetString()!))
            : [new KeyValuePair<string, string>(p.Name, p.Value.GetString()!)]));

    private static long? OptLong(JsonElement o, string name) =>
        o.TryGetProperty(name, out JsonElement v) && v.ValueKind != JsonValueKind.Null ? v.GetInt64() : null;

    [Fact]
    public void ContainerPageFixture()
    {
        JsonElement f = Fixtures.Load("responses/container-page.json");
        var metadata = new ResourceMetadata(new Uri(f.Str("url")), f.GetProperty("status").GetInt32(), HeadersOf(f.GetProperty("headers")));
        ContainerPage page = ContainerPage.Parse(f.GetProperty("body"), metadata);
        JsonElement e = f.GetProperty("expected");
        Assert.Equal(e.Str("id"), page.Id.AbsoluteUri);
        Assert.True(page.IsContainer);
        Assert.Equal(e.GetProperty("totalItems").GetInt64(), page.TotalItems);
        Assert.Equal(e.Str("etag"), page.ETag);
        Assert.Equal(e.Str("linkset"), page.Metadata.Linkset?.AbsoluteUri);
        Assert.Equal(e.Str("parent"), page.Metadata.Parent?.AbsoluteUri);
        Assert.Equal(e.Str("storage"), page.Metadata.Storage?.AbsoluteUri);
        Assert.Equal(e.Str("first"), page.First?.AbsoluteUri);
        Assert.Equal(e.Str("next"), page.Next?.AbsoluteUri);
        Assert.Null(page.Prev);
        Assert.Equal(e.Str("last"), page.Last?.AbsoluteUri);
        Assert.True(page.Metadata.IsContainer);
        var items = e.Arr("items").ToList();
        Assert.Equal(items.Count, page.Items.Count);
        for (int i = 0; i < items.Count; i++)
        {
            JsonElement x = items[i];
            ContainedResource item = page.Items[i];
            Assert.Equal(x.Str("id"), item.Id.AbsoluteUri);
            Assert.Equal(x.GetProperty("isContainer").GetBoolean(), item.IsContainer);
            Assert.Equal(x.GetProperty("isDataResource").GetBoolean(), item.IsDataResource);
            Assert.Equal(x.OptStr("format"), item.Format);
            Assert.Equal(OptLong(x, "size"), item.Size);
            Assert.Equal([.. x.Arr("representations").Select(r => (r.Str("format"), OptLong(r, "size")))],
                item.Representations.Select(r => (r.Format, r.Size)));
            Assert.Equal(x.Strings("types"), item.Types);
            if (x.OptStr("modified") is { } modified) Assert.Equal(DateTimeOffset.Parse(modified, System.Globalization.CultureInfo.InvariantCulture), item.Modified);
            else Assert.Null(item.Modified);
            if (x.OptStr("modifiedRaw") is { } raw) Assert.Equal(raw, item.ModifiedRaw);
            if (x.OptStr("hasType") is { } t) Assert.True(item.HasType(t));
            JsonElement properties = x.GetProperty("properties");
            Assert.Equal(properties.EnumerateObject().Select(p => p.Name), item.Properties.Keys);
            foreach (JsonProperty p in properties.EnumerateObject())
            {
                Assert.True(Fixtures.JsonEquals(p.Value, item.Properties[p.Name]), p.Name);
                Assert.True(Fixtures.JsonEquals(p.Value, item.Property(p.Name)!.Value), p.Name);
            }
            Assert.Null(item.Property("http://purl.org/dc/terms/description"));
        }
    }

    public static TheoryData<string> ResourceMetadataCases() =>
        [.. Fixtures.Load("responses/resource-metadata.json").Arr("cases").Select(c => c.Str("name"))];

    [Theory]
    [MemberData(nameof(ResourceMetadataCases))]
    public void ResourceMetadataFixture(string name)
    {
        JsonElement c = Fixtures.Load("responses/resource-metadata.json").Arr("cases").Single(x => x.Str("name") == name);
        var m = new ResourceMetadata(new Uri(c.Str("url")), c.GetProperty("status").GetInt32(), HeadersOf(c.GetProperty("headers")));
        JsonElement e = c.GetProperty("expected");
        Assert.Equal(e.OptStr("linkset"), m.Linkset?.AbsoluteUri);
        Assert.Equal(e.OptStr("describedBy"), m.DescribedBy?.AbsoluteUri);
        Assert.Equal(e.OptStr("parent"), m.Parent?.AbsoluteUri);
        Assert.Equal(e.OptStr("storage"), m.Storage?.AbsoluteUri);
        Assert.Equal(e.Strings("types"), m.Types);
        Assert.Equal(e.GetProperty("isContainer").GetBoolean(), m.IsContainer);
        Assert.Equal(e.GetProperty("isDataResource").GetBoolean(), m.IsDataResource);
        Assert.Equal(e.GetProperty("linkCount").GetInt32(), m.Links.Count);
        foreach (JsonProperty l in e.GetProperty("link").EnumerateObject())
        {
            Assert.Equal(l.Value.ValueKind == JsonValueKind.Null ? null : l.Value.GetString(), m.GetLink(l.Name)?.Href.AbsoluteUri);
        }
        foreach (JsonProperty l in e.GetProperty("links").EnumerateObject())
        {
            Assert.Equal(l.Value.EnumerateArray().Select(x => x.GetString()), m.GetLinks(l.Name).Select(x => x.Href.AbsoluteUri));
        }
    }

    [Fact]
    public void RepresentationsNeverFailTheListing()
    {
        var metadata = new ResourceMetadata(new Uri("https://example.org/c/"), 200, HeaderMap.Empty);
        ContainerPage page = ContainerPage.Parse(Fixtures.Parse(
            "{\"type\":\"Container\",\"items\":["
            + "{\"id\":\"a\",\"representations\":[\"text/plain\",null,{\"format\":7},{\"format\":\"text/plain\",\"size\":-1},{\"format\":\"text/html\",\"size\":1.5}]},"
            + "{\"id\":\"b\",\"representations\":\"text/plain\",\"format\":\"text/plain\",\"size\":3},"
            + "{\"id\":\"c\",\"format\":\"text/plain\",\"size\":\"3\"},"
            + "{\"id\":\"d\",\"representations\":[]},"
            + "{\"id\":\"e\",\"representations\":null,\"format\":\"text/plain\",\"size\":12}]}"), metadata);
        ContainedResource a = page.Items[0];
        Assert.Equal([("text/plain", (long?)null), ("text/html", null)], a.Representations.Select(r => (r.Format, r.Size)));
        Assert.Equal("text/plain", a.Format);
        Assert.Null(a.Size);
        // A representations member that is no list or object counts as none; the item's own format is not consulted.
        Assert.Empty(page.Items[1].Representations);
        Assert.Null(page.Items[1].Format);
        Assert.Equal([("text/plain", (long?)null)], page.Items[2].Representations.Select(r => (r.Format, r.Size)));
        Assert.Empty(page.Items[3].Representations);
        Assert.Null(page.Items[3].Size);
        // A null representations member counts as absent: the item's own format and size are read.
        Assert.Equal([("text/plain", (long?)12)], page.Items[4].Representations.Select(r => (r.Format, r.Size)));
    }

    [Fact]
    public void ContainerPageWithoutIdUsesThePageUrl()
    {
        var metadata = new ResourceMetadata(new Uri("https://example.org/types/search?cursor=1"), 200, HeaderMap.Empty);
        ContainerPage page = ContainerPage.Parse(Fixtures.Parse("{\"type\":\"ContainerPage\",\"items\":[]}"), metadata);
        Assert.Equal("https://example.org/types/search?cursor=1", page.Id.AbsoluteUri);
        Assert.False(page.IsContainer);
        Assert.Throws<ProtocolException>(() => ContainerPage.Parse(Fixtures.Parse("{\"items\":{}}"), metadata));
        Assert.Throws<ProtocolException>(() => ContainerPage.Parse(Fixtures.Parse("{\"items\":[{\"type\":\"x\"}]}"), metadata));
        Assert.Throws<ProtocolException>(() => ContainerPage.Parse(Fixtures.Parse("[]"), metadata));
    }

    [Fact]
    public void StorageDescriptionFixture()
    {
        JsonElement f = Fixtures.Load("responses/storage-description.json");
        StorageDescription s = StorageDescription.Parse(f.GetProperty("body"), new Uri(f.Str("url")));
        JsonElement e = f.GetProperty("expected");
        Assert.Equal(e.Str("id"), s.Id.AbsoluteUri);
        Assert.Equal(e.Strings("types"), s.Types);
        Assert.Equal(e.Str("storageRoot"), s.GetStorageRoot().AbsoluteUri);
        Assert.Equal(e.Str("notificationService"), s.NotificationService!.ServiceEndpoint.AbsoluteUri);
        Assert.Equal(e.Strings("notificationSubscriptionTypes"), s.NotificationService.SubscriptionTypes);
        Assert.Equal(e.Str("typeIndexService"), s.TypeIndexService!.ServiceEndpoint.AbsoluteUri);
        Assert.Equal(e.Str("typeSearchService"), s.TypeSearchService!.ServiceEndpoint.AbsoluteUri);
        Assert.Equal(e.Str("accessRequestService"), s.AccessRequestService!.ServiceEndpoint.AbsoluteUri);
        Assert.Equal(e.Str("accessGrantService"), s.AccessGrantService!.ServiceEndpoint.AbsoluteUri);
        Assert.Equal(e.GetProperty("serviceCount").GetInt32(), s.Services.Count);
        Assert.Equal(e.Strings("capabilityTypes"), s.Capabilities.SelectMany(c => c.Types));
        JsonElement custom = e.GetProperty("customService");
        Service sharing = s.GetService(custom.Str("type"))!;
        Assert.Equal(custom.Str("id"), sharing.Id!.AbsoluteUri);
        Assert.Equal(custom.Str("serviceEndpoint"), sharing.ServiceEndpoint.AbsoluteUri);
        Assert.Equal([Lws.OdrlProfile], s.AccessGrantService.ConformsTo);
        Assert.NotNull(s.GetCapability("https://feature.example/PatchSupport")?.GetProperty("format"));
        Assert.Single(s.GetServices(Lws.ServiceType.StorageRoot));
        AssertMoveCapability(e.GetProperty("moveCapability"), s.MoveCapability);
        AssertExposedMetadataCapability(e.GetProperty("exposedMetadataCapability"), s.ExposedMetadataCapability);
        AssertConformsTo(e.GetProperty("conformsTo"), s);
        Assert.Equal([Lws.SpecCore], s.GetService(Lws.ServiceType.StorageRoot)!.ConformsTo);
        Assert.Equal([Lws.SpecWebhook], s.NotificationService.ConformsTo);

        JsonElement invalid = f.GetProperty("invalid");
        Assert.Throws<ProtocolException>(() => StorageDescription.Parse(invalid.GetProperty("notStorage"), new Uri(f.Str("url"))));
        StorageDescription noRoot = StorageDescription.Parse(invalid.GetProperty("noRoot"), new Uri(f.Str("url")));
        Assert.Throws<ProtocolException>(() => noRoot.GetStorageRoot());
    }

    public static TheoryData<string> MoveCapabilityCases() =>
        [.. Fixtures.Load("responses/storage-description.json").Arr("moveCapabilities").Select(c => c.Str("name"))];

    [Theory]
    [MemberData(nameof(MoveCapabilityCases))]
    public void MoveCapabilities(string name)
    {
        JsonElement c = Fixtures.Load("responses/storage-description.json").Arr("moveCapabilities").Single(x => x.Str("name") == name);
        var document = new JsonObject { ["id"] = "https://storage.example/", ["type"] = "Storage" };
        if (c.GetProperty("capability").ValueKind != JsonValueKind.Null) document["capability"] = JsonNode.Parse(c.GetProperty("capability").GetRawText());
        StorageDescription s = StorageDescription.Parse(document.ToElement(), new Uri("https://storage.example/"));
        AssertMoveCapability(c.GetProperty("expected"), s.MoveCapability);
    }

    public static TheoryData<string> ExposedMetadataCapabilityCases() =>
        [.. Fixtures.Load("responses/storage-description.json").Arr("exposedMetadataCapabilities").Select(c => c.Str("name"))];

    [Theory]
    [MemberData(nameof(ExposedMetadataCapabilityCases))]
    public void ExposedMetadataCapabilities(string name)
    {
        JsonElement c = Fixtures.Load("responses/storage-description.json").Arr("exposedMetadataCapabilities").Single(x => x.Str("name") == name);
        var document = new JsonObject { ["id"] = "https://storage.example/", ["type"] = "Storage" };
        if (c.GetProperty("capability").ValueKind != JsonValueKind.Null) document["capability"] = JsonNode.Parse(c.GetProperty("capability").GetRawText());
        StorageDescription s = StorageDescription.Parse(document.ToElement(), new Uri("https://storage.example/"));
        AssertExposedMetadataCapability(c.GetProperty("expected"), s.ExposedMetadataCapability);
    }

    public static TheoryData<string> SpecificationVersionCases() =>
        [.. Fixtures.Load("responses/storage-description.json").Arr("specificationVersions").Select(c => c.Str("name"))];

    [Theory]
    [MemberData(nameof(SpecificationVersionCases))]
    public void SpecificationVersions(string name)
    {
        JsonElement c = Fixtures.Load("responses/storage-description.json").Arr("specificationVersions").Single(x => x.Str("name") == name);
        var document = new JsonObject { ["id"] = "https://storage.example/", ["type"] = "Storage", ["service"] = JsonNode.Parse(c.GetProperty("service").GetRawText()) };
        if (c.GetProperty("capability").ValueKind != JsonValueKind.Null) document["capability"] = JsonNode.Parse(c.GetProperty("capability").GetRawText());
        StorageDescription s = StorageDescription.Parse(document.ToElement(), new Uri("https://storage.example/"));
        JsonElement expected = c.GetProperty("expected");
        Assert.Equal(expected.GetProperty("serviceCount").GetInt32(), s.Services.Count);
        if (expected.OptStr("storageRoot") is { } root) Assert.Equal(root, s.GetStorageRoot().AbsoluteUri);
        else Assert.Throws<ProtocolException>(() => s.GetStorageRoot());
        AssertConformsTo(expected.GetProperty("conformsTo"), s);
    }

    private static void AssertConformsTo(JsonElement expected, StorageDescription s)
    {
        foreach (JsonProperty p in expected.GetProperty("services").EnumerateObject())
        {
            Assert.Equal(expected.GetProperty("services").Strings(p.Name), s.GetService(p.Name)!.ConformsTo);
        }
        foreach (JsonProperty p in expected.GetProperty("capabilities").EnumerateObject())
        {
            Assert.Equal(expected.GetProperty("capabilities").Strings(p.Name), s.GetCapability(p.Name)!.ConformsTo);
        }
        Check("moveCapability", s.MoveCapability?.ConformsTo);
        Check("exposedMetadataCapability", s.ExposedMetadataCapability?.ConformsTo);

        void Check(string name, IReadOnlyList<string>? actual)
        {
            if (expected.GetProperty(name).ValueKind == JsonValueKind.Null) Assert.Null(actual);
            else Assert.Equal(expected.Strings(name), actual);
        }
    }

    private static void AssertExposedMetadataCapability(JsonElement expected, ExposedMetadataCapability? exposed)
    {
        if (expected.ValueKind == JsonValueKind.Null)
        {
            Assert.Null(exposed);
            return;
        }
        Assert.NotNull(exposed);
        Assert.Equal(expected.Strings("properties"), exposed.Properties);
        if (expected.OptStr("exposes") is { } yes) Assert.True(exposed.Exposes(yes), yes);
        Assert.False(exposed.Exposes(expected.Str("notExposed")), expected.Str("notExposed"));
        Assert.Equal(JsonValueKind.Object, exposed.Raw.ValueKind);
    }

    private static void AssertMoveCapability(JsonElement expected, MoveCapability? move)
    {
        if (expected.ValueKind == JsonValueKind.Null)
        {
            Assert.Null(move);
            return;
        }
        Assert.NotNull(move);
        Assert.Equal(expected.Strings("appliesTo"), move.AppliesTo);
        JsonElement preserves = expected.GetProperty("preservesIdentifier");
        Assert.Equal(preserves.ValueKind == JsonValueKind.Null ? null : preserves.GetBoolean(), move.PreservesIdentifier);
        Assert.Equal(expected.GetProperty("movesDataResources").GetBoolean(), move.MovesDataResources);
        Assert.Equal(expected.GetProperty("movesContainers").GetBoolean(), move.MovesContainers);
        Assert.Equal(JsonValueKind.Object, move.Raw.ValueKind);
    }

    [Fact]
    public void WebhookStorageDescriptionKeys()
    {
        StorageDescription s = StorageDescription.Parse(Fixtures.Load("webhook/storage-description.json"), new Uri("https://storage.example/"));
        Assert.Equal(3, s.VerificationMethods.Count);
        VerificationMethod p256 = s.FindVerificationMethod("https://storage.example/#key-p256")!;
        VerificationMethod ed = s.FindVerificationMethod("https://storage.example/#key-ed25519")!;
        Assert.Equal("#key-ed25519", ed.Id);
        Assert.Same(ed, s.FindVerificationMethod("key-ed25519"));
        Assert.Same(ed, s.FindVerificationMethod("#key-ed25519"));
        Assert.True(s.IsAuthenticationMethod(p256));
        Assert.True(s.IsAuthenticationMethod(ed));
        Assert.False(s.IsAuthenticationMethod(s.FindVerificationMethod("#key-unlisted")!));
        Assert.Null(s.FindVerificationMethod("#nope"));
        Assert.Equal("JsonWebKey", p256.Type);
        Assert.Equal("https://storage.example/", p256.Controller);
        Assert.Equal("EC", p256.PublicKeyJwk!.Value.Str("kty"));
    }

    [Fact]
    public void LinksetFixture()
    {
        JsonElement f = Fixtures.Load("responses/linkset.json");
        var metadata = new ResourceMetadata(new Uri(f.Str("url")), 200, HeadersOf(f.GetProperty("headers")));
        Linkset ls = Linkset.Parse(f.GetProperty("body"));
        var doc = new LinksetDocument(metadata.Url, ls, metadata);
        JsonElement e = f.GetProperty("expected");
        Assert.Equal(e.Str("url"), doc.Url.AbsoluteUri);
        Assert.Equal(e.Str("etag"), doc.ETag);
        Assert.Equal(e.Strings("allow"), doc.Allow);
        Assert.Equal(e.Strings("acceptPatch"), doc.AcceptPatch);
        Assert.True(doc.SupportsPut);
        Assert.Equal(e.GetProperty("contexts").GetInt32(), ls.Contexts.Count);
        Assert.Equal(e.Str("anchor"), ls.Contexts[0].Anchor);
        Assert.Equal(e.GetProperty("linkCount").GetInt32(), ls.GetLinks().Count);
        foreach (JsonProperty t in e.GetProperty("targets").EnumerateObject())
        {
            Assert.Equal(t.Value.EnumerateArray().Select(x => x.GetString()), ls.GetTargets(t.Name).Select(x => x.Href));
            Assert.Equal(t.Value.EnumerateArray().Select(x => x.GetString()),
                ls.Contexts.SelectMany(c => ls.GetTargets(c.Anchor, t.Name)).Select(x => x.Href));
        }
        JsonElement add = e.GetProperty("afterAdd");
        JsonElement op = add.GetProperty("operation");
        Linkset added = ls.Add(op.Str("anchor"), op.Str("rel"), op.Str("href"));
        Assert.Equal(add.Strings("licenseTargets"), added.GetTargets("license").Select(x => x.Href));
        Assert.Single(ls.GetTargets("license"));
        Assert.True(Fixtures.JsonEquals(f.GetProperty("body"), ls.ToJson().ToElement()), "round trip");
        Assert.True(Fixtures.JsonEquals(f.GetProperty("body"), Linkset.Parse(ls.ToString()).ToJson().ToElement()));

        Link describedBy = ls.GetLinks().First(l => l.Rel == Lws.Rel.DescribedBy);
        Assert.Equal("https://storage.example/alice/personalinfo.json.desc", describedBy.Href.AbsoluteUri);
        Assert.Equal(Lws.MediaType.Turtle, describedBy.Type);
        Assert.Equal(e.Str("anchor"), describedBy.Anchor);
        Assert.Equal(["https://schema.org/PostalAddress"], ls.GetTargets(ls.Contexts[1].Anchor, "type").Select(x => x.Href));
        Assert.Equal("Bob", ls.GetTargets("https://example.org/rel/reviewer")[0].GetAttribute("title"));

        Linkset removed = ls.Remove(e.Str("anchor"), "https://example.org/rel/reviewer", "https://id.example/bob");
        Assert.Equal(["https://id.example/carol"], removed.GetTargets("https://example.org/rel/reviewer").Select(x => x.Href));
        Assert.Empty(ls.Remove(e.Str("anchor"), "license").GetTargets("license"));
        Linkset fresh = Linkset.Empty.Add("https://a.example/x", "license", "https://a.example/license",
            new Dictionary<string, JsonNode?> { ["type"] = "text/html" });
        Assert.Equal("{\"linkset\":[{\"anchor\":\"https://a.example/x\",\"license\":[{\"href\":\"https://a.example/license\",\"type\":\"text/html\"}]}]}", fresh.ToString());
        Assert.Throws<ProtocolException>(() => Linkset.Parse(Fixtures.Parse("{\"linkset\":\"not a list\"}")));
        Assert.Throws<ProtocolException>(() => Linkset.Parse(Fixtures.Parse("{\"linkset\":[1]}")));
    }

    [Fact]
    public void LinksetTargetsResolveAgainstTheDocumentNotTheAnchor()
    {
        var url = new Uri("https://storage.example/alice/notes/list.txt.meta");
        Linkset ls = Linkset.Parse("{\"linkset\":[{\"anchor\":\"/bob/album/\",\"license\":[{\"href\":\"photo-license.html\",\"type\":\"text/html\"}]}]}");
        var doc = new LinksetDocument(url, ls, new ResourceMetadata(url, 200, HeaderMap.Empty));
        Link link = Assert.Single(doc.GetLinks());
        Assert.Equal("https://storage.example/alice/notes/photo-license.html", link.Href.AbsoluteUri);
        Assert.Equal("https://storage.example/bob/album/", link.Anchor);
        Assert.Equal("text/html", link.Type);
        Assert.Equal(doc.GetLinks(), ls.GetLinks(url));
        // Without the document's URL a relative target cannot be resolved (it is skipped), and the anchor stays as written.
        Assert.Empty(ls.GetLinks());
        Link absolute = Assert.Single(Linkset.Parse("{\"linkset\":[{\"anchor\":\"/bob/album/\",\"license\":[{\"href\":\"https://l.example/\"}]}]}").GetLinks());
        Assert.Equal("/bob/album/", absolute.Anchor);
    }

    [Fact]
    public void NotificationFixture()
    {
        JsonElement f = Fixtures.Load("responses/notification.json");
        Notification single = Notification.Parse(f.GetProperty("single"));
        AssertNotification(f.GetProperty("singleExpected"), single);
        Notification batch = Notification.Parse(Encoding.UTF8.GetBytes(f.GetProperty("batch").GetRawText()));
        AssertNotification(f.GetProperty("batchExpected"), batch);
        Notification move = Notification.Parse(f.GetProperty("move"));
        AssertNotification(f.GetProperty("moveExpected"), move);
        Assert.False(move.Activities[0].IsUpdate);
        Assert.False(single.Activities[0].IsMove);
        Assert.Throws<ProtocolException>(() => Notification.Parse(f.GetProperty("invalid")));
        Assert.Throws<ProtocolException>(() => Notification.Parse("{\"type\":\"Notification\",\"storage\":\"https://s.example/\"}"));
        Assert.Throws<ProtocolException>(() => Notification.Parse("not json"));
    }

    private static void AssertNotification(JsonElement expected, Notification n)
    {
        Assert.Equal(expected.Str("storage"), n.Storage.AbsoluteUri);
        var activities = expected.Arr("activities").ToList();
        Assert.Equal(activities.Count, n.Activities.Count);
        for (int i = 0; i < activities.Count; i++)
        {
            JsonElement x = activities[i];
            Activity a = n.Activities[i];
            Assert.Equal(x.Str("id"), a.Id);
            Assert.Equal(x.Strings("types"), a.Types);
            Assert.Equal(x.Str("objectId"), a.Object.Id.AbsoluteUri);
            if (x.TryGetProperty("objectTypes", out _)) Assert.Equal(x.Strings("objectTypes"), a.Object.Types);
            if (x.OptStr("origin") is { } origin) Assert.Equal(origin, a.Origin?.AbsoluteUri);
            if (x.OptStr("actor") is { } actor) Assert.Equal(actor, a.Actor?.AbsoluteUri);
            if (x.OptStr("target") is { } target) Assert.Equal(target, a.Target?.AbsoluteUri);
            if (x.OptStr("published") is { } published)
            {
                Assert.Equal(published, a.PublishedRaw);
                Assert.Equal(DateTimeOffset.Parse(published, System.Globalization.CultureInfo.InvariantCulture), a.Published);
            }
            if (x.TryGetProperty("isCreate", out JsonElement isCreate)) Assert.Equal(isCreate.GetBoolean(), a.IsCreate);
            if (x.TryGetProperty("isUpdate", out JsonElement isUpdate)) Assert.Equal(isUpdate.GetBoolean(), a.IsUpdate);
            if (x.TryGetProperty("isDelete", out JsonElement isDelete)) Assert.Equal(isDelete.GetBoolean(), a.IsDelete);
            if (x.TryGetProperty("isMove", out JsonElement isMove)) Assert.Equal(isMove.GetBoolean(), a.IsMove);
            Assert.True(a.Object.IsDataResource);
        }
    }

    [Fact]
    public void SubscriptionFixture()
    {
        JsonElement f = Fixtures.Load("responses/subscription.json");
        JsonElement input = f.GetProperty("input");
        var request = new WebhookSubscriptionRequest(new Uri(input.Str("inbox")), input.Strings("topics").Select(t => new Uri(t)),
            DateTimeOffset.Parse(input.Str("expires"), System.Globalization.CultureInfo.InvariantCulture));
        Assert.True(Fixtures.JsonEquals(f.GetProperty("expectedRequestBody"), request.ToJson().ToElement()), request.ToJson().ToJsonString());
        JsonElement response = f.GetProperty("response");
        Subscription s = Subscription.Parse(response.GetProperty("body"), new Uri("https://notification.example/"), null);
        JsonElement e = f.GetProperty("expected");
        Assert.Equal(e.Str("type"), s.Type);
        Assert.Equal(e.Str("subscription"), s.Url.AbsoluteUri);
        Assert.Equal(e.Str("expires"), s.ExpiresRaw);
        Assert.Equal(DateTimeOffset.Parse(e.Str("expires"), System.Globalization.CultureInfo.InvariantCulture), s.Expires);
        Assert.Throws<ArgumentException>(() => new WebhookSubscriptionRequest(new Uri("https://r.example/"), []));
        Subscription fallback = Subscription.Parse(Fixtures.Parse("{\"type\":\"WebhookSubscription\"}"), null, new Uri("https://n.example/s/1"));
        Assert.Equal("https://n.example/s/1", fallback.Url.AbsoluteUri);
        Assert.Throws<ProtocolException>(() => Subscription.Parse(Fixtures.Parse("{}"), null, null));
    }

    [Fact]
    public void TypeIndexAndSearchFixtures()
    {
        JsonElement f = Fixtures.Load("responses/type-index.json");
        JsonElement index = f.GetProperty("typeIndex");
        var md = new ResourceMetadata(new Uri(index.Str("url")), 200, HeadersOf(index.GetProperty("headers")));
        TypeIndexPage page = TypeIndexPage.Parse(index.GetProperty("body"), md);
        JsonElement ie = index.GetProperty("expected");
        Assert.Equal(ie.GetProperty("totalItems").GetInt64(), page.TotalItems);
        Assert.Equal(ie.Strings("types"), page.Types);
        Assert.Equal(ie.Str("next"), page.Next?.AbsoluteUri);
        Assert.Equal("https://example.org/types/index?page=1", page.First?.AbsoluteUri);
        Assert.Equal("https://example.org/types/index?page=4", page.Last?.AbsoluteUri);

        JsonElement search = f.GetProperty("search");
        var smd = new ResourceMetadata(new Uri(search.Str("url")), 200, HeadersOf(search.GetProperty("headers")));
        ContainerPage results = ContainerPage.Parse(search.GetProperty("body"), smd);
        JsonElement se = search.GetProperty("expected");
        Assert.Equal(se.GetProperty("totalItems").GetInt64(), results.TotalItems);
        Assert.Equal(se.Strings("ids"), results.Items.Select(i => i.Id.AbsoluteUri));
        Assert.Equal(se.Str("next"), results.Next?.AbsoluteUri);
        Assert.Equal(search.Str("url"), results.Id.AbsoluteUri);
        Assert.True(results.HasType("ContainerPage"));
        Assert.True(results.Items[0].HasType("https://schema.org/Person"));
    }

    /// <summary>The first policy and its first permission of an access document, in the shape of access.json's expectations.</summary>
    private static JsonObject DescribeAccess(AccessDocument doc)
    {
        AccessPolicy policy = doc.Access[0];
        Permission permission = policy.Permissions[0];
        static JsonArray Pairs(IEnumerable<Constraint> list)
        {
            var a = new JsonArray();
            foreach (Constraint c in list) a.Add(new JsonArray(c.LeftOperand, c.Operator));
            return a;
        }
        var targets = new JsonArray();
        foreach (AccessTarget t in permission.Targets)
        {
            targets.Add(new JsonObject
            {
                ["collection"] = t.IsCollection,
                ["resource"] = t.Resource?.AbsoluteUri,
                ["source"] = t.Source?.AbsoluteUri,
                ["refinements"] = Pairs(t.Refinements),
            });
        }
        return new JsonObject
        {
            ["id"] = doc.Id?.AbsoluteUri,
            ["types"] = LwsJson.StringArray(doc.Types),
            ["storage"] = doc.Storage.AbsoluteUri,
            ["inbox"] = doc.Inbox?.AbsoluteUri,
            ["policyTypes"] = LwsJson.StringArray(policy.Types),
            ["uid"] = policy.Uid,
            ["profile"] = policy.Profile,
            ["actions"] = LwsJson.StringArray(permission.Actions),
            ["assignee"] = permission.Assignee,
            ["assigner"] = permission.Assigner,
            ["targets"] = targets,
            ["constraints"] = Pairs(permission.Constraints),
        };
    }

    [Fact]
    public void AccessFixture()
    {
        JsonElement f = Fixtures.Load("responses/access.json");
        JsonElement expected = f.GetProperty("expected");

        // Parsing, and the round trip of a request (as built) and a grant (as read, with its id).
        AccessRequest request = AccessRequest.Parse(f.GetProperty("request"));
        Assert.True(Fixtures.JsonEquals(expected.GetProperty("request"), DescribeAccess(request).ToElement()), DescribeAccess(request).ToJsonString());
        Assert.True(Fixtures.JsonEquals(f.GetProperty("request"), request.Raw!.Value));
        Assert.True(Fixtures.JsonEquals(f.GetProperty("request"), request.ToJson().ToElement()), request.ToJson().ToJsonString());
        AccessGrant grant = AccessGrant.Parse(f.GetProperty("grant"));
        Assert.True(Fixtures.JsonEquals(expected.GetProperty("grant"), DescribeAccess(grant).ToElement()), DescribeAccess(grant).ToJsonString());
        Assert.True(Fixtures.JsonEquals(f.GetProperty("grant"), grant.ToJson().ToElement()), grant.ToJson().ToJsonString());
        Assert.Equal(["image/jpeg", "image/png"],
            grant.Access[0].Permissions[0].Targets[1].Refinements[0].RightOperand.EnumerateArray().Select(x => x.GetString()));
        Assert.Throws<ProtocolException>(() => AccessGrant.Parse(f.GetProperty("request")));
        Assert.Throws<ProtocolException>(() => AccessRequest.Parse(f.GetProperty("grant")));

        // A request of the drafts before 15 December 2026 parses, and is written again in the new shape.
        JsonElement earlier = f.GetProperty("earlierDrafts");
        AccessRequest old = AccessRequest.Parse(earlier.GetProperty("request"));
        Assert.True(Fixtures.JsonEquals(earlier.GetProperty("expected"), DescribeAccess(old).ToElement()), DescribeAccess(old).ToJsonString());
        JsonObject rewritten = old.ToJson();
        Assert.Equal("[\"Request\"]", rewritten["access"]![0]!["type"]!.ToJsonString());
        Assert.Equal(Lws.OdrlProfile, (string?)rewritten["access"]![0]!["profile"]);
        Assert.Single(rewritten["access"]![0]!["permission"]!.AsArray());

        // The builder expectation: the same request built from parts.
        var built = new AccessRequest(new Uri("https://storage.example/"),
            [new AccessPolicy(
                [new Permission(["read", "create"], "https://id.example/agent", [AccessTarget.Collection(new Uri("https://storage.example/root/projects/"))],
                    [Constraint.Purpose(new Uri("https://purpose.example/collaboration")),
                     Constraint.NotAfter(DateTimeOffset.Parse("2026-06-09T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture))])],
                uid: "https://id.example/agent/requests/1#policy")],
            new Uri("https://id.example/agent/inbox/"));
        Assert.True(Fixtures.JsonEquals(f.GetProperty("request"), built.ToJson().ToElement()), built.ToJson().ToJsonString());
        Assert.Null(built.Raw);
        Assert.Null(built.Id);

        // A grant approving the request: its policies are Agreements, every permission with the assigner.
        AccessGrant approving = AccessGrant.Approving(built, "https://id.example/owner");
        Assert.Equal(["AccessGrant"], approving.Types);
        JsonObject approvingJson = approving.ToJson();
        Assert.Equal("[\"Agreement\"]", approvingJson["access"]![0]!["type"]!.ToJsonString());
        Assert.Equal("https://id.example/owner", (string?)approvingJson["access"]![0]!["permission"]![0]!["assigner"]);

        // Builders validate the required fields; a grant's permissions need an assigner.
        AccessTarget[] target = [AccessTarget.SingleResource(new Uri("https://s.example/a"))];
        Assert.Throws<ArgumentException>(() => new Permission([], "https://id.example/agent", target));
        Assert.Throws<ArgumentException>(() => new Permission(["read"], "agent", target));
        Assert.Throws<ArgumentException>(() => new Permission(["read"], "https://id.example/agent", []));
        Assert.Throws<ArgumentException>(() => new AccessPolicy([]));
        var unassigned = new AccessPolicy([new Permission(["read"], "https://id.example/agent", target)]);
        Assert.Throws<ArgumentException>(() => new AccessGrant(new Uri("https://s.example/"), [unassigned]));
        Assert.Throws<ArgumentException>(() => new AccessRequest(new Uri("https://s.example/"), []));
        Assert.Throws<ArgumentNullException>(() => new AccessGrant(null!, [unassigned]));
        Assert.Throws<ArgumentException>(() => AccessTarget.SingleResource(new Uri("relative", UriKind.Relative)));
        Assert.Throws<ProtocolException>(() => AccessRequest.Parse(Fixtures.Parse("{\"type\":\"AccessRequest\",\"storage\":\"https://s.example/\",\"access\":[]}")));
        Assert.Throws<ProtocolException>(() => AccessRequest.Parse(Fixtures.Parse("{\"type\":\"AccessRequest\",\"access\":[{}]}")));
    }

    [Fact]
    public void ConstraintFactories()
    {
        JsonElement f = Fixtures.Load("responses/access.json");
        static Uri U(JsonElement e) => new(e.GetString()!);
        static IEnumerable<Uri> Us(JsonElement e) => e.EnumerateArray().Select(U);
        static DateTimeOffset T(JsonElement e) => DateTimeOffset.Parse(e.GetString()!, System.Globalization.CultureInfo.InvariantCulture);
        foreach (JsonElement c in f.Arr("factories"))
        {
            JsonElement arg = c.GetProperty("args")[0];
            Constraint made = c.Str("factory") switch
            {
                "purpose" => Constraint.Purpose(U(arg)),
                "purposeAnyOf" => Constraint.PurposeAnyOf(Us(arg)),
                "client" => Constraint.Client(U(arg)),
                "notBefore" => Constraint.NotBefore(T(arg)),
                "notAfter" => Constraint.NotAfter(T(arg)),
                "format" => Constraint.Format(arg.GetString()!),
                "formatAnyOf" => Constraint.FormatAnyOf(arg.EnumerateArray().Select(x => x.GetString()!)),
                "type" => Constraint.Type(U(arg)),
                "typeAnyOf" => Constraint.TypeAnyOf(Us(arg)),
                string other => throw new InvalidOperationException($"Unknown factory {other}"),
            };
            Assert.True(Fixtures.JsonEquals(c.GetProperty("json"), made.ToJson().ToElement()), $"{c.Str("factory")}: {made.ToJson().ToJsonString()}");
        }
        // A time with fractional seconds and an offset is written in UTC.
        Assert.Equal("{\"@value\":\"2026-01-02T03:04:05.5Z\",\"type\":\"xsd:dateTime\"}",
            Constraint.NotAfter(new DateTimeOffset(2026, 1, 2, 4, 4, 5, 500, TimeSpan.FromHours(1))).RightOperand.GetRawText());
        Assert.False(AccessTarget.SingleResource(new Uri("https://s.example/a")).IsCollection);
        AccessTarget collection = AccessTarget.Collection(new Uri("https://s.example/a/"), Constraint.Format("image/png"));
        Assert.True(collection.IsCollection);
        Assert.Equal("https://s.example/a/", collection.Source!.AbsoluteUri);
        Assert.Single(collection.Refinements);
    }

    [Fact]
    public void OAuthFixture()
    {
        JsonElement f = Fixtures.Load("responses/oauth.json");
        AuthorizationServerMetadata md = AuthorizationServerMetadata.Parse(f.GetProperty("metadata"), new Uri("https://authorization.example/.well-known/lws-configuration"));
        Assert.Equal("https://authorization.example", md.Issuer);
        Assert.Equal("https://authorization.example/token", md.TokenEndpoint.AbsoluteUri);
        Assert.Equal("https://authorization.example/jwks", md.JwksUri?.AbsoluteUri);
        Assert.True(md.SupportsSubjectTokenType(Lws.TokenType.Jwt));
        Assert.True(md.SupportsSubjectTokenType(Lws.TokenType.IdToken));
        Assert.False(md.SupportsSubjectTokenType(Lws.TokenType.Saml2));
        Assert.Equal([Lws.GrantTypeTokenExchange], md.GrantTypesSupported);
        Assert.Equal(["did:web", "did:key", "https"], md.SubjectIdentifierTypesSupported);

        foreach (JsonElement c in f.Arr("metadataUrls"))
        {
            Assert.Equal(c.Str("url"), AuthorizationServerMetadata.MetadataUrl(new Uri(c.Str("issuer"))).AbsoluteUri);
        }

        var now = DateTimeOffset.FromUnixTimeSeconds(1_735_000_000);
        AccessToken t = AccessToken.FromTokenResponse(f.GetProperty("tokenResponse").GetProperty("body"), now);
        Assert.Equal(now.AddSeconds(f.GetProperty("tokenResponse").GetProperty("expectedExpiresIn").GetInt32()), t.ExpiresAt);
        AccessToken noExpiry = AccessToken.FromTokenResponse(f.GetProperty("tokenResponseNoExpiry").GetProperty("body"), now);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(f.GetProperty("tokenResponseNoExpiry").GetProperty("expectedExp").GetInt64()), noExpiry.ExpiresAt);
        AccessToken opaque = AccessToken.FromTokenResponse(Fixtures.Parse("{\"access_token\":\"opaque\",\"token_type\":\"Bearer\"}"), now);
        Assert.Equal(now + AccessToken.DefaultLifetime, opaque.ExpiresAt);
        Assert.Throws<AuthenticationException>(() => AccessToken.FromTokenResponse(Fixtures.Parse("{\"access_token\":\"x\",\"token_type\":\"DPoP\"}"), now));
        Assert.Throws<AuthenticationException>(() => AccessToken.FromTokenResponse(Fixtures.Parse("{\"token_type\":\"Bearer\"}"), now));
        Assert.True(t.IsValid(now, TimeSpan.FromSeconds(30)));
        Assert.False(t.IsValid(now.AddSeconds(3580), TimeSpan.FromSeconds(30)));

        foreach (JsonElement c in f.Arr("realmChecks"))
        {
            Assert.Equal(c.GetProperty("contained").GetBoolean(), Uris.Contains(new Uri(c.Str("realm")), new Uri(c.Str("url"))));
        }
    }

    [Fact]
    public void ProtectedResourceMetadataFixture()
    {
        JsonElement f = Fixtures.Load("responses/oauth.json");
        JsonElement valid = f.GetProperty("protectedResourceMetadata");
        ProtectedResourceMetadata prm = ProtectedResourceMetadata.Parse(valid.GetProperty("body"));
        JsonElement e = valid.GetProperty("expected");
        Assert.Equal(e.Str("resource"), prm.Resource);
        Assert.Equal(e.Strings("authorizationServers"), prm.AuthorizationServers);
        Assert.Equal("Photos", prm.Raw.Str("resource_name"));

        foreach (JsonProperty invalid in f.GetProperty("protectedResourceMetadataInvalid").EnumerateObject().Where(p => p.Name != "description"))
        {
            Assert.Throws<ProtocolException>(() => ProtectedResourceMetadata.Parse(invalid.Value));
        }

        foreach (JsonElement c in f.Arr("originChecks"))
        {
            Assert.True(c.GetProperty("sameOrigin").GetBoolean() == Uris.SameOrigin(new Uri(c.Str("a")), new Uri(c.Str("b"))), $"{c.Str("a")} {c.Str("b")}");
        }
        foreach (JsonElement c in f.Arr("resourceChecks"))
        {
            Assert.True(c.GetProperty("identical").GetBoolean() == Uris.SameResource(c.Str("requested"), c.Str("resource")),
                $"{c.Str("requested")} {c.Str("resource")}");
        }
    }

    public static TheoryData<string> MovePatchCases() => [.. Fixtures.Load("move.json").Arr("patches").Select(c => c.Str("name"))];

    [Theory]
    [MemberData(nameof(MovePatchCases))]
    public void MovePatches(string name)
    {
        JsonElement c = Fixtures.Load("move.json").Arr("patches").Single(x => x.Str("name") == name);
        Uri resource = new(c.Str("resource"));
        Uri linksetUrl = new(c.Str("linksetUrl"));
        Linkset linkset = Linkset.Parse(c.GetProperty("linkset"));
        Uri destination = new(c.Str("destination"));
        if (c.OptStr("error") is { } error)
        {
            Assert.Equal("ProtocolError", error);
            Assert.Throws<ProtocolException>(() => LwsClient.MovePatch(resource, linksetUrl, linkset, destination));
            return;
        }
        JsonPatch patch = LwsClient.MovePatch(resource, linksetUrl, linkset, destination);
        Assert.True(Fixtures.JsonEquals(c.GetProperty("expected"), patch.ToJson().ToElement()), patch.ToString());
    }

    public static TheoryData<string> MoveResponseCases() => [.. Fixtures.Load("move.json").Arr("responses").Select(c => c.Str("name"))];

    [Theory]
    [MemberData(nameof(MoveResponseCases))]
    public void MoveResponses(string name)
    {
        JsonElement c = Fixtures.Load("move.json").Arr("responses").Single(x => x.Str("name") == name);
        var metadata = new ResourceMetadata(new Uri(c.Str("linksetUrl")), c.GetProperty("status").GetInt32(), HeadersOf(c.GetProperty("headers")));
        byte[] body = c.GetProperty("body").ValueKind == JsonValueKind.Null ? [] : Encoding.UTF8.GetBytes(c.GetProperty("body").GetRawText());
        MoveResult r = LwsClient.ToMoveResult(new Uri(c.Str("resource")), metadata, body);
        JsonElement e = c.GetProperty("expected");
        Assert.Equal(e.Str("location"), r.Location.AbsoluteUri);
        Assert.Equal(e.Str("linkset"), r.Linkset.AbsoluteUri);
        Assert.Equal(e.GetProperty("identifierPreserved").GetBoolean(), r.IdentifierPreserved);
        Assert.Equal(e.OptStr("etag"), r.ETag);
        Assert.Equal(c.GetProperty("status").GetInt32(), r.Status);
        Assert.Equal(body.Length > 0, r.Document is not null);
    }

    [Fact]
    public void EveryFixtureFileIsCovered()
    {
        string[] covered =
        [
            "did-key.json", "discovery.json", "json-patch.json", "jwt.json", "link-headers.json", "move.json", "structured-fields.json",
            "type-queries.json", "www-authenticate.json", "keys/ed25519.json", "keys/p256.json", "keys/p256-unlisted.json",
            "responses/access.json", "responses/container-page.json", "responses/linkset.json", "responses/notification.json",
            "responses/oauth.json", "responses/problem-details.json", "responses/resource-metadata.json", "responses/storage-description.json",
            "responses/subscription.json",
            "responses/type-index.json", "webhook/index.json", "webhook/storage-description.json",
            .. Fixtures.Load("webhook/index.json").Strings("vectors").Select(v => "webhook/" + v),
        ];
        // Applying JSON Patch is optional for clients (servers need it), and this client does not.
        string[] optional = ["json-patch-apply.json"];
        Assert.Equal(covered.Order(StringComparer.Ordinal), Fixtures.All().Except(optional));
        Assert.Equal(13, Fixtures.Load("webhook/index.json").Strings("vectors").Count);
    }
}
