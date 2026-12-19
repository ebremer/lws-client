// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Erich Bremer and the lws-client contributors
//
// Model parsing tests driven by conformance/fixtures/responses.

#include <gtest/gtest.h>

#include "test_support.hpp"

using namespace lws;
using lws::test::fixture;
using lws::test::response_from_fixture;

namespace {
std::optional<std::string> opt(const nlohmann::json& j) {
    if (j.is_null()) return std::nullopt;
    return j.get<std::string>();
}
std::optional<std::int64_t> opt_int(const nlohmann::json& j) {
    if (j.is_null()) return std::nullopt;
    return j.get<std::int64_t>();
}
}  // namespace

TEST(StorageDescriptionModel, ParsesDiscoveryExample) {
    const auto f = fixture("responses/storage-description.json");
    const auto d = StorageDescription::from_json(f["body"], f["url"].get<std::string>());
    const auto& e = f["expected"];
    EXPECT_EQ(d.id, e["id"].get<std::string>());
    EXPECT_EQ(d.types, e["types"].get<std::vector<std::string>>());
    EXPECT_EQ(d.storage_root(), e["storageRoot"].get<std::string>());
    ASSERT_NE(d.notification_service(), nullptr);
    EXPECT_EQ(d.notification_service()->service_endpoint, e["notificationService"].get<std::string>());
    EXPECT_EQ(d.notification_service()->strings("subscriptionType"),
              e["notificationSubscriptionTypes"].get<std::vector<std::string>>());
    EXPECT_EQ(d.type_index_service()->service_endpoint, e["typeIndexService"].get<std::string>());
    EXPECT_EQ(d.type_search_service()->service_endpoint, e["typeSearchService"].get<std::string>());
    EXPECT_EQ(d.access_request_service()->service_endpoint, e["accessRequestService"].get<std::string>());
    EXPECT_EQ(d.access_grant_service()->service_endpoint, e["accessGrantService"].get<std::string>());
    EXPECT_EQ(d.services.size(), e["serviceCount"].get<std::size_t>());
    std::vector<std::string> cap_types;
    for (const auto& c : d.capabilities) cap_types.push_back(c.types.at(0));
    EXPECT_EQ(cap_types, e["capabilityTypes"].get<std::vector<std::string>>());
    const auto* custom = d.service(e["customService"]["type"].get<std::string>());
    ASSERT_NE(custom, nullptr);
    EXPECT_EQ(custom->id, e["customService"]["id"].get<std::string>());
    EXPECT_EQ(custom->service_endpoint, e["customService"]["serviceEndpoint"].get<std::string>());
    EXPECT_NE(d.capability("https://feature.example/PatchSupport"), nullptr);
    EXPECT_EQ(d.capability("https://feature.example/Nope"), nullptr);
    EXPECT_TRUE(d.service("https://www.w3.org/ns/lws#StorageRoot"));
    const auto move = d.move_capability();
    ASSERT_TRUE(move);
    EXPECT_EQ(move->applies_to, e["moveCapability"]["appliesTo"].get<std::vector<std::string>>());
    EXPECT_EQ(move->preserves_identifier, e["moveCapability"]["preservesIdentifier"].get<bool>());
    EXPECT_EQ(move->moves_data_resources(), e["moveCapability"]["movesDataResources"].get<bool>());
    EXPECT_EQ(move->moves_containers(), e["moveCapability"]["movesContainers"].get<bool>());
    const auto exposed = d.exposed_metadata_capability();
    ASSERT_TRUE(exposed);
    const auto& x = e["exposedMetadataCapability"];
    EXPECT_EQ(exposed->properties, x["properties"].get<std::vector<std::string>>());
    EXPECT_TRUE(exposed->exposes(x["exposes"].get<std::string>()));
    EXPECT_FALSE(exposed->exposes(x["notExposed"].get<std::string>()));
    EXPECT_EQ(d.capability("ExposedMetadata"), d.capability(capability::exposed_metadata));
}

TEST(StorageDescriptionModel, ExposedMetadataCapabilities) {
    const auto f = fixture("responses/storage-description.json");
    for (const auto& c : f["exposedMetadataCapabilities"]) {
        SCOPED_TRACE(c["name"].get<std::string>());
        nlohmann::json body = {{"id", "https://storage.example/"}, {"type", "Storage"}};
        if (!c["capability"].is_null()) body["capability"] = c["capability"];
        const auto exposed = StorageDescription::from_json(body, "https://storage.example/").exposed_metadata_capability();
        const auto& x = c["expected"];
        if (x.is_null()) {
            EXPECT_FALSE(exposed);
            continue;
        }
        ASSERT_TRUE(exposed);
        EXPECT_EQ(exposed->properties, x["properties"].get<std::vector<std::string>>());
        if (!x["exposes"].is_null()) {
            EXPECT_TRUE(exposed->exposes(x["exposes"].get<std::string>()));
        }
        EXPECT_FALSE(exposed->exposes(x["notExposed"].get<std::string>()));
    }
}

TEST(StorageDescriptionModel, MoveCapabilities) {
    const auto f = fixture("responses/storage-description.json");
    for (const auto& c : f["moveCapabilities"]) {
        SCOPED_TRACE(c["name"].get<std::string>());
        nlohmann::json body = {{"id", "https://storage.example/"}, {"type", "Storage"}};
        if (!c["capability"].is_null()) body["capability"] = c["capability"];
        const auto move = StorageDescription::from_json(body, "https://storage.example/").move_capability();
        const auto& x = c["expected"];
        if (x.is_null()) {
            EXPECT_FALSE(move);
            continue;
        }
        ASSERT_TRUE(move);
        EXPECT_EQ(move->applies_to, x["appliesTo"].get<std::vector<std::string>>());
        if (x["preservesIdentifier"].is_null())
            EXPECT_FALSE(move->preserves_identifier);
        else
            EXPECT_EQ(move->preserves_identifier, x["preservesIdentifier"].get<bool>());
        EXPECT_EQ(move->moves_data_resources(), x["movesDataResources"].get<bool>());
        EXPECT_EQ(move->moves_containers(), x["movesContainers"].get<bool>());
    }
}

namespace {
void expect_conforms_to(const StorageDescription& d, const nlohmann::json& expected) {
    using Uris = std::vector<std::string>;
    for (const auto& [type, uris] : expected["services"].items()) {
        const auto* s = d.service(type);
        ASSERT_NE(s, nullptr) << type;
        EXPECT_EQ(s->conforms_to(), uris.get<Uris>()) << type;
    }
    for (const auto& [type, uris] : expected["capabilities"].items()) {
        const auto* c = d.capability(type);
        ASSERT_NE(c, nullptr) << type;
        EXPECT_EQ(c->conforms_to(), uris.get<Uris>()) << type;
    }
    const auto move = d.move_capability();
    ASSERT_EQ(move.has_value(), !expected["moveCapability"].is_null());
    if (move) {
        EXPECT_EQ(move->conforms_to, expected["moveCapability"].get<Uris>());
    }
    const auto exposed = d.exposed_metadata_capability();
    ASSERT_EQ(exposed.has_value(), !expected["exposedMetadataCapability"].is_null());
    if (exposed) {
        EXPECT_EQ(exposed->conforms_to, expected["exposedMetadataCapability"].get<Uris>());
    }
}
}  // namespace

TEST(StorageDescriptionModel, SpecificationVersions) {
    const auto f = fixture("responses/storage-description.json");
    const auto d = StorageDescription::from_json(f["body"], f["url"].get<std::string>());
    expect_conforms_to(d, f["expected"]["conformsTo"]);
    EXPECT_EQ(d.service(service::storage_root)->conforms_to(), std::vector<std::string>{std::string(spec::core)});
    EXPECT_EQ(d.notification_service()->conforms_to(), std::vector<std::string>{std::string(spec::webhook)});
    for (const auto& c : f["specificationVersions"]) {
        SCOPED_TRACE(c["name"].get<std::string>());
        nlohmann::json body = {{"id", "https://storage.example/"}, {"type", "Storage"}, {"service", c["service"]}};
        if (!c["capability"].is_null()) body["capability"] = c["capability"];
        const auto sd = StorageDescription::from_json(body, "https://storage.example/");
        const auto& x = c["expected"];
        EXPECT_EQ(sd.services.size(), x["serviceCount"].get<std::size_t>());
        if (x["storageRoot"].is_null()) {
            EXPECT_THROW(sd.storage_root(), ProtocolError);
        } else {
            EXPECT_EQ(sd.storage_root(), x["storageRoot"].get<std::string>());
        }
        expect_conforms_to(sd, x["conformsTo"]);
    }
}

TEST(StorageDescriptionModel, RejectsInvalidDocuments) {
    const auto f = fixture("responses/storage-description.json");
    EXPECT_THROW(StorageDescription::from_json(f["invalid"]["notStorage"], "https://storage.example/"), ProtocolError);
    const auto no_root = StorageDescription::from_json(f["invalid"]["noRoot"], "https://storage.example/");
    EXPECT_THROW(no_root.storage_root(), ProtocolError);
}

TEST(ContainerPageModel, ParsesPaginatedContainer) {
    const auto f = fixture("responses/container-page.json");
    const auto page = ContainerPage::from_response(response_from_fixture(f));
    const auto& e = f["expected"];
    EXPECT_EQ(page.id, e["id"].get<std::string>());
    EXPECT_EQ(page.is_container(), e["isContainer"].get<bool>());
    EXPECT_EQ(page.total_items, e["totalItems"].get<std::int64_t>());
    EXPECT_EQ(page.metadata.etag, e["etag"].get<std::string>());
    EXPECT_EQ(page.metadata.linkset, opt(e["linkset"]));
    EXPECT_EQ(page.metadata.parent, opt(e["parent"]));
    EXPECT_EQ(page.metadata.storage, opt(e["storage"]));
    EXPECT_TRUE(page.metadata.is_container());
    EXPECT_EQ(page.first, opt(e["first"]));
    EXPECT_EQ(page.next, opt(e["next"]));
    EXPECT_EQ(page.prev, opt(e["prev"]));
    EXPECT_EQ(page.last, opt(e["last"]));
    ASSERT_EQ(page.items.size(), e["items"].size());
    for (std::size_t i = 0; i < page.items.size(); ++i) {
        const auto& item = page.items[i];
        const auto& x = e["items"][i];
        SCOPED_TRACE(item.id);
        EXPECT_EQ(item.id, x["id"].get<std::string>());
        EXPECT_EQ(item.is_container(), x["isContainer"].get<bool>());
        EXPECT_EQ(item.is_data_resource(), x["isDataResource"].get<bool>());
        EXPECT_EQ(item.format, opt(x["format"]));
        if (x["size"].is_null())
            EXPECT_FALSE(item.size);
        else
            EXPECT_EQ(item.size, x["size"].get<std::int64_t>());
        ASSERT_EQ(item.representations.size(), x["representations"].size());
        for (std::size_t j = 0; j < item.representations.size(); ++j) {
            const auto& rep = item.representations[j];
            const auto& y = x["representations"][j];
            EXPECT_EQ(rep.format, y["format"].get<std::string>());
            EXPECT_EQ(rep.size, opt_int(y["size"]));
        }
        if (x.contains("modified")) {
            if (x["modified"].is_null()) {
                EXPECT_FALSE(item.modified);
            } else {
                ASSERT_TRUE(item.modified);
                EXPECT_EQ(format_rfc3339(*item.modified), x["modified"].get<std::string>());
            }
        }
        if (x.contains("modifiedRaw")) {
            EXPECT_EQ(item.modified_raw, x["modifiedRaw"].get<std::string>());
        }
        EXPECT_EQ(item.types, x["types"].get<std::vector<std::string>>());
        if (x.contains("hasType")) {
            EXPECT_TRUE(item.has_type(x["hasType"].get<std::string>()));
        }
        // Exposed metadata: nlohmann::json keeps object members sorted, so compare as an object.
        nlohmann::json properties = nlohmann::json::object();
        for (const auto& [iri, value] : item.properties) properties[iri] = value;
        EXPECT_EQ(properties, x["properties"]);
        for (auto p = x["properties"].begin(); p != x["properties"].end(); ++p)
            EXPECT_EQ(item.property(p.key()), p.value()) << p.key();
        EXPECT_FALSE(item.property("http://purl.org/dc/terms/description"));
        EXPECT_EQ(item.property("id"), item.raw["id"]);
    }
}

TEST(ResourceMetadataModel, OwnLinksOnly) {
    const auto f = fixture("responses/resource-metadata.json");
    for (const auto& c : f["cases"]) {
        SCOPED_TRACE(c["name"].get<std::string>());
        const auto meta = ResourceMetadata::from_response(response_from_fixture(c));
        const auto& e = c["expected"];
        EXPECT_EQ(meta.linkset, opt(e["linkset"]));
        EXPECT_EQ(meta.described_by, opt(e["describedBy"]));
        EXPECT_EQ(meta.parent, opt(e["parent"]));
        EXPECT_EQ(meta.storage, opt(e["storage"]));
        EXPECT_EQ(meta.types, e["types"].get<std::vector<std::string>>());
        EXPECT_EQ(meta.is_container(), e["isContainer"].get<bool>());
        EXPECT_EQ(meta.is_data_resource(), e["isDataResource"].get<bool>());
        EXPECT_EQ(meta.links.size(), e["linkCount"].get<std::size_t>());
        for (auto it = e["link"].begin(); it != e["link"].end(); ++it) {
            const auto link = meta.link(it.key());
            EXPECT_EQ(link ? std::optional<std::string>(link->href) : std::nullopt, opt(it.value())) << it.key();
        }
        for (auto it = e["links"].begin(); it != e["links"].end(); ++it) {
            std::vector<std::string> hrefs;
            for (const auto& l : meta.links_with(it.key())) hrefs.push_back(l.href);
            EXPECT_EQ(hrefs, it.value().get<std::vector<std::string>>()) << it.key();
        }
    }
}

TEST(ContainerPageModel, ReadsRepresentations) {
    // Sizes are non-negative integers or absent; entries without a string format, or not objects, are skipped.
    const auto item = ContainedResource::from_json(nlohmann::json::parse(R"({"id":"a","type":"DataResource",
        "format":"text/x-ignored","representations":[1,"text/plain",{"format":"text/plain","size":-1},
        {"format":"text/html","size":2.5},{"format":7},{"format":"text/csv","size":"3"},{"format":"application/pdf","size":0}]})"),
                                                   "https://s.example/c/");
    ASSERT_EQ(item.representations.size(), 4u);
    EXPECT_EQ(item.format, "text/plain");
    EXPECT_FALSE(item.size);
    EXPECT_FALSE(item.representations[1].size);
    EXPECT_EQ(item.representations[2].format, "text/csv");
    EXPECT_FALSE(item.representations[2].size);
    EXPECT_EQ(item.representations[3].size, 0);
    // Representations that are all skipped leave none, and no format or size either.
    const auto none = ContainedResource::from_json(nlohmann::json::parse(R"({"id":"b","representations":[{"size":1}]})"),
                                                   "https://s.example/c/");
    EXPECT_TRUE(none.representations.empty());
    EXPECT_FALSE(none.format);
    EXPECT_FALSE(none.size);
    // A null representations member counts as absent: the item's own format and size are read.
    const auto null_reps = ContainedResource::from_json(
        nlohmann::json::parse(R"({"id":"c","representations":null,"format":"text/plain","size":12})"), "https://s.example/c/");
    ASSERT_EQ(null_reps.representations.size(), 1u);
    EXPECT_EQ(null_reps.format, "text/plain");
    EXPECT_EQ(null_reps.size, 12);
}

TEST(ContainerPageModel, ReadsTheMediaTypesOfTheEarlierDrafts) {
    // application/lws+json, the container media type of the drafts before 23 November 2026, is still read.
    auto r = test::make_response(200, {{"Content-Type", "application/lws+json"}},
                                 R"({"id":"/x/","type":"Container","items":[{"id":"a","format":"text/plain","size":3}]})");
    r.url = "https://s.example/x/";
    const auto page = ContainerPage::from_response(r);
    ASSERT_EQ(page.items.size(), 1u);
    EXPECT_EQ(page.items[0].format, "text/plain");
    EXPECT_EQ(page.items[0].size, 3);
    ASSERT_EQ(page.items[0].representations.size(), 1u);
    EXPECT_EQ(page.items[0].representations[0].format, "text/plain");
}

TEST(ContainerPageModel, RejectsNonContainers) {
    auto r = test::make_response(200, {{"Content-Type", std::string(media::lws_jsonld)},
                                       {"Link", "<https://www.w3.org/ns/lws#DataResource>; rel=\"type\""}},
                                 R"({"id":"/x","type":"Container","items":[]})");
    r.url = "https://s.example/x";
    EXPECT_THROW(ContainerPage::from_response(r), ProtocolError);
    auto wrong_media = test::make_response(200, {{"Content-Type", "text/turtle"}}, "<> a <x> .");
    wrong_media.url = "https://s.example/x/";
    EXPECT_THROW(ContainerPage::from_response(wrong_media), ProtocolError);
    auto body_type = test::make_response(200, {{"Content-Type", "application/json; charset=utf-8"}},
                                         R"({"id":"/x","type":"DataResource"})");
    body_type.url = "https://s.example/x";
    EXPECT_THROW(ContainerPage::from_response(body_type), ProtocolError);
    auto ld = test::make_response(200, {{"Content-Type", "application/ld+json"}}, R"({"type":"Container","items":[]})");
    ld.url = "https://s.example/y/";
    const auto page = ContainerPage::from_response(ld);
    EXPECT_EQ(page.id, "https://s.example/y/");
    EXPECT_TRUE(page.items.empty());
}

TEST(LinksetModel, ParsesAndRoundTrips) {
    const auto f = fixture("responses/linkset.json");
    const auto& e = f["expected"];
    auto ls = Linkset::from_json(f["body"]);
    EXPECT_EQ(ls.contexts.size(), e["contexts"].get<std::size_t>());
    EXPECT_EQ(ls.contexts[0].anchor, e["anchor"].get<std::string>());
    EXPECT_EQ(ls.links().size(), e["linkCount"].get<std::size_t>());
    for (auto it = e["targets"].begin(); it != e["targets"].end(); ++it)
        EXPECT_EQ(ls.targets(it.key()), it.value().get<std::vector<std::string>>()) << it.key();
    EXPECT_EQ(ls.to_json(), f["body"]);
    const auto& op = e["afterAdd"]["operation"];
    ls.add(op["anchor"].get<std::string>(), op["rel"].get<std::string>(), op["href"].get<std::string>());
    EXPECT_EQ(ls.targets(op["anchor"].get<std::string>(), "license"),
              e["afterAdd"]["licenseTargets"].get<std::vector<std::string>>());
    ls.remove(op["anchor"].get<std::string>(), "license", std::string_view("https://example.org/license-2"));
    EXPECT_EQ(ls.to_json(), f["body"]);
    ls.remove(op["anchor"].get<std::string>(), "license");
    EXPECT_TRUE(ls.targets("license").empty());
    const auto links = ls.links();
    const auto bob = std::find_if(links.begin(), links.end(), [](const Link& l) { return l.href == "https://id.example/bob"; });
    ASSERT_NE(bob, links.end());
    EXPECT_EQ(bob->params.at("title"), "Bob");
    EXPECT_EQ(bob->params.at("anchor"), "https://storage.example/alice/personalinfo.json");
}

TEST(LinksetModel, MetadataFromResponse) {
    const auto f = fixture("responses/linkset.json");
    const auto meta = ResourceMetadata::from_response(response_from_fixture(f));
    EXPECT_EQ(meta.etag, f["expected"]["etag"].get<std::string>());
    EXPECT_EQ(meta.allow, f["expected"]["allow"].get<std::vector<std::string>>());
    EXPECT_EQ(meta.accept_patch, f["expected"]["acceptPatch"].get<std::vector<std::string>>());
    EXPECT_EQ(meta.media_type(), "application/linkset+json");
}

TEST(NotificationModel, SingleBatchMoveAndInvalid) {
    const auto f = fixture("responses/notification.json");
    for (const char* kind : {"single", "batch", "move"}) {
        SCOPED_TRACE(kind);
        const auto n = parse_notification(f[kind].dump());
        const auto& e = f[std::string(kind) + "Expected"];
        EXPECT_EQ(n.storage, e["storage"].get<std::string>());
        ASSERT_EQ(n.activities.size(), e["activities"].size());
        for (std::size_t i = 0; i < n.activities.size(); ++i) {
            const auto& a = n.activities[i];
            const auto& x = e["activities"][i];
            EXPECT_EQ(a.id, x["id"].get<std::string>());
            EXPECT_EQ(a.types, x["types"].get<std::vector<std::string>>());
            EXPECT_EQ(a.object.id, x["objectId"].get<std::string>());
            if (x.contains("objectTypes")) {
                EXPECT_EQ(a.object.types, x["objectTypes"].get<std::vector<std::string>>());
            }
            if (x.contains("isCreate")) {
                EXPECT_EQ(a.is_create(), x["isCreate"].get<bool>());
            }
            if (x.contains("isUpdate")) {
                EXPECT_EQ(a.is_update(), x["isUpdate"].get<bool>());
            }
            if (x.contains("isDelete")) {
                EXPECT_EQ(a.is_delete(), x["isDelete"].get<bool>());
            }
            if (x.contains("isMove")) {
                EXPECT_EQ(a.is_move(), x["isMove"].get<bool>());
            }
            if (x.contains("target")) {
                EXPECT_EQ(a.target, x["target"].get<std::string>());
            }
            if (x.contains("origin")) {
                EXPECT_EQ(a.origin, x["origin"].get<std::string>());
            }
            if (x.contains("actor")) {
                EXPECT_EQ(a.actor, x["actor"].get<std::string>());
            }
            if (x.contains("published")) {
                EXPECT_EQ(a.published_raw, x["published"].get<std::string>());
            }
            EXPECT_TRUE(a.published.has_value());
        }
    }
    EXPECT_THROW(Notification::from_json(f["invalid"]), ProtocolError);
    EXPECT_THROW(parse_notification("{not json"), ParseError);
}

TEST(MoveModel, PatchesFromFixtures) {
    const auto f = fixture("move.json");
    for (const auto& c : f["patches"]) {
        SCOPED_TRACE(c["name"].get<std::string>());
        const auto linkset = Linkset::from_json(c["linkset"]);
        const auto build = [&] {
            return move_patch(linkset, c["linksetUrl"].get<std::string>(), c["resource"].get<std::string>(),
                              c["destination"].get<std::string>());
        };
        if (c.contains("error")) {
            EXPECT_EQ(c["error"], "ProtocolError");
            EXPECT_THROW(build(), ProtocolError);
        } else {
            EXPECT_EQ(build().to_json(), c["expected"]);
        }
    }
}

TEST(MoveModel, ResponsesFromFixtures) {
    const auto f = fixture("move.json");
    for (const auto& c : f["responses"]) {
        SCOPED_TRACE(c["name"].get<std::string>());
        auto fields = c;
        fields["url"] = c["linksetUrl"];
        if (c["body"].is_null()) fields.erase("body");
        const auto response = response_from_fixture(fields);
        const auto r = MoveResult::from_response(c["resource"].get<std::string>(), c["linksetUrl"].get<std::string>(), response);
        const auto& x = c["expected"];
        EXPECT_EQ(r.status, c["status"].get<int>());
        EXPECT_EQ(r.location, x["location"].get<std::string>());
        EXPECT_EQ(r.linkset, x["linkset"].get<std::string>());
        EXPECT_EQ(r.identifier_preserved, x["identifierPreserved"].get<bool>());
        EXPECT_EQ(r.etag, opt(x["etag"]));
        EXPECT_EQ(r.document.has_value(), !c["body"].is_null());
        EXPECT_EQ(r.metadata.status, c["status"].get<int>());
    }
    // A 200 whose body is not a linkset breaks the specification.
    auto garbage = test::make_response(200, {{"Content-Type", "application/linkset+json"}}, "{not json");
    garbage.url = "https://storage.example/a.txt.meta";
    EXPECT_THROW(MoveResult::from_response("https://storage.example/a.txt", garbage.url, garbage), ProtocolError);
}

namespace {

// The first policy and its first permission of an access document, in the shape of access.json's expectations.
template <typename Doc>
nlohmann::json describe_access(const Doc& doc) {
    const auto& policy = doc.access.at(0);
    const auto& permission = policy.permissions.at(0);
    const auto opt = [](const std::optional<std::string>& v) { return v ? nlohmann::json(*v) : nlohmann::json(nullptr); };
    nlohmann::json targets = nlohmann::json::array();
    for (const auto& t : permission.targets) {
        nlohmann::json refinements = nlohmann::json::array();
        for (const auto& r : t.refinements) refinements.push_back({r.left_operand, r.op});
        targets.push_back({{"collection", t.is_collection()}, {"resource", opt(t.resource)}, {"source", opt(t.source)},
                           {"refinements", refinements}});
    }
    nlohmann::json constraints = nlohmann::json::array();
    for (const auto& c : permission.constraints) constraints.push_back({c.left_operand, c.op});
    return {{"id", opt(doc.id)},
            {"types", doc.types},
            {"storage", doc.storage},
            {"inbox", opt(doc.inbox)},
            {"policyTypes", policy.types},
            {"uid", opt(policy.uid)},
            {"profile", opt(policy.profile)},
            {"actions", permission.actions},
            {"assignee", permission.assignee},
            {"assigner", opt(permission.assigner)},
            {"targets", targets},
            {"constraints", constraints}};
}

}  // namespace

TEST(AccessModel, ParseAndRoundTrip) {
    const auto f = fixture("responses/access.json");
    const auto request = AccessRequest::from_json(f["request"]);
    EXPECT_TRUE(request.has_type("AccessRequest"));
    EXPECT_EQ(describe_access(request), f["expected"]["request"]);
    EXPECT_EQ(request.to_json(), f["request"]);

    const auto grant = AccessGrant::from_json(f["grant"]);
    EXPECT_EQ(describe_access(grant), f["expected"]["grant"]);
    EXPECT_EQ(grant.to_json(), f["grant"]);
    EXPECT_THROW(AccessGrant::from_json(f["request"]), ProtocolError);
    // A malformed document from the server is a protocol error.
    auto no_storage = f["request"];
    no_storage.erase("storage");
    EXPECT_THROW(AccessRequest::from_json(no_storage), ProtocolError);
    auto no_access = f["grant"];
    no_access["access"] = nlohmann::json::array();
    EXPECT_THROW(AccessGrant::from_json(no_access), ProtocolError);
}

TEST(AccessModel, EarlierDrafts) {
    const auto f = fixture("responses/access.json")["earlierDrafts"];
    const auto request = AccessRequest::from_json(f["request"]);
    EXPECT_EQ(describe_access(request), f["expected"]);
    // Written again, it takes the new shape: AccessPolicy gives way to Request, and it gets the profile.
    const auto written = request.to_json();
    EXPECT_EQ(written["access"][0]["type"], nlohmann::json::array({"Request"}));
    EXPECT_EQ(written["access"][0]["profile"], std::string(access::odrl_profile));
    EXPECT_EQ(written["access"][0]["permission"].size(), 1u);
    EXPECT_EQ(written["@context"], nlohmann::json::array({std::string(ns::lws_context), std::string(access::odrl_context)}));
}

TEST(AccessModel, Factories) {
    const auto f = fixture("responses/access.json");
    const auto strings = [](const nlohmann::json& j) { return j.get<std::vector<std::string>>(); };
    for (const auto& x : f["factories"]) {
        const std::string name = x["factory"];
        const auto& arg = x["args"][0];
        Constraint c;
        if (name == "purpose") c = Constraint::purpose(arg);
        else if (name == "purposeAnyOf") c = Constraint::purpose_any_of(strings(arg));
        else if (name == "client") c = Constraint::client(arg);
        else if (name == "notBefore") c = Constraint::not_before(arg);
        else if (name == "notAfter") c = Constraint::not_after(arg);
        else if (name == "format") c = Constraint::format(arg);
        else if (name == "formatAnyOf") c = Constraint::format_any_of(strings(arg));
        else if (name == "type") c = Constraint::type(arg);
        else if (name == "typeAnyOf") c = Constraint::type_any_of(strings(arg));
        else ADD_FAILURE() << "unknown factory " << name;
        EXPECT_EQ(c.to_json(), x["json"]) << name;
    }
}

TEST(AccessModel, BuildAndValidate) {
    const auto f = fixture("responses/access.json");
    // Builder expectation (designated initializers).
    AccessRequest built{
        .storage = "https://storage.example/",
        .inbox = "https://id.example/agent/inbox/",
        .access = {AccessPolicy{
            .uid = "https://id.example/agent/requests/1#policy",
            .permissions = {Permission{
                .actions = {"read", "create"},
                .assignee = "https://id.example/agent",
                .targets = {AccessTarget::collection("https://storage.example/root/projects/")},
                .constraints = {Constraint::purpose("https://purpose.example/collaboration"),
                                Constraint::not_after("2026-06-09T10:00:00Z")},
            }},
        }},
    };
    EXPECT_EQ(built.to_json(), f["request"]);

    const Permission read{.actions = {"read"}, .assignee = "https://id.example/agent",
                          .targets = {AccessTarget::for_resource("https://storage.example/a")}};
    AccessGrant invalid{.storage = "https://storage.example/"};
    EXPECT_THROW(invalid.to_json(), std::invalid_argument);
    AccessGrant no_assigner{.storage = "https://storage.example/", .access = {AccessPolicy{.permissions = {read}}}};
    EXPECT_THROW(no_assigner.to_json(), std::invalid_argument);  // a grant's permissions need an assigner
    auto with_assigner = read;
    with_assigner.assigner = "https://id.example/owner";
    AccessGrant grant{.storage = "https://storage.example/", .access = {AccessPolicy{.permissions = {with_assigner}}}};
    EXPECT_EQ(grant.to_json()["access"][0]["type"], nlohmann::json::array({"Agreement"}));
    AccessRequest request{.storage = "https://storage.example/", .access = {AccessPolicy{.permissions = {read}}}};
    EXPECT_EQ(request.to_json()["access"][0]["permission"][0]["target"], "https://storage.example/a");
    AccessRequest no_permission{.storage = "https://storage.example/", .access = {AccessPolicy{}}};
    EXPECT_THROW(no_permission.to_json(), std::invalid_argument);
    auto no_target = read;
    no_target.targets.clear();
    AccessRequest targetless{.storage = "https://storage.example/", .access = {AccessPolicy{.permissions = {no_target}}}};
    EXPECT_THROW(targetless.to_json(), std::invalid_argument);
    auto no_assignee = read;
    no_assignee.assignee.clear();
    AccessRequest assigneeless{.storage = "https://storage.example/", .access = {AccessPolicy{.permissions = {no_assignee}}}};
    EXPECT_THROW(assigneeless.to_json(), std::invalid_argument);
}

TEST(TypeIndexModel, IndexAndSearchPages) {
    const auto f = fixture("responses/type-index.json");
    const auto index = TypeIndexPage::from_response(response_from_fixture(f["typeIndex"]));
    EXPECT_EQ(index.total_items, f["typeIndex"]["expected"]["totalItems"].get<std::int64_t>());
    EXPECT_EQ(index.types, f["typeIndex"]["expected"]["types"].get<std::vector<std::string>>());
    EXPECT_EQ(index.next, f["typeIndex"]["expected"]["next"].get<std::string>());

    const auto search = ContainerPage::from_response(response_from_fixture(f["search"]), false);
    EXPECT_EQ(search.total_items, f["search"]["expected"]["totalItems"].get<std::int64_t>());
    std::vector<std::string> ids;
    for (const auto& i : search.items) ids.push_back(i.id);
    EXPECT_EQ(ids, f["search"]["expected"]["ids"].get<std::vector<std::string>>());
    EXPECT_EQ(search.id, f["search"]["url"].get<std::string>());  // the body names no id: the page URL stands in
    EXPECT_EQ(search.next, f["search"]["expected"]["next"].get<std::string>());
    EXPECT_TRUE(search.has_type("ContainerPage"));
}

TEST(ProblemDetailsModel, MapsToConflictError) {
    const auto f = fixture("responses/problem-details.json");
    auto resp = response_from_fixture(f);
    resp.url = "https://storage.example/alice/notes/";
    HttpRequest req{.method = "DELETE", .url = resp.url};
    try {
        throw_http_error(req, resp);
        FAIL() << "expected ConflictError";
    } catch (const ConflictError& e) {
        const auto& x = f["expected"];
        EXPECT_EQ(e.status(), 409);
        ASSERT_TRUE(e.problem());
        EXPECT_EQ(e.problem()->type, x["type"].get<std::string>());
        EXPECT_EQ(e.problem()->title, x["title"].get<std::string>());
        EXPECT_EQ(e.problem()->detail, x["detail"].get<std::string>());
        EXPECT_EQ(e.problem()->instance, x["instance"].get<std::string>());
        EXPECT_EQ(e.problem()->status, 409);
        EXPECT_EQ(e.problem()->extensions, x["extension"]);
        EXPECT_NE(std::string(e.what()).find("Container not empty"), std::string::npos);
    }
}

TEST(SubscriptionModel, RequestAndResponse) {
    const auto f = fixture("responses/subscription.json");
    WebhookSubscriptionRequest req{
        .topics = f["input"]["topics"].get<std::vector<std::string>>(),
        .inbox = f["input"]["inbox"].get<std::string>(),
        .expires = f["input"]["expires"].get<std::string>(),
    };
    EXPECT_EQ(req.to_json(), f["expectedRequestBody"]);
    const auto resp = response_from_fixture(f["response"]);
    const auto sub = Subscription::from_json(f["response"]["body"], "https://notification.example/subscriptions",
                                             resp.headers.get("location"));
    EXPECT_EQ(sub.type, f["expected"]["type"].get<std::string>());
    EXPECT_EQ(sub.subscription, f["expected"]["subscription"].get<std::string>());
    EXPECT_EQ(sub.expires, f["expected"]["expires"].get<std::string>());
    EXPECT_THROW((WebhookSubscriptionRequest{.inbox = "x"}.to_json()), std::invalid_argument);
}

TEST(KeysModel, DidKeyVectors) {
    const auto f = fixture("did-key.json");
    for (const auto& v : f["vectors"]) {
        SCOPED_TRACE(v["name"].get<std::string>());
        const auto id = did_key_from_public_jwk(v["publicJwk"]);
        EXPECT_EQ(id.did, v["did"].get<std::string>());
        EXPECT_EQ(id.kid, v["kid"].get<std::string>());
    }
    EXPECT_THROW(did_key_from_public_jwk({{"kty", "RSA"}}), std::invalid_argument);
}

TEST(KeysModel, ControlledIdentifierDocument) {
    const nlohmann::json jwk = {{"kty", "EC"}, {"crv", "P-256"}, {"x", "X"}, {"y", "Y"}, {"d", "secret"}};
    const auto doc = controlled_identifier_document("https://id.example/agent", jwk, "c1f52577");
    EXPECT_EQ(doc["@context"], nlohmann::json::array({"https://www.w3.org/ns/cid/v1"}));
    EXPECT_EQ(doc["id"], "https://id.example/agent");
    const auto& vm = doc["authentication"][0];
    EXPECT_EQ(vm["id"], "https://id.example/agent#c1f52577");
    EXPECT_EQ(vm["type"], "JsonWebKey");
    EXPECT_EQ(vm["controller"], "https://id.example/agent");
    EXPECT_FALSE(vm["publicKeyJwk"].contains("d"));
    EXPECT_EQ(vm["publicKeyJwk"]["kid"], "c1f52577");
    EXPECT_EQ(controlled_identifier_document("did:example:1", jwk, "#k1")["authentication"][0]["id"], "did:example:1#k1");
}
