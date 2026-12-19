// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Erich Bremer and the lws-client contributors
//
// End-to-end interop scenario (conformance/scenario.md) against the mock server in
// testing/mock-server. Skipped unless LWS_TEST_SERVER is set, e.g.
//   node testing/mock-server/server.mjs --port 8787
//   LWS_TEST_SERVER=http://localhost:8787 ctest

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdlib>

#include "test_support.hpp"

using namespace lws;

namespace {
[[maybe_unused]] std::string test_server() {
    const char* env = std::getenv("LWS_TEST_SERVER");
    std::string base = env ? env : "";
    while (!base.empty() && base.back() == '/') base.pop_back();
    return base;
}
[[maybe_unused]] bool contains(const std::vector<std::string>& v, const std::string& x) { return std::find(v.begin(), v.end(), x) != v.end(); }
[[maybe_unused]] const std::string kDctTitle = "http://purl.org/dc/terms/title";
[[maybe_unused]] const std::string kCcBy = "https://creativecommons.org/licenses/by/4.0/";
}  // namespace

#if LWS_WITH_CURL && LWS_WITH_OPENSSL

TEST(Interop, Scenario) {
    const std::string base = test_server();
    if (base.empty()) GTEST_SKIP() << "set LWS_TEST_SERVER to run the interop scenario";

    // 1. Authenticate + discover
    auto creds = SelfSignedCredentials::did_key(PrivateKey::generate(KeyAlgorithm::ES256));
    auto authenticator = std::make_shared<TokenExchangeAuthenticator>(creds);
    ClientOptions options;
    options.authenticator = authenticator;
    Client client(options);
    const auto sd = client.discover_storage(base + "/root/");
    EXPECT_EQ(sd.id, base + "/");
    EXPECT_EQ(sd.storage_root(), base + "/root/");
    ASSERT_NE(sd.notification_service(), nullptr);
    ASSERT_NE(sd.access_request_service(), nullptr);
    ASSERT_NE(sd.access_grant_service(), nullptr);
    ASSERT_NE(sd.type_index_service(), nullptr);
    ASSERT_NE(sd.type_search_service(), nullptr);
    const auto move_capability = sd.move_capability();
    ASSERT_TRUE(move_capability);
    EXPECT_TRUE(move_capability->moves_data_resources());
    EXPECT_TRUE(move_capability->moves_containers());
    EXPECT_EQ(move_capability->preserves_identifier, false);
    const auto exposed = sd.exposed_metadata_capability();
    ASSERT_TRUE(exposed);
    EXPECT_TRUE(exposed->exposes(kDctTitle));
    const std::vector<std::string> core{std::string(spec::core)};
    ASSERT_NE(sd.service(service::storage_root), nullptr);
    EXPECT_EQ(sd.service(service::storage_root)->conforms_to(), core);
    EXPECT_EQ(move_capability->conforms_to, core);
    EXPECT_EQ(sd.notification_service()->conforms_to(), std::vector<std::string>{std::string(spec::webhook)});
    // The first authenticated request went through the protected resource metadata (RFC 9728).
    const auto tokens = authenticator->cached_tokens();
    ASSERT_EQ(tokens.size(), 1u);
    EXPECT_EQ(tokens[0].storage, base + "/");
    EXPECT_EQ(tokens[0].issuer, base);

    // 2. Container
    const auto millis = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::system_clock::now().time_since_epoch()).count();
    const std::string name = "interop-cpp-" + std::to_string(millis);
    const auto C = client.create_container(sd.storage_root(), {.slug = name}).location;
    EXPECT_TRUE(C.starts_with(base + "/root/"));

    // 3. Text resource
    const auto H = client.create(C, "Hello, LWS!", "text/plain", {.slug = "hello.txt"}).location;

    // 4. Read
    const auto h = client.read(H);
    EXPECT_EQ(h.text(), "Hello, LWS!");
    ASSERT_TRUE(h.etag);
    EXPECT_TRUE(h.is_data_resource());
    EXPECT_EQ(h.parent, C);
    EXPECT_TRUE(h.linkset);
    EXPECT_TRUE(h.described_by);
    EXPECT_EQ(h.storage, base + "/");

    // 5. Conditional read
    EXPECT_TRUE(client.read(H, {.if_none_match = h.etag}).not_modified);

    // 6. Update + stale ETag
    client.update(H, "Hello again", "text/plain", {.if_match = h.etag});
    EXPECT_EQ(client.read(H).text(), "Hello again");
    EXPECT_THROW(client.update(H, "nope", "text/plain", {.if_match = h.etag}), PreconditionFailedError);

    // 7. JSON + JSON Patch
    CreateOptions profile_opts;
    profile_opts.slug = "profile.json";
    profile_opts.types = {"https://schema.org/Person"};
    const auto P = client.create_json(C, {{"name", "Alice"}, {"age", 30}}, profile_opts).location;
    client.patch(P, JsonPatch{}.replace("/age", 31).add("/city", "Boston"));
    EXPECT_EQ(client.read(P).json(), (nlohmann::json{{"name", "Alice"}, {"age", 31}, {"city", "Boston"}}));

    // 8. Linkset and description
    const auto ls = client.read_linkset(P);
    ASSERT_FALSE(ls.linkset.contexts.empty());
    client.patch_linkset(ls.url, JsonPatch{}.add("/linkset/0/license", nlohmann::json::array({{{"href", kCcBy}}})),
                         {.if_match = ls.etag});
    EXPECT_TRUE(contains(client.read_linkset(P).linkset.targets("license"), kCcBy));
    const auto license = client.head(P).link("license");
    ASSERT_TRUE(license);
    EXPECT_EQ(license->href, kCcBy);
    const auto description = client.description_url(H);
    EXPECT_EQ(std::optional<std::string>(description), h.described_by);
    client.update(description, "<" + H + "> <" + kDctTitle + "> \"Greeting\" .\n", media::turtle);
    const auto d = client.read_description(H);
    EXPECT_EQ(d.media_type(), "text/turtle");
    EXPECT_NE(d.text().find("Greeting"), std::string::npos);

    // 9. Pagination
    for (int i = 0; i < 6; ++i)
        client.create(C, "item " + std::to_string(i), "text/plain", {.slug = "item-" + std::to_string(i) + ".txt"});
    const auto first = client.read_container(C);
    EXPECT_EQ(first.total_items, 8);
    EXPECT_TRUE(first.next);
    std::vector<std::string> ids;
    std::optional<nlohmann::json> title;
    for (const auto& item : client.list_container(C)) {
        ids.push_back(item.id);
        if (item.id == H) title = item.property(kDctTitle);
    }
    EXPECT_EQ(ids.size(), 8u);
    EXPECT_TRUE(contains(ids, H));
    EXPECT_TRUE(contains(ids, P));
    EXPECT_EQ(title, nlohmann::json("Greeting"));  // exposed metadata

    // 10. Type index / search
    const auto index = sd.type_index_service()->service_endpoint;
    const auto search = sd.type_search_service()->service_endpoint;
    EXPECT_TRUE(contains(client.list_types(index).to_vector(), "https://schema.org/Person"));
    std::vector<std::string> found;
    for (const auto& r : client.search_all(search, TypeQuery::of_types({"https://schema.org/Person"}))) found.push_back(r.id);
    EXPECT_TRUE(contains(found, P));
    EXPECT_TRUE(contains(client.accepted_query_formats(search), "application/lws-query+json"));

    // 11. Notifications (no local listener in the C++ test: subscribe / list / get / unsubscribe)
    const auto sub = client.subscribe(sd, {.topics = {C}, .inbox = "http://127.0.0.1:9/inbox"});
    EXPECT_EQ(sub.type, "WebhookSubscription");
    std::vector<std::string> subs;
    for (const auto& s : client.list_subscriptions(sd.notification_service()->service_endpoint)) subs.push_back(s.id);
    EXPECT_TRUE(contains(subs, sub.subscription));
    EXPECT_FALSE(client.get_subscription(sub.subscription).subscription.empty());
    client.unsubscribe(sub.subscription);

    // 12. Access requests / grants (ODRL policies of the LWS ODRL Access Profile)
    const Permission permission{
        .actions = {"read"},
        .assignee = creds->agent_id(),
        .targets = {AccessTarget::collection(C)},
        .constraints = {Constraint::purpose("https://purpose.example/collaboration")},
    };
    const auto request_url = client.request_access(sd.access_request_service()->service_endpoint,
                                                   {.storage = sd.id, .access = {AccessPolicy{.permissions = {permission}}}});
    const auto request = client.get_access_request(request_url);
    EXPECT_EQ(request.storage, sd.id);
    ASSERT_EQ(request.access.size(), 1u);
    EXPECT_EQ(request.access[0].profile, std::string(access::odrl_profile));
    ASSERT_EQ(request.access[0].permissions.size(), 1u);
    EXPECT_EQ(request.access[0].permissions[0].assignee, creds->agent_id());
    ASSERT_EQ(request.access[0].permissions[0].targets.size(), 1u);
    EXPECT_EQ(request.access[0].permissions[0].targets[0].source, C);
    std::vector<std::string> requests;
    for (const auto& r : client.list_access_requests(sd.access_request_service()->service_endpoint)) requests.push_back(r.id);
    EXPECT_TRUE(contains(requests, request_url));
    auto agreed = permission;
    agreed.assigner = creds->agent_id();
    const auto grant_url = client.grant_access(sd.access_grant_service()->service_endpoint,
                                               {.storage = sd.id, .access = {AccessPolicy{.permissions = {agreed}}}});
    const auto grant = client.get_access_grant(grant_url);
    EXPECT_EQ(grant.access.at(0).types, std::vector<std::string>{"Agreement"});
    EXPECT_EQ(grant.access.at(0).permissions.at(0).actions, std::vector<std::string>{"read"});
    client.revoke_access_grant(grant_url);
    client.cancel_access_request(request_url);

    // 13. Move
    const auto D = client.create_container(C, {.slug = "archive"}).location;
    const auto M = client.create(C, "Move me", "text/plain", {.slug = "move-me.txt"}).location;
    const auto moved = client.move(M, D);
    EXPECT_EQ(moved.location, D + "move-me.txt");
    EXPECT_FALSE(moved.identifier_preserved);
    EXPECT_EQ(moved.linkset, moved.location + ".meta");
    EXPECT_EQ(client.read(moved.location).text(), "Move me");
    std::vector<std::string> archived;
    for (const auto& item : client.list_container(D)) archived.push_back(item.id);
    EXPECT_TRUE(contains(archived, moved.location));
    std::vector<std::string> remaining;
    for (const auto& item : client.list_container(C)) remaining.push_back(item.id);
    EXPECT_FALSE(contains(remaining, M));
    EXPECT_THROW(client.move(C, D), ConflictError);

    // 14. Delete
    EXPECT_THROW(client.remove(C), ConflictError);
    client.remove(C, {.recursive = true});
    EXPECT_THROW(client.read(H), NotFoundError);
}

TEST(Interop, Ed25519Credentials) {
    const std::string base = test_server();
    if (base.empty()) GTEST_SKIP() << "set LWS_TEST_SERVER to run the interop scenario";
    ClientOptions options;
    options.authenticator = std::make_shared<TokenExchangeAuthenticator>(
        SelfSignedCredentials::did_key(PrivateKey::generate(KeyAlgorithm::EdDSA)));
    Client client(options);
    const auto page = client.read_container(base + "/root/");
    EXPECT_TRUE(page.is_container());
}

#else
TEST(Interop, Scenario) { GTEST_SKIP() << "requires LWS_WITH_CURL and LWS_WITH_OPENSSL"; }
#endif
