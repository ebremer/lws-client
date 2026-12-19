// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Erich Bremer and the lws-client contributors
//
// Shared constants of the W3C Linked Web Storage protocol (lws10-core and companion specs,
// as of 2026-12-18). See design/client-api.md §2.
#pragma once

#include <string_view>

namespace lws {

/// Namespaces and JSON-LD contexts.
namespace ns {
inline constexpr std::string_view lws = "https://www.w3.org/ns/lws#";
inline constexpr std::string_view lws_context = "https://www.w3.org/ns/lws/v1";
/// The "LWS profile": the media type parameter profile="…" of JSON-LD in the LWS profile
/// (media::lws_jsonld), and of an RDF representation isomorphic to it.
inline constexpr std::string_view lws_profile = "https://www.w3.org/ns/lws/v1";
inline constexpr std::string_view cid_context = "https://www.w3.org/ns/cid/v1";
inline constexpr std::string_view activitystreams_context = "https://www.w3.org/ns/activitystreams";
}  // namespace ns

/// Link relation types used by LWS.
namespace rel {
inline constexpr std::string_view storage = "https://www.w3.org/ns/lws#storage";
inline constexpr std::string_view linkset = "linkset";
inline constexpr std::string_view up = "up";
inline constexpr std::string_view type = "type";
inline constexpr std::string_view first = "first";
inline constexpr std::string_view next = "next";
inline constexpr std::string_view prev = "prev";
inline constexpr std::string_view last = "last";
/// The resource's auxiliary description resource (lws10-core "Metadata", #323).
inline constexpr std::string_view describedby = "describedby";
}  // namespace rel

/// Resource type IRIs (the short terms "Container", "DataResource", "StorageResource" are equivalent).
namespace types {
inline constexpr std::string_view container = "https://www.w3.org/ns/lws#Container";
inline constexpr std::string_view data_resource = "https://www.w3.org/ns/lws#DataResource";
inline constexpr std::string_view storage_resource = "https://www.w3.org/ns/lws#StorageResource";
inline constexpr std::string_view storage = "https://www.w3.org/ns/lws#Storage";
}  // namespace types

/// Media types.
namespace media {
/// JSON-LD in the LWS profile (lws10-core since 23 November 2026, #307): containers, subscriptions,
/// webhook deliveries, access requests and grants, index pages.
inline constexpr std::string_view lws_jsonld = "application/ld+json; profile=\"https://www.w3.org/ns/lws/v1\"";
/// A controlled identifier document (CID 1.0): the storage description (#306).
inline constexpr std::string_view cid = "application/cid";
/// Deprecated: the media type of lws_jsonld's documents in the drafts before 23 November 2026, still read.
inline constexpr std::string_view lws_json = "application/lws+json";
/// Deprecated: the storage description's media type in the drafts before 23 November 2026, still read.
inline constexpr std::string_view lws_cid = "application/lws+cid";
inline constexpr std::string_view linkset_json = "application/linkset+json";
/// Turtle: the media type every description resource is available in (lws10-core, #323).
inline constexpr std::string_view turtle = "text/turtle";
inline constexpr std::string_view json_patch = "application/json-patch+json";
inline constexpr std::string_view lws_query_json = "application/lws-query+json";
inline constexpr std::string_view ld_json = "application/ld+json";
inline constexpr std::string_view json = "application/json";
inline constexpr std::string_view problem_json = "application/problem+json";
inline constexpr std::string_view form = "application/x-www-form-urlencoded";
inline constexpr std::string_view text_plain = "text/plain";
inline constexpr std::string_view octet_stream = "application/octet-stream";
}  // namespace media

/// Service types found in a storage description's "service" array.
namespace service {
inline constexpr std::string_view storage_root = "StorageRoot";
inline constexpr std::string_view notification = "NotificationService";
inline constexpr std::string_view access_request = "AccessRequestService";
inline constexpr std::string_view access_grant = "AccessGrantService";
inline constexpr std::string_view type_index = "TypeIndexService";
inline constexpr std::string_view type_search = "TypeSearchService";
}  // namespace service

/// Capability types found in a storage description's "capability" array.
namespace capability {
inline constexpr std::string_view move_resource = "MoveResource";
/// The storage's container listings carry properties from members' description resources (lws10-core, #323).
inline constexpr std::string_view exposed_metadata = "ExposedMetadata";
}  // namespace capability

/// Specifications, the `conformsTo` of a storage description's services and capabilities (lws10-core
/// "Specification Versions"). A later version of a specification has another URI. The access services'
/// is access::odrl_profile.
namespace spec {
/// lws10-core, which a StorageRoot service names.
inline constexpr std::string_view core = "https://www.w3.org/TR/lws10-core/";
/// The webhook notification suite, which a NotificationService that supports WebhookSubscription names.
inline constexpr std::string_view webhook = "https://www.w3.org/TR/lws10-notifications-webhook/";
}  // namespace spec

/// Notification subscription types.
namespace subscription {
inline constexpr std::string_view webhook = "WebhookSubscription";
}  // namespace subscription

/// OAuth 2.0 token exchange and authentication suite identifiers.
namespace oauth {
inline constexpr std::string_view grant_type_token_exchange = "urn:ietf:params:oauth:grant-type:token-exchange";
inline constexpr std::string_view token_type_id_token = "urn:ietf:params:oauth:token-type:id_token";
inline constexpr std::string_view token_type_saml2 = "urn:ietf:params:oauth:token-type:saml2";
inline constexpr std::string_view token_type_jwt = "urn:ietf:params:oauth:token-type:jwt";
inline constexpr std::string_view token_type_access_token = "urn:ietf:params:oauth:token-type:access_token";
inline constexpr std::string_view well_known_lws_configuration = "/.well-known/lws-configuration";
/// Protected resource metadata (RFC 9728 §3).
inline constexpr std::string_view well_known_oauth_protected_resource = "/.well-known/oauth-protected-resource";
inline constexpr std::string_view openid_provider_service = "https://www.w3.org/ns/lws#OpenIdProvider";
}  // namespace oauth

/// Access requests and grants (ODRL-based Access Profile).
namespace access {
/// The LWS ODRL Access Profile (lws10-odrl-profile): a policy's `profile`, and the access services' `conformsTo`.
inline constexpr std::string_view odrl_profile = "https://www.w3.org/TR/lws10-odrl-profile/";
/// The JSON-LD context of the LWS ODRL Access Profile.
inline constexpr std::string_view odrl_context = "https://www.w3.org/ns/lws/odrl/v1";
/// The access profile of the drafts before 15 December 2026 (deprecated: use odrl_profile).
inline constexpr std::string_view profile = "https://www.w3.org/ns/lws#AccessProfile";
inline constexpr std::string_view type_access_request = "AccessRequest";
inline constexpr std::string_view type_access_grant = "AccessGrant";
/// An ODRL policy in an access request.
inline constexpr std::string_view type_request = "Request";
/// An ODRL policy in an access grant.
inline constexpr std::string_view type_agreement = "Agreement";
/// A container target with its members.
inline constexpr std::string_view type_asset_collection = "AssetCollection";
/// The policy type of the drafts before 15 December 2026 (deprecated, still read).
inline constexpr std::string_view type_access_policy = "AccessPolicy";
/// The datatype of a dateTime constraint's right operand.
inline constexpr std::string_view xsd_date_time = "xsd:dateTime";
inline constexpr std::string_view action_read = "read";
inline constexpr std::string_view action_modify = "modify";
inline constexpr std::string_view action_create = "create";
inline constexpr std::string_view action_delete = "delete";
inline constexpr std::string_view operand_client = "client";
inline constexpr std::string_view operand_format = "format";
inline constexpr std::string_view operand_type = "type";
inline constexpr std::string_view operand_purpose = "purpose";
inline constexpr std::string_view operand_date_time = "dateTime";
inline constexpr std::string_view operator_eq = "eq";
inline constexpr std::string_view operator_is_any_of = "isAnyOf";
inline constexpr std::string_view operator_gteq = "gteq";
inline constexpr std::string_view operator_lteq = "lteq";
inline constexpr std::string_view public_agent = "http://xmlns.com/foaf/0.1/Agent";
}  // namespace access

/// Prefer header tokens.
namespace prefer {
inline constexpr std::string_view set_linkset = "set-linkset";
inline constexpr std::string_view link_relations = "https://www.w3.org/ns/lws#PreferLinkRelations";
}  // namespace prefer

/// Activity Streams 2.0 activity types used in notifications.
namespace activity {
inline constexpr std::string_view create = "Create";
inline constexpr std::string_view update = "Update";
inline constexpr std::string_view remove = "Delete";
inline constexpr std::string_view move = "Move";
}  // namespace activity

/// Returns true if two type values denote the same type, treating `Term`, `lws:Term` and
/// `https://www.w3.org/ns/lws#Term` as equal (design/client-api.md §2 "Type matching").
bool type_matches(std::string_view actual, std::string_view expected) noexcept;

}  // namespace lws
