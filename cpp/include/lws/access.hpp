// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Erich Bremer and the lws-client contributors
//
// Access requests and access grants (lws10-access, the LWS Access Requests and Grants), whose policies
// follow the LWS ODRL Access Profile (lws10-odrl-profile, an ODRL profile since 15 December 2026): each
// policy an ODRL Request (in a request) or Agreement (in a grant) made of permissions. Models are
// aggregates, so C++20 designated initializers work:
//
//     lws::AccessRequest request{
//         .storage = "https://storage.example/",
//         .access = {lws::AccessPolicy{.permissions = {lws::Permission{
//             .actions = {"read"},
//             .assignee = "https://id.example/me",
//             .targets = {lws::AccessTarget::collection("https://storage.example/root/projects/")}}}}}};
#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "lws/constants.hpp"

namespace lws {

/// An ODRL constraint (leftOperand / operator / rightOperand), or a refinement of an asset collection, which
/// has the same shape. A rightOperand that is a URI is a node object {"id": uri}, a plain string an
/// xsd:string, and other values value objects {"@value", "type"}; it is kept as received.
struct Constraint {
    std::string left_operand{};
    std::string op{};  ///< "operator" is a C++ keyword
    nlohmann::json right_operand{};

    /// purpose eq {"id": uri}: the intended use of the access.
    static Constraint purpose(std::string uri);
    static Constraint purpose_any_of(std::vector<std::string> uris);
    /// client eq "id": the client application, by the client identifier in the agent's credential.
    static Constraint client(std::string id);
    /// A refinement: format eq "media/type", the media type of a member of an asset collection.
    static Constraint format(std::string media_type);
    static Constraint format_any_of(std::vector<std::string> media_types);
    /// A refinement: type eq {"id": uri}, a type of a member of an asset collection.
    static Constraint type(std::string uri);
    static Constraint type_any_of(std::vector<std::string> uris);
    /// dateTime gteq {"@value": date_time, "type": "xsd:dateTime"}: the start of the access window.
    static Constraint not_before(std::string date_time);
    /// dateTime lteq {"@value": date_time, "type": "xsd:dateTime"}: the end of the access window.
    static Constraint not_after(std::string date_time);

    nlohmann::json to_json() const;
    static Constraint from_json(const nlohmann::json& json);
};

/// What a permission applies to: one Storage Resource (`resource`; a container as a single resource does
/// not cover its members), or the asset collection of a container (`source`): the container and everything
/// in it that satisfies every refinement.
struct AccessTarget {
    std::optional<std::string> resource{};
    std::optional<std::string> source{};
    std::vector<Constraint> refinements{};

    /// A single Storage Resource.
    static AccessTarget for_resource(std::string uri);
    /// The asset collection of a container, narrowed by refinements.
    static AccessTarget collection(std::string container, std::vector<Constraint> refinements = {});
    /// True for an asset collection.
    bool is_collection() const noexcept { return source.has_value(); }

    /// The URI string of a single resource, or {"type": "AssetCollection", "source", "refinement"?}.
    nlohmann::json to_json() const;
    /// A target value, or none when it is neither a string nor an AssetCollection with a string source.
    static std::optional<AccessTarget> from_json(const nlohmann::json& json);
};

/// An ODRL permission: what may be done (`actions`), by whom (`assignee`), to what (`targets`).
struct Permission {
    std::vector<std::string> actions{};    ///< read / modify / create / delete
    std::string assignee{};                ///< agent URI, or access::public_agent
    std::optional<std::string> assigner{};  ///< the party granting access (REQUIRED in a grant)
    std::vector<AccessTarget> targets{};    ///< one or more
    std::vector<Constraint> constraints{};
    nlohmann::json extra = nlohmann::json::object();  ///< additional members, preserved

    /// Validates (an assigner too when `grant`); throws std::invalid_argument.
    nlohmann::json to_json(bool grant = false) const;
    static Permission from_json(const nlohmann::json& json);
};

/// One access policy (an entry of the "access" array): an ODRL Request (in a request) or Agreement (in a
/// grant). A policy of the drafts before 15 December 2026 (type AccessPolicy, with its own action, assignee,
/// target and constraint) reads as one permission whose targets are its target.value URIs, and is written
/// again in the new shape.
struct AccessPolicy {
    std::vector<std::string> types{};      ///< empty: Request or Agreement when written
    std::optional<std::string> uid{};
    std::optional<std::string> profile{};  ///< none: access::odrl_profile when written
    std::vector<Permission> permissions{};
    nlohmann::json extra = nlohmann::json::object();  ///< additional members, preserved

    /// Validates; throws std::invalid_argument. `grant` makes it an Agreement whose permissions need an assigner.
    nlohmann::json to_json(bool grant = false) const;
    static AccessPolicy from_json(const nlohmann::json& json);
};

/// A request by an agent for access to resources.
struct AccessRequest {
    std::optional<std::string> id{};  ///< the document's URL, as read from a service
    std::vector<std::string> types = {std::string(lws::access::type_access_request)};
    std::string storage{};
    std::optional<std::string> inbox{};
    std::vector<AccessPolicy> access{};
    nlohmann::json extra = nlohmann::json::object();  ///< additional members, preserved

    bool has_type(std::string_view type) const noexcept;
    /// JSON-LD serialisation (with both contexts). Validates required members; throws std::invalid_argument.
    nlohmann::json to_json() const;
    static AccessRequest from_json(const nlohmann::json& json);
};

/// An authorization by a storage controller granting access to resources.
struct AccessGrant {
    std::optional<std::string> id{};  ///< the document's URL, as read from a service
    std::vector<std::string> types = {std::string(lws::access::type_access_grant)};
    std::string storage{};
    std::optional<std::string> inbox{};
    std::vector<AccessPolicy> access{};
    nlohmann::json extra = nlohmann::json::object();  ///< additional members, preserved

    bool has_type(std::string_view type) const noexcept;
    /// JSON-LD serialisation (with both contexts). Validates required members, an assigner on every
    /// permission included; throws std::invalid_argument.
    nlohmann::json to_json() const;
    static AccessGrant from_json(const nlohmann::json& json);
};

}  // namespace lws
