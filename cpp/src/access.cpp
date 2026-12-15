// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Erich Bremer and the lws-client contributors

#include "lws/access.hpp"

#include <algorithm>
#include <stdexcept>

#include "lws/errors.hpp"
#include "lws/models.hpp"

namespace lws {
namespace {

constexpr std::string_view odrl_ns = "http://www.w3.org/ns/odrl/2/";

std::optional<std::string> string_member(const nlohmann::json& j, const char* key) {
    if (!j.is_object()) return std::nullopt;
    auto it = j.find(key);
    if (it == j.end() || !it->is_string()) return std::nullopt;
    return it->get<std::string>();
}

bool contains_type(const std::vector<std::string>& types, std::string_view type) {
    return std::any_of(types.begin(), types.end(), [&](const std::string& t) { return type_matches(t, type); });
}

/// An ODRL term: `Term`, `odrl:Term` or the full IRI.
bool is_odrl_term(std::string_view value, std::string_view term) {
    return value == term || value == std::string(odrl_ns) + std::string(term) || value == "odrl:" + std::string(term);
}

nlohmann::json node(std::string uri) { return {{"id", std::move(uri)}}; }

nlohmann::json nodes(const std::vector<std::string>& uris) {
    nlohmann::json out = nlohmann::json::array();
    for (const auto& u : uris) out.push_back(node(u));
    return out;
}

nlohmann::json date_time(std::string value) {
    return {{"@value", std::move(value)}, {"type", std::string(access::xsd_date_time)}};
}

std::vector<Constraint> constraints_from_json(const nlohmann::json& json, const char* key) {
    std::vector<Constraint> out;
    if (!json.is_object()) return out;
    if (auto it = json.find(key); it != json.end() && it->is_array())
        for (const auto& c : *it) out.push_back(Constraint::from_json(c));
    return out;
}

nlohmann::json constraints_to_json(const std::vector<Constraint>& list) {
    nlohmann::json out = nlohmann::json::array();
    for (const auto& c : list) out.push_back(c.to_json());
    return out;
}

/// The members of `json` other than `known`, kept for the round trip.
nlohmann::json extra_members(const nlohmann::json& json, std::initializer_list<std::string_view> known) {
    nlohmann::json extra = nlohmann::json::object();
    for (auto m = json.begin(); m != json.end(); ++m) {
        if (std::find(known.begin(), known.end(), m.key()) == known.end()) extra[m.key()] = m.value();
    }
    return extra;
}

template <typename Doc>
nlohmann::json document_to_json(const Doc& doc, std::string_view required_type, bool grant) {
    if (!contains_type(doc.types, required_type))
        throw std::invalid_argument("access document type must include " + std::string(required_type));
    if (doc.storage.empty()) throw std::invalid_argument("access document needs a storage");
    if (doc.access.empty()) throw std::invalid_argument("access document needs at least one access policy");
    nlohmann::json j = doc.extra.is_object() ? doc.extra : nlohmann::json::object();
    // JSON-LD in the LWS profile, with the context of the LWS ODRL Access Profile (lws10-odrl-profile).
    j["@context"] = nlohmann::json::array({std::string(ns::lws_context), std::string(access::odrl_context)});
    if (doc.id) j["id"] = *doc.id;
    j["type"] = doc.types;
    if (doc.inbox) j["inbox"] = *doc.inbox;
    j["storage"] = doc.storage;
    nlohmann::json policies = nlohmann::json::array();
    for (const auto& p : doc.access) policies.push_back(p.to_json(grant));
    j["access"] = std::move(policies);
    return j;
}

template <typename Doc>
Doc document_from_json(const nlohmann::json& json, std::string_view required_type) {
    if (!json.is_object()) throw ProtocolError("access document is not a JSON object");
    Doc doc;
    doc.types = json_types(json.value("type", nlohmann::json()));
    if (!contains_type(doc.types, required_type))
        throw ProtocolError("document type does not include " + std::string(required_type));
    doc.id = string_member(json, "id");
    doc.storage = string_member(json, "storage").value_or("");
    doc.inbox = string_member(json, "inbox");
    if (auto it = json.find("access"); it != json.end()) {
        if (it->is_array()) {
            for (const auto& p : *it) doc.access.push_back(AccessPolicy::from_json(p));
        } else if (it->is_object()) {
            doc.access.push_back(AccessPolicy::from_json(*it));
        }
    }
    // A document from the server must be one the model can hold: its fault otherwise, not the caller's.
    if (doc.storage.empty()) throw ProtocolError(std::string(required_type) + " has no storage");
    if (doc.access.empty()) throw ProtocolError(std::string(required_type) + " has no access policies");
    doc.extra = extra_members(json, {"@context", "id", "type", "storage", "inbox", "access"});
    return doc;
}

}  // namespace

Constraint Constraint::purpose(std::string uri) {
    return {std::string(access::operand_purpose), std::string(access::operator_eq), node(std::move(uri))};
}
Constraint Constraint::purpose_any_of(std::vector<std::string> uris) {
    return {std::string(access::operand_purpose), std::string(access::operator_is_any_of), nodes(uris)};
}
Constraint Constraint::client(std::string id) {
    return {std::string(access::operand_client), std::string(access::operator_eq), std::move(id)};
}
Constraint Constraint::format(std::string media_type) {
    return {std::string(access::operand_format), std::string(access::operator_eq), std::move(media_type)};
}
Constraint Constraint::format_any_of(std::vector<std::string> media_types) {
    return {std::string(access::operand_format), std::string(access::operator_is_any_of), std::move(media_types)};
}
Constraint Constraint::type(std::string uri) {
    return {std::string(access::operand_type), std::string(access::operator_eq), node(std::move(uri))};
}
Constraint Constraint::type_any_of(std::vector<std::string> uris) {
    return {std::string(access::operand_type), std::string(access::operator_is_any_of), nodes(uris)};
}
Constraint Constraint::not_before(std::string value) {
    return {std::string(access::operand_date_time), std::string(access::operator_gteq), date_time(std::move(value))};
}
Constraint Constraint::not_after(std::string value) {
    return {std::string(access::operand_date_time), std::string(access::operator_lteq), date_time(std::move(value))};
}

nlohmann::json Constraint::to_json() const {
    if (left_operand.empty() || op.empty()) throw std::invalid_argument("constraint needs leftOperand and operator");
    return {{"leftOperand", left_operand}, {"operator", op}, {"rightOperand", right_operand}};
}

Constraint Constraint::from_json(const nlohmann::json& json) {
    Constraint c;
    c.left_operand = string_member(json, "leftOperand").value_or("");
    c.op = string_member(json, "operator").value_or("");
    if (json.is_object() && json.contains("rightOperand")) c.right_operand = json["rightOperand"];
    return c;
}

AccessTarget AccessTarget::for_resource(std::string uri) {
    AccessTarget t;
    t.resource = std::move(uri);
    return t;
}

AccessTarget AccessTarget::collection(std::string container, std::vector<Constraint> refinements) {
    AccessTarget t;
    t.source = std::move(container);
    t.refinements = std::move(refinements);
    return t;
}

nlohmann::json AccessTarget::to_json() const {
    if (source) {
        nlohmann::json j = {{"type", std::string(access::type_asset_collection)}, {"source", *source}};
        if (!refinements.empty()) j["refinement"] = constraints_to_json(refinements);
        return j;
    }
    if (!resource || resource->empty()) throw std::invalid_argument("an access target needs a resource or a source container");
    return *resource;
}

std::optional<AccessTarget> AccessTarget::from_json(const nlohmann::json& json) {
    if (json.is_string()) return for_resource(json.get<std::string>());
    if (!json.is_object()) return std::nullopt;
    const auto types = json_types(json.value("type", nlohmann::json()));
    const bool collection_type = std::any_of(types.begin(), types.end(), [](const std::string& t) {
        return is_odrl_term(t, access::type_asset_collection);
    });
    auto source = string_member(json, "source");
    if (!collection_type || !source) return std::nullopt;
    return collection(std::move(*source), constraints_from_json(json, "refinement"));
}

nlohmann::json Permission::to_json(bool grant) const {
    if (actions.empty()) throw std::invalid_argument("a permission needs at least one action");
    if (assignee.empty()) throw std::invalid_argument("a permission needs an assignee");
    if (grant && (!assigner || assigner->empty()))
        throw std::invalid_argument("a permission of an access grant needs an assigner");
    if (targets.empty()) throw std::invalid_argument("a permission needs at least one target");
    nlohmann::json j = extra.is_object() ? extra : nlohmann::json::object();
    j["action"] = actions;
    if (assigner) j["assigner"] = *assigner;
    j["assignee"] = assignee;
    if (targets.size() == 1) {
        j["target"] = targets.front().to_json();
    } else {
        nlohmann::json list = nlohmann::json::array();
        for (const auto& t : targets) list.push_back(t.to_json());
        j["target"] = std::move(list);
    }
    if (!constraints.empty()) j["constraint"] = constraints_to_json(constraints);
    return j;
}

Permission Permission::from_json(const nlohmann::json& json) {
    if (!json.is_object()) throw ProtocolError("permission is not a JSON object");
    Permission p;
    p.actions = json_types(json.value("action", nlohmann::json()));
    p.assignee = string_member(json, "assignee").value_or("");
    p.assigner = string_member(json, "assigner");
    if (auto it = json.find("target"); it != json.end()) {
        if (it->is_array()) {
            for (const auto& t : *it)
                if (auto target = AccessTarget::from_json(t)) p.targets.push_back(std::move(*target));
        } else if (auto target = AccessTarget::from_json(*it)) {
            p.targets.push_back(std::move(*target));
        }
    }
    p.constraints = constraints_from_json(json, "constraint");
    p.extra = extra_members(json, {"action", "assignee", "assigner", "target", "constraint"});
    return p;
}

nlohmann::json AccessPolicy::to_json(bool grant) const {
    if (permissions.empty()) throw std::invalid_argument("an access policy needs at least one permission");
    // A policy read in the earlier shape is written in the new one: its AccessPolicy type gives way to the
    // ODRL type of the document.
    const std::string policy_type(grant ? access::type_agreement : access::type_request);
    std::vector<std::string> out_types;
    for (const auto& t : types)
        if (!type_matches(t, access::type_access_policy)) out_types.push_back(t);
    if (std::find(out_types.begin(), out_types.end(), policy_type) == out_types.end())
        out_types.insert(out_types.begin(), policy_type);
    nlohmann::json j = extra.is_object() ? extra : nlohmann::json::object();
    j["type"] = out_types;
    if (uid) j["uid"] = *uid;
    j["profile"] = profile.value_or(std::string(access::odrl_profile));
    nlohmann::json list = nlohmann::json::array();
    for (const auto& p : permissions) list.push_back(p.to_json(grant));
    j["permission"] = std::move(list);
    return j;
}

AccessPolicy AccessPolicy::from_json(const nlohmann::json& json) {
    if (!json.is_object()) throw ProtocolError("access policy is not a JSON object");
    AccessPolicy p;
    p.types = json_types(json.value("type", nlohmann::json()));
    if (auto it = json.find("permission"); it != json.end() && it->is_array()) {
        p.uid = string_member(json, "uid");
        p.profile = string_member(json, "profile");
        for (const auto& x : *it) p.permissions.push_back(Permission::from_json(x));
        p.extra = extra_members(json, {"type", "uid", "profile", "permission"});
        return p;
    }
    // The drafts before 15 December 2026: one policy with its own action, assignee, target and constraint; the
    // target's values are read as single resources.
    Permission perm;
    perm.actions = json_types(json.value("action", nlohmann::json()));
    perm.assignee = string_member(json, "assignee").value_or("");
    if (auto it = json.find("target"); it != json.end() && it->is_object())
        for (const auto& uri : json_types(it->value("value", nlohmann::json()))) perm.targets.push_back(AccessTarget::for_resource(uri));
    perm.constraints = constraints_from_json(json, "constraint");
    p.permissions.push_back(std::move(perm));
    p.extra = extra_members(json, {"type", "action", "assignee", "target", "constraint"});
    return p;
}

bool AccessRequest::has_type(std::string_view type) const noexcept { return contains_type(types, type); }
bool AccessGrant::has_type(std::string_view type) const noexcept { return contains_type(types, type); }

nlohmann::json AccessRequest::to_json() const { return document_to_json(*this, access::type_access_request, false); }
nlohmann::json AccessGrant::to_json() const { return document_to_json(*this, access::type_access_grant, true); }

AccessRequest AccessRequest::from_json(const nlohmann::json& json) {
    return document_from_json<AccessRequest>(json, access::type_access_request);
}
AccessGrant AccessGrant::from_json(const nlohmann::json& json) {
    return document_from_json<AccessGrant>(json, access::type_access_grant);
}

}  // namespace lws
