// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Erich Bremer and the lws-client contributors
//
// Value-semantic models of LWS resources (design/client-api.md §5).
#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "lws/http.hpp"
#include "lws/json_patch.hpp"
#include "lws/link.hpp"

namespace lws {

using TimePoint = std::chrono::system_clock::time_point;

/// Metadata parsed from the headers of a response (GET/HEAD/POST/PUT/PATCH).
///
/// lws10-core (#323) answers a read with the resource's whole linkset as Link headers, links anchored
/// at other resources included. `links` keeps every link as received; link(), links_with() and the
/// members by relation take only the resource's own links (see is_own_link()). The resource is the
/// response URL, except for a 201 Created with a Location, whose links describe the created resource.
struct ResourceMetadata {
    std::string url{};  ///< final URL of the response
    int status = 0;
    std::optional<std::string> etag{};  ///< raw (quotes / W/ kept) — echo verbatim in If-Match
    std::optional<std::string> last_modified{};
    std::optional<std::string> content_type{};
    std::optional<std::uint64_t> content_length{};
    std::vector<Link> links{};             ///< every link, as received
    std::optional<std::string> linkset{};  ///< rel="linkset"
    std::optional<std::string> described_by{};  ///< rel="describedby": the description resource
    std::optional<std::string> parent{};   ///< rel="up"
    std::optional<std::string> storage{};  ///< rel="https://www.w3.org/ns/lws#storage"
    std::vector<std::string> types{};      ///< targets of rel="type"
    std::vector<std::string> allow{};
    std::vector<std::string> accept_patch{};
    HttpHeaders headers{};

    static ResourceMetadata from_response(const HttpResponse& response);

    bool is_container() const noexcept;
    bool is_data_resource() const noexcept;
    bool has_type(std::string_view type) const noexcept;
    /// The resource's first own link with relation `rel` (registered relations compared
    /// case-insensitively).
    std::optional<Link> link(std::string_view rel) const;
    /// The resource's own links with relation `rel`.
    std::vector<Link> links_with(std::string_view rel) const;
    /// Media type without parameters, lower-cased.
    std::optional<std::string> media_type() const;
};

/// Result of read(): metadata plus body.
struct Resource : ResourceMetadata {
    std::string body{};           ///< raw bytes
    bool not_modified = false;  ///< true for a 304 answer to a conditional read (body empty)
    std::optional<std::string> content_range{};  ///< for 206 Partial Content

    /// Body interpreted as text (bytes are returned as-is; LWS text is UTF-8 by default).
    const std::string& text() const noexcept { return body; }
    /// Body parsed as JSON. Throws lws::ParseError for invalid JSON.
    nlohmann::json json() const;
};

/// One representation of a listed data resource (lws10-core since 23 November 2026, #277).
struct Representation {
    std::string format{};               ///< media type
    std::optional<std::int64_t> size{};  ///< bytes; nullopt unless a non-negative integer
    nlohmann::json raw{};
};

/// One member listed in a container representation.
struct ContainedResource {
    std::string id{};  ///< absolute
    std::vector<std::string> types{};
    /// The item's `representations` in order (a single object counts as a list of one; an entry
    /// that is not an object or has no string `format` is skipped). An item of the drafts before
    /// 23 November 2026, with a `format` of its own and no `representations`, has one, of that
    /// `format` and `size`. A container has none.
    std::vector<Representation> representations{};
    std::optional<std::string> format{};  ///< the first representation's
    std::optional<std::int64_t> size{};   ///< the first representation's
    std::optional<std::string> modified_raw{};  ///< as received
    std::optional<TimePoint> modified{};        ///< parsed; nullopt if absent or unparseable
    /// Exposed metadata (lws10-core, #323): the members whose names are absolute IRIs, in order, each
    /// with its JSON-LD value as received ("Shopping list", {"@value": …, "@language": …},
    /// {"@id": …}, or an array of them).
    std::vector<std::pair<std::string, nlohmann::json>> properties{};
    nlohmann::json raw{};

    bool is_container() const noexcept;
    bool is_data_resource() const noexcept;
    bool has_type(std::string_view type) const noexcept;
    /// The value of the member named `iri` (an exposed property) as received, or nullopt.
    std::optional<nlohmann::json> property(std::string_view iri) const;

    static ContainedResource from_json(const nlohmann::json& json, std::string_view base);
};

/// One page of a container listing (or of a Type Search result set).
struct ContainerPage {
    std::string id{};  ///< absolute (the page URL for a search page whose body names no id)
    std::vector<std::string> types{};
    std::optional<std::int64_t> total_items{};
    std::vector<ContainedResource> items{};
    std::optional<std::string> first{};
    std::optional<std::string> next{};
    std::optional<std::string> prev{};
    std::optional<std::string> last{};
    ResourceMetadata metadata{};
    nlohmann::json raw{};

    bool is_container() const noexcept;
    bool has_type(std::string_view type) const noexcept;

    /// Parses a container representation. With `require_container`, throws ProtocolError if the
    /// rel=type links or the body `type` show the resource is not a Container, and rejects
    /// content types other than application/ld+json (JSON-LD in the LWS profile),
    /// application/lws+json and application/json (parameters ignored).
    static ContainerPage from_response(const HttpResponse& response, bool require_container = true);
};

/// A Type Search result page has the ContainerPage shape (lws10-index).
using SearchPage = ContainerPage;

/// A service entry of a storage description.
struct Service {
    std::optional<std::string> id{};
    std::vector<std::string> types{};
    std::string service_endpoint{};  ///< absolute
    nlohmann::json raw{};            ///< all members, e.g. subscriptionType, conformsTo

    bool has_type(std::string_view type) const noexcept;
    /// String values of a member that is a string or an array of strings.
    std::vector<std::string> strings(std::string_view member) const;
    /// The URIs of the specifications the service implements (lws10-core "Specification Versions"), as
    /// received; empty when it names none, as in the drafts before 18 December 2026. Ignore the ones
    /// you do not recognise.
    std::vector<std::string> conforms_to() const { return strings("conformsTo"); }
};

/// A capability entry of a storage description.
struct Capability {
    std::optional<std::string> id{};
    std::vector<std::string> types{};
    nlohmann::json raw{};

    bool has_type(std::string_view type) const noexcept;
    /// The URIs of the specifications the capability names itself (lws10-core "Specification
    /// Versions"), as received; empty when it names none.
    std::vector<std::string> conforms_to() const;
};

/// The MoveResource capability of a storage description: the storage lets clients move resources
/// between containers by changing their `up` link (lws10-core "Moving Resources").
struct MoveCapability {
    /// The `appliesTo` values as received (a single string normalised to a list); ["DataResource"]
    /// when the capability does not say, which means data resources only.
    std::vector<std::string> applies_to{};
    /// Whether moved resources keep their identifiers; absent when the capability does not say, and
    /// then a client must not assume they do.
    std::optional<bool> preserves_identifier{};
    /// The URIs of the specifications it follows: its own, or the StorageRoot service's when it names none.
    std::vector<std::string> conforms_to{};
    nlohmann::json raw{};

    bool moves_data_resources() const noexcept;
    bool moves_containers() const noexcept;
};

/// The ExposedMetadata capability of a storage description (lws10-core "Storage Capabilities", #323):
/// the storage's container listings carry, for each member, the values of these properties in the
/// member's description resource.
struct ExposedMetadataCapability {
    /// The exposed properties' IRIs, as received: a single string counts as a list of one, an object
    /// with a string `@id` (or `id`) as that string, and any other entry is skipped. Empty when the
    /// capability lists none.
    std::vector<std::string> properties{};
    /// The URIs of the specifications it follows: its own, or the StorageRoot service's when it names none.
    std::vector<std::string> conforms_to{};
    nlohmann::json raw{};

    /// True when listings may carry the property `iri` (compared exactly).
    bool exposes(std::string_view iri) const noexcept;
};

/// A verification method of a controlled identifier document.
struct VerificationMethod {
    std::string id{};  ///< as written (may be relative, e.g. "#key-1")
    std::string type{};
    std::optional<std::string> controller{};
    nlohmann::json public_key_jwk{};  ///< null if absent
    nlohmann::json raw{};
};

/// A storage description resource (a W3C Controlled Identifier document specialisation).
struct StorageDescription {
    std::string id{};
    std::vector<std::string> types{};
    std::vector<Service> services{};
    std::vector<Capability> capabilities{};
    std::vector<VerificationMethod> verification_methods{};
    nlohmann::json authentication = nlohmann::json::array();  ///< references (strings) or embedded methods
    nlohmann::json raw{};

    /// Parses and validates (type must include "Storage"). Relative URIs are resolved against
    /// `base`. Throws lws::ProtocolError when invalid.
    static StorageDescription from_json(const nlohmann::json& json, std::string_view base);

    /// URI of the storage root container. Throws ProtocolError if no StorageRoot service.
    std::string storage_root() const;
    const Service* service(std::string_view type) const noexcept;
    std::vector<const Service*> services_of(std::string_view type) const;
    const Capability* capability(std::string_view type) const noexcept;
    const Service* notification_service() const noexcept;
    const Service* access_request_service() const noexcept;
    const Service* access_grant_service() const noexcept;
    const Service* type_index_service() const noexcept;
    const Service* type_search_service() const noexcept;
    /// The storage's MoveResource capability, or nullopt when it describes none: then the `up` link
    /// is not modifiable.
    std::optional<MoveCapability> move_capability() const;
    /// The storage's ExposedMetadata capability, or nullopt when it describes none: then its listings
    /// carry no properties from description resources.
    std::optional<ExposedMetadataCapability> exposed_metadata_capability() const;
    /// Finds a verification method by full id, fragment ("#frag" / "frag") or relative id.
    const VerificationMethod* verification_method(std::string_view id_or_fragment) const;
    /// True when `method_id` (any of the forms above) is referenced from `authentication`.
    bool is_authentication_method(std::string_view method_id) const;
};

/// Result of create() / create_container().
struct CreateResult {
    std::string location{};  ///< absolute URI of the new resource
    ResourceMetadata metadata{};
    std::string body{};
};

/// Result of update() / patch() / update_linkset() / patch_linkset().
struct UpdateResult {
    int status = 0;
    std::optional<std::string> etag{};
    ResourceMetadata metadata{};
    std::string body{};
};

/// One link target object inside a linkset context.
struct LinkTarget {
    std::string href{};
    nlohmann::json attributes = nlohmann::json::object();  ///< every member except href

    friend bool operator==(const LinkTarget&, const LinkTarget&) = default;
};

/// One link context object (anchor + relations) of a linkset.
struct LinkContext {
    std::optional<std::string> anchor{};
    std::vector<std::pair<std::string, std::vector<LinkTarget>>> relations{};  ///< insertion order

    std::vector<LinkTarget>* relation(std::string_view rel) noexcept;
    const std::vector<LinkTarget>* relation(std::string_view rel) const noexcept;
};

/// application/linkset+json document (RFC 9264).
class Linkset {
public:
    std::vector<LinkContext> contexts{};

    static Linkset from_json(const nlohmann::json& json);
    nlohmann::json to_json() const;

    /// All links flattened (string attributes become Link params; `anchor` param set).
    std::vector<Link> links() const;
    /// hrefs of every target with relation `rel` (any anchor).
    std::vector<std::string> targets(std::string_view rel) const;
    /// hrefs of targets with relation `rel` under `anchor`.
    std::vector<std::string> targets(std::string_view anchor, std::string_view rel) const;
    /// Adds a target (creating the context / relation when needed).
    Linkset& add(std::string_view anchor, std::string_view rel, std::string href,
                 nlohmann::json attributes = nlohmann::json::object());
    /// Removes targets of `rel` under `anchor` (only those with `href` when given).
    Linkset& remove(std::string_view anchor, std::string_view rel, std::optional<std::string_view> href = {});

private:
    nlohmann::json extra_ = nlohmann::json::object();  ///< unknown top-level members, preserved
};

/// A linkset resource as read from the server.
struct LinksetDocument {
    std::string url{};  ///< URL of the linkset resource
    std::optional<std::string> etag{};
    Linkset linkset{};
    std::vector<std::string> allow{};
    std::vector<std::string> accept_patch{};
    ResourceMetadata metadata{};
};

/// Result of Client::move() (design/client-api.md §5.7).
struct MoveResult {
    int status = 0;
    std::string location{};  ///< absolute URL of the resource after the move
    std::string linkset{};   ///< absolute URL of its linkset resource after the move
    bool identifier_preserved = false;  ///< location is the URL the resource was moved from
    std::optional<std::string> etag{};  ///< of the linkset resource
    ResourceMetadata metadata{};
    std::optional<Linkset> document{};  ///< the updated linkset in a 200's body

    /// Interprets the answer to the PATCH of `linkset_url` that moved `resource_url`. A 200 with a
    /// linkset gives the new identifier as the anchor of its first context with an `up` link
    /// (resolved against Content-Location, else `linkset_url`), and the linkset's new URL as
    /// Content-Location; otherwise both are unchanged. Throws ProtocolError for a body that is not
    /// a linkset.
    static MoveResult from_response(std::string_view resource_url, std::string_view linkset_url,
                                    const HttpResponse& response);
};

/// The JSON Patch that moves `resource_url` to the container `destination_url` (design/client-api.md
/// §5.7), given its linkset as read from `linkset_url`: a `test` that the `up` link still holds the
/// href as read, then a `replace` of it. The link context is the first whose anchor resolves to
/// `resource_url`, or the only one when it has no anchor. Throws ProtocolError when the linkset has
/// no such context, or it has no `up` link.
JsonPatch move_patch(const Linkset& linkset, std::string_view linkset_url, std::string_view resource_url,
                     std::string_view destination_url);

/// Normalises a JSON `type` member (string or array) to a list of strings.
std::vector<std::string> json_types(const nlohmann::json& value);

/// True when `link`, parsed from a response for `url`, is about that resource: it has no `anchor`, or
/// its `anchor` resolves (against `url`) to `url`, scheme and host compared case-insensitively and
/// default ports dropped; a fragment makes it another resource (design/client-api.md §3.1).
bool is_own_link(const Link& link, std::string_view url);

}  // namespace lws
