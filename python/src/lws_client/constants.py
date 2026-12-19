# SPDX-License-Identifier: MIT
"""Shared LWS vocabulary: namespaces, link relations, media types, service types and
OAuth identifiers used throughout the client (design contract §2)."""

from __future__ import annotations

__all__ = [
    "LWS_NS",
    "LWS_CONTEXT",
    "LWS_PROFILE",
    "CID_CONTEXT",
    "ACTIVITYSTREAMS_CONTEXT",
    "Rel",
    "Types",
    "MediaType",
    "ServiceType",
    "SUBSCRIPTION_WEBHOOK",
    "CapabilityType",
    "TokenType",
    "GRANT_TYPE_TOKEN_EXCHANGE",
    "WELL_KNOWN_LWS_CONFIGURATION",
    "WELL_KNOWN_OAUTH_PROTECTED_RESOURCE",
    "OPENID_PROVIDER_SERVICE",
    "SPEC_CORE",
    "SPEC_WEBHOOK",
    "ACCESS_PROFILE",
    "TYPE_ACCESS_REQUEST",
    "TYPE_ACCESS_GRANT",
    "TYPE_ACCESS_POLICY",
    "Action",
    "Operand",
    "Operator",
    "PUBLIC_AGENT",
    "PREFER_SET_LINKSET",
    "PREFER_LINK_RELATIONS",
    "ActivityType",
    "USER_AGENT",
    "VERSION",
]

VERSION = "0.1.0"
USER_AGENT = f"lws-client-python/{VERSION}"

# Namespaces / JSON-LD contexts
LWS_NS = "https://www.w3.org/ns/lws#"
LWS_CONTEXT = "https://www.w3.org/ns/lws/v1"
#: The "LWS profile": the ``profile`` parameter of JSON-LD (:attr:`MediaType.LWS_JSONLD`) and of
#: other RDF media types in which LWS documents are represented.
LWS_PROFILE = "https://www.w3.org/ns/lws/v1"
CID_CONTEXT = "https://www.w3.org/ns/cid/v1"
ACTIVITYSTREAMS_CONTEXT = "https://www.w3.org/ns/activitystreams"


class Rel:
    """Link relation types used by LWS."""

    STORAGE = "https://www.w3.org/ns/lws#storage"
    LINKSET = "linkset"
    #: The resource's auxiliary description resource (lws10-core "Metadata", #323).
    DESCRIBEDBY = "describedby"
    UP = "up"
    TYPE = "type"
    FIRST = "first"
    NEXT = "next"
    PREV = "prev"
    LAST = "last"


class Types:
    """Resource type IRIs. Short terms (``Container``) and compact IRIs (``lws:Container``)
    are equivalent; see :func:`lws_client.has_type`."""

    CONTAINER = "https://www.w3.org/ns/lws#Container"
    DATA_RESOURCE = "https://www.w3.org/ns/lws#DataResource"
    STORAGE_RESOURCE = "https://www.w3.org/ns/lws#StorageResource"
    STORAGE = "https://www.w3.org/ns/lws#Storage"


class MediaType:
    """Media types used by the protocol."""

    #: JSON-LD in the LWS profile: containers, subscriptions, access requests and grants, index
    #: pages, request bodies.
    LWS_JSONLD = 'application/ld+json; profile="https://www.w3.org/ns/lws/v1"'
    #: A controlled identifier document (CID 1.0): the storage description.
    CID = "application/cid"
    #: Deprecated: the container media type of the drafts before 23 November 2026, still read
    #: (use :attr:`LWS_JSONLD`).
    LWS_JSON = "application/lws+json"
    #: Deprecated: the storage description media type of the drafts before 23 November 2026,
    #: still read (use :attr:`CID`).
    LWS_CID = "application/lws+cid"
    LINKSET_JSON = "application/linkset+json"
    #: Turtle: the media type every description resource is available in.
    TURTLE = "text/turtle"
    JSON_PATCH = "application/json-patch+json"
    LWS_QUERY_JSON = "application/lws-query+json"
    LD_JSON = "application/ld+json"
    JSON = "application/json"
    PROBLEM_JSON = "application/problem+json"
    FORM = "application/x-www-form-urlencoded"


class ServiceType:
    """``type`` values of services in a storage description."""

    STORAGE_ROOT = "StorageRoot"
    NOTIFICATION = "NotificationService"
    ACCESS_REQUEST = "AccessRequestService"
    ACCESS_GRANT = "AccessGrantService"
    TYPE_INDEX = "TypeIndexService"
    TYPE_SEARCH = "TypeSearchService"


SUBSCRIPTION_WEBHOOK = "WebhookSubscription"


class CapabilityType:
    """``type`` values of capabilities in a storage description."""

    MOVE_RESOURCE = "MoveResource"
    #: The storage's container listings carry properties from members' description resources
    #: (lws10-core, #323).
    EXPOSED_METADATA = "ExposedMetadata"


class TokenType:
    """OAuth 2.0 token type URIs (RFC 8693) used by the LWS authentication suites."""

    ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token"
    SAML2 = "urn:ietf:params:oauth:token-type:saml2"
    JWT = "urn:ietf:params:oauth:token-type:jwt"
    ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"


GRANT_TYPE_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
WELL_KNOWN_LWS_CONFIGURATION = "/.well-known/lws-configuration"
WELL_KNOWN_OAUTH_PROTECTED_RESOURCE = "/.well-known/oauth-protected-resource"  # RFC 9728
OPENID_PROVIDER_SERVICE = "https://www.w3.org/ns/lws#OpenIdProvider"

# Specifications: the ``conformsTo`` of a storage description's services and capabilities
# (lws10-core "Specification Versions"). A later version of a specification has another URI.
#: lws10-core, which a ``StorageRoot`` service names.
SPEC_CORE = "https://www.w3.org/TR/lws10-core/"
#: The webhook notification suite, which a ``NotificationService`` that supports
#: ``WebhookSubscription`` names. (The access services name :data:`ODRL_PROFILE`.)
SPEC_WEBHOOK = "https://www.w3.org/TR/lws10-notifications-webhook/"

# Access requests / grants (lws10-access), with the LWS ODRL Access Profile (lws10-odrl-profile)
#: The LWS ODRL Access Profile: a policy's ``profile``, and the access services' ``conformsTo``.
ODRL_PROFILE = "https://www.w3.org/TR/lws10-odrl-profile/"
#: The JSON-LD context of the LWS ODRL Access Profile.
ODRL_CONTEXT = "https://www.w3.org/ns/lws/odrl/v1"
#: The access profile of the drafts before 15 December 2026 (deprecated; use :data:`ODRL_PROFILE`).
ACCESS_PROFILE = "https://www.w3.org/ns/lws#AccessProfile"
TYPE_ACCESS_REQUEST = "AccessRequest"
TYPE_ACCESS_GRANT = "AccessGrant"
#: An ODRL policy in an access request.
TYPE_REQUEST = "Request"
#: An ODRL policy in an access grant.
TYPE_AGREEMENT = "Agreement"
#: A container target with its members.
TYPE_ASSET_COLLECTION = "AssetCollection"
#: The policy type of the drafts before 15 December 2026 (deprecated; still read).
TYPE_ACCESS_POLICY = "AccessPolicy"
#: The datatype of a ``dateTime`` constraint's right operand.
XSD_DATE_TIME = "xsd:dateTime"


class Action:
    """Actions supported by the LWS access profile."""

    READ = "read"
    MODIFY = "modify"
    CREATE = "create"
    DELETE = "delete"


class Operand:
    """``leftOperand`` values supported by the LWS access profile."""

    CLIENT = "client"
    FORMAT = "format"
    TYPE = "type"
    PURPOSE = "purpose"
    DATE_TIME = "dateTime"


class Operator:
    """ODRL operators used by the LWS access profile."""

    EQ = "eq"
    IS_ANY_OF = "isAnyOf"
    GTEQ = "gteq"
    LTEQ = "lteq"


PUBLIC_AGENT = "http://xmlns.com/foaf/0.1/Agent"

PREFER_SET_LINKSET = "set-linkset"
PREFER_LINK_RELATIONS = "https://www.w3.org/ns/lws#PreferLinkRelations"


class ActivityType:
    """Activity Streams 2.0 activity types used in notifications."""

    CREATE = "Create"
    UPDATE = "Update"
    DELETE = "Delete"
    MOVE = "Move"
