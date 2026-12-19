// SPDX-License-Identifier: MIT
package com.ebremer.lws;

import java.util.Collection;

/**
 * Constants of the Linked Web Storage protocol family and helpers for matching LWS type terms.
 *
 * <p>JSON documents use short terms ({@code "Container"}), compact IRIs ({@code "lws:Container"}) and
 * full IRIs ({@code "https://www.w3.org/ns/lws#Container"}) interchangeably; {@link #typeMatches}
 * treats them as equal.
 */
public final class Lws {
    private Lws() {}

    /** The LWS vocabulary namespace. */
    public static final String LWS_NS = "https://www.w3.org/ns/lws#";
    /** The LWS JSON-LD context. */
    public static final String LWS_CONTEXT = "https://www.w3.org/ns/lws/v1";
    /** The LWS profile: the {@code profile} parameter of an RDF media type whose representation is in the LWS profile. */
    public static final String LWS_PROFILE = "https://www.w3.org/ns/lws/v1";
    /** The W3C Controlled Identifiers JSON-LD context. */
    public static final String CID_CONTEXT = "https://www.w3.org/ns/cid/v1";
    /** The Activity Streams 2.0 JSON-LD context. */
    public static final String ACTIVITYSTREAMS_CONTEXT = "https://www.w3.org/ns/activitystreams";

    /** OAuth 2.0 token exchange grant type (RFC 8693). */
    public static final String GRANT_TYPE_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
    /** Well-known path of LWS authorization server metadata. */
    public static final String WELL_KNOWN_LWS_CONFIGURATION = "/.well-known/lws-configuration";
    /** Well-known path of OAuth 2.0 protected resource metadata (RFC 9728). */
    public static final String WELL_KNOWN_OAUTH_PROTECTED_RESOURCE = "/.well-known/oauth-protected-resource";
    /** Service type of an OpenID provider in a controlled identifier document. */
    public static final String OPENID_PROVIDER_SERVICE = LWS_NS + "OpenIdProvider";
    /** Public access assignee (foaf:Agent). */
    public static final String PUBLIC_AGENT = "http://xmlns.com/foaf/0.1/Agent";
    /**
     * The URI of lws10-core, in the {@code conformsTo} of a storage description's {@code StorageRoot} service
     * (lws10-core "Specification Versions"). A later version of the specification has another URI.
     */
    public static final String SPEC_CORE = "https://www.w3.org/TR/lws10-core/";
    /**
     * The URI of the webhook notification suite, in the {@code conformsTo} of a {@code NotificationService} that
     * supports {@code WebhookSubscription}.
     */
    public static final String SPEC_WEBHOOK = "https://www.w3.org/TR/lws10-notifications-webhook/";
    /**
     * The LWS ODRL Access Profile (lws10-odrl-profile, an ODRL profile since 15 December 2026): a policy's
     * {@code profile}, and the {@code conformsTo} of the access request and grant services.
     */
    public static final String ODRL_PROFILE = "https://www.w3.org/TR/lws10-odrl-profile/";
    /** The JSON-LD context of the LWS ODRL Access Profile. */
    public static final String ODRL_CONTEXT = "https://www.w3.org/ns/lws/odrl/v1";
    /** The datatype of a {@code dateTime} constraint's right operand. */
    public static final String XSD_DATE_TIME = "xsd:dateTime";
    /**
     * The access profile of the drafts before 15 December 2026, still recognised.
     *
     * @deprecated use {@link #ODRL_PROFILE}
     */
    @Deprecated
    public static final String ACCESS_PROFILE = LWS_NS + "AccessProfile";

    /** Link relation types. */
    public static final class Rel {
        private Rel() {}
        public static final String STORAGE = LWS_NS + "storage";
        public static final String LINKSET = "linkset";
        /** The resource's auxiliary description resource (lws10-core "Metadata"). */
        public static final String DESCRIBEDBY = "describedby";
        public static final String UP = "up";
        public static final String TYPE = "type";
        public static final String FIRST = "first";
        public static final String NEXT = "next";
        public static final String PREV = "prev";
        public static final String LAST = "last";
    }

    /** Resource type IRIs. */
    public static final class Type {
        private Type() {}
        public static final String CONTAINER = LWS_NS + "Container";
        public static final String DATA_RESOURCE = LWS_NS + "DataResource";
        public static final String STORAGE_RESOURCE = LWS_NS + "StorageResource";
        public static final String STORAGE = "Storage";
        public static final String NOTIFICATION = "Notification";
        public static final String CONTAINER_PAGE = "ContainerPage";
        public static final String TYPE_INDEX = "TypeIndex";
        public static final String ACCESS_REQUEST = "AccessRequest";
        public static final String ACCESS_GRANT = "AccessGrant";
        /** An ODRL policy in an access request (lws10-odrl-profile). */
        public static final String REQUEST = "Request";
        /** An ODRL policy in an access grant (lws10-odrl-profile). */
        public static final String AGREEMENT = "Agreement";
        /** An access target that is a container with its members (lws10-odrl-profile). */
        public static final String ASSET_COLLECTION = "AssetCollection";
        /**
         * The policy type of the drafts before 15 December 2026, still read.
         *
         * @deprecated policies are ODRL {@link #REQUEST} and {@link #AGREEMENT} policies now
         */
        @Deprecated
        public static final String ACCESS_POLICY = "AccessPolicy";
    }

    /** Media types used by LWS. */
    public static final class MediaType {
        private MediaType() {}
        /**
         * JSON-LD in the LWS profile, {@code application/ld+json; profile="https://www.w3.org/ns/lws/v1"}: containers,
         * subscriptions, webhook deliveries, access requests and grants, index pages (lws10-core since 23 November 2026).
         */
        public static final String LWS_JSONLD = "application/ld+json; profile=\"" + LWS_PROFILE + "\"";
        /** A controlled identifier document (CID 1.0), the media type of a storage description. */
        public static final String CID = "application/cid";
        /**
         * The LWS JSON media type of the drafts before 23 November 2026, replaced by {@link #LWS_JSONLD}. Deprecated:
         * the client still reads it, and asks for it after {@link #LWS_JSONLD}.
         */
        public static final String LWS_JSON = "application/lws+json";
        /**
         * The storage description media type of the drafts before 23 November 2026, replaced by {@link #CID}.
         * Deprecated: the client still reads it, and asks for it after {@link #CID}.
         */
        public static final String LWS_CID = "application/lws+cid";
        public static final String LINKSET_JSON = "application/linkset+json";
        /** Turtle: the media type every description resource is available in. */
        public static final String TURTLE = "text/turtle";
        public static final String JSON_PATCH = "application/json-patch+json";
        public static final String LWS_QUERY_JSON = "application/lws-query+json";
        public static final String LD_JSON = "application/ld+json";
        public static final String JSON = "application/json";
        public static final String PROBLEM_JSON = "application/problem+json";
        public static final String FORM = "application/x-www-form-urlencoded";
        /** {@code application/ld+json} in the LWS profile: the same as {@link #LWS_JSONLD}. */
        public static final String LD_JSON_LWS = LWS_JSONLD;
    }

    /** Storage description service types. */
    public static final class Service {
        private Service() {}
        public static final String STORAGE_ROOT = "StorageRoot";
        public static final String NOTIFICATION = "NotificationService";
        public static final String ACCESS_REQUEST = "AccessRequestService";
        public static final String ACCESS_GRANT = "AccessGrantService";
        public static final String TYPE_INDEX = "TypeIndexService";
        public static final String TYPE_SEARCH = "TypeSearchService";
    }

    /** Storage description capability types ({@code capability[].type}). */
    public static final class Capability {
        private Capability() {}
        /** The storage moves resources between containers when their {@code up} link changes. */
        public static final String MOVE_RESOURCE = "MoveResource";
        /** The storage's container listings carry properties from members' description resources (lws10-core). */
        public static final String EXPOSED_METADATA = "ExposedMetadata";
    }

    /** Notification subscription types. */
    public static final class Subscription {
        private Subscription() {}
        public static final String WEBHOOK = "WebhookSubscription";
    }

    /** OAuth token type identifiers used by the LWS authentication suites. */
    public static final class TokenType {
        private TokenType() {}
        /** OpenID Connect suite. */
        public static final String ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token";
        /** SAML 2.0 suite. */
        public static final String SAML2 = "urn:ietf:params:oauth:token-type:saml2";
        /** Self-signed (controlled identifier / did:key) suites. */
        public static final String JWT = "urn:ietf:params:oauth:token-type:jwt";
        public static final String ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token";
    }

    /** Access profile actions, constraint operands and operators. */
    public static final class Access {
        private Access() {}
        public static final String ACTION_READ = "read";
        public static final String ACTION_MODIFY = "modify";
        public static final String ACTION_CREATE = "create";
        public static final String ACTION_DELETE = "delete";
        public static final String OPERAND_CLIENT = "client";
        public static final String OPERAND_FORMAT = "format";
        public static final String OPERAND_TYPE = "type";
        public static final String OPERAND_PURPOSE = "purpose";
        public static final String OPERAND_DATE_TIME = "dateTime";
        public static final String OPERATOR_EQ = "eq";
        public static final String OPERATOR_IS_ANY_OF = "isAnyOf";
        public static final String OPERATOR_GTEQ = "gteq";
        public static final String OPERATOR_LTEQ = "lteq";
    }

    /** {@code Prefer} header values. */
    public static final class Prefer {
        private Prefer() {}
        public static final String SET_LINKSET = "set-linkset";
        public static final String LINK_RELATIONS = LWS_NS + "PreferLinkRelations";
    }

    /** Activity Streams activity types used in notifications. */
    public static final class Activity {
        private Activity() {}
        public static final String CREATE = "Create";
        public static final String UPDATE = "Update";
        public static final String DELETE = "Delete";
        public static final String MOVE = "Move";
    }

    /**
     * Expands an LWS term to its full IRI: {@code Container} and {@code lws:Container} become
     * {@code https://www.w3.org/ns/lws#Container}; values that already are IRIs are returned unchanged.
     */
    public static String expandType(String type) {
        if (type == null) return null;
        if (type.startsWith("lws:")) return LWS_NS + type.substring(4);
        if (type.indexOf(':') < 0) return LWS_NS + type;
        return type;
    }

    /** Whether two type values denote the same type, treating {@code Term}, {@code lws:Term} and the full IRI as equal. */
    public static boolean typeMatches(String a, String b) {
        if (a == null || b == null) return false;
        return a.equals(b) || expandType(a).equals(expandType(b));
    }

    /** Whether {@code types} contains a value matching {@code type} (see {@link #typeMatches}). */
    public static boolean hasType(Collection<String> types, String type) {
        if (types == null) return false;
        for (String t : types) {
            if (typeMatches(t, type)) return true;
        }
        return false;
    }
}
