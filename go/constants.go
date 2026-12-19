// SPDX-License-Identifier: MIT

package lws

// Version is the version of this client library.
const Version = "0.1.0"

// DefaultUserAgent is the User-Agent sent when none is configured.
const DefaultUserAgent = "lws-client-go/" + Version

// Namespaces and JSON-LD contexts.
const (
	LWSNamespace           = "https://www.w3.org/ns/lws#"
	LWSContext             = "https://www.w3.org/ns/lws/v1"
	CIDContext             = "https://www.w3.org/ns/cid/v1"
	ActivityStreamsContext = "https://www.w3.org/ns/activitystreams"
	// LWSProfile is the LWS profile: the media type parameter
	// profile="https://www.w3.org/ns/lws/v1" of JSON-LD in the LWS profile
	// ([MediaLWSJSONLD]), and of an RDF representation that is isomorphic to
	// the JSON-LD one.
	LWSProfile = "https://www.w3.org/ns/lws/v1"
)

// Link relation types used by LWS.
const (
	RelStorage = LWSNamespace + "storage"
	RelLinkset = "linkset"
	// RelDescribedBy links a resource to its auxiliary description resource
	// (lws10-core "Metadata").
	RelDescribedBy = "describedby"
	RelUp          = "up"
	RelType        = "type"
	RelFirst       = "first"
	RelNext        = "next"
	RelPrev        = "prev"
	RelLast        = "last"
)

// Resource types. The short terms "Container", "DataResource" and
// "StorageResource" (and their "lws:" compact forms) are equivalent; see
// [TypeEquals].
const (
	TypeContainer       = LWSNamespace + "Container"
	TypeDataResource    = LWSNamespace + "DataResource"
	TypeStorageResource = LWSNamespace + "StorageResource"
	TypeStorage         = "Storage"
)

// Media types.
const (
	// MediaLWSJSONLD is JSON-LD in the LWS profile: container
	// representations, subscriptions, notifications, access requests and
	// grants, index pages.
	MediaLWSJSONLD = `application/ld+json; profile="https://www.w3.org/ns/lws/v1"`
	// MediaCID is a controlled identifier document (CID 1.0): the storage
	// description.
	MediaCID = "application/cid"
	// MediaLWSJSON is the media type of MediaLWSJSONLD's documents in the
	// drafts before 23 November 2026. The client still reads it, and asks
	// for it after MediaLWSJSONLD.
	//
	// Deprecated: use [MediaLWSJSONLD].
	MediaLWSJSON = "application/lws+json"
	// MediaLWSCID is the media type of the storage description in the
	// drafts before 23 November 2026. The client still reads it, and asks
	// for it after MediaCID.
	//
	// Deprecated: use [MediaCID].
	MediaLWSCID      = "application/lws+cid"
	MediaLinksetJSON = "application/linkset+json"
	// MediaTurtle is Turtle, the media type every description resource is
	// available in (lws10-core "Auxiliary description resource").
	MediaTurtle       = "text/turtle"
	MediaJSONPatch    = "application/json-patch+json"
	MediaLWSQueryJSON = "application/lws-query+json"
	MediaLDJSON       = "application/ld+json"
	MediaJSON         = "application/json"
	MediaProblemJSON  = "application/problem+json"
	MediaForm         = "application/x-www-form-urlencoded"
)

// lwsJSONLDAccept is the LWS JSON-LD Accept: JSON-LD in the LWS profile
// first, then application/lws+json, the media type of the drafts before 23
// November 2026. It is sent on every read of a JSON-LD document in the LWS
// profile (containers, subscriptions, access documents, index pages).
const lwsJSONLDAccept = MediaLWSJSONLD + ", " + MediaLWSJSON + ";q=0.9"

// Storage description service types and subscription types.
const (
	ServiceStorageRoot    = "StorageRoot"
	ServiceNotification   = "NotificationService"
	ServiceAccessRequest  = "AccessRequestService"
	ServiceAccessGrant    = "AccessGrantService"
	ServiceTypeIndex      = "TypeIndexService"
	ServiceTypeSearch     = "TypeSearchService"
	SubscriptionWebhook   = "WebhookSubscription"
	OpenIDProviderService = LWSNamespace + "OpenIdProvider"
)

// Storage description capability types.
const (
	// CapabilityMoveResource is the capability of a storage that moves
	// resources between containers (see [StorageDescription.MoveCapability]).
	CapabilityMoveResource = "MoveResource"
	// CapabilityExposedMetadata is the capability of a storage whose container
	// listings carry properties from members' description resources (see
	// [StorageDescription.ExposedMetadataCapability]).
	CapabilityExposedMetadata = "ExposedMetadata"
)

// Specifications, the conformsTo of a storage description's services and
// capabilities (lws10-core "Specification Versions"). A later version of a
// specification has another URI. The access services' is [ODRLProfile].
const (
	// SpecCore is lws10-core, which a StorageRoot service names.
	SpecCore = "https://www.w3.org/TR/lws10-core/"
	// SpecWebhook is the webhook notification suite, which a
	// NotificationService that supports WebhookSubscription names.
	SpecWebhook = "https://www.w3.org/TR/lws10-notifications-webhook/"
)

// OAuth 2.0 token exchange and authentication suite token types.
const (
	GrantTypeTokenExchange    = "urn:ietf:params:oauth:grant-type:token-exchange"
	TokenTypeIDToken          = "urn:ietf:params:oauth:token-type:id_token"
	TokenTypeSAML2            = "urn:ietf:params:oauth:token-type:saml2"
	TokenTypeJWT              = "urn:ietf:params:oauth:token-type:jwt"
	TokenTypeAccessToken      = "urn:ietf:params:oauth:token-type:access_token"
	WellKnownLWSConfiguration = "/.well-known/lws-configuration"
	// WellKnownOAuthProtectedResource is the well-known path of protected
	// resource metadata (RFC 9728).
	WellKnownOAuthProtectedResource = "/.well-known/oauth-protected-resource"
)

// Access requests and grants (lws10-access), with the LWS ODRL Access
// Profile (lws10-odrl-profile).
const (
	// ODRLProfile is the LWS ODRL Access Profile: a policy's profile, and the
	// access services' conformsTo.
	ODRLProfile = "https://www.w3.org/TR/lws10-odrl-profile/"
	// ODRLContext is the LWS ODRL Access Profile's JSON-LD context.
	ODRLContext = "https://www.w3.org/ns/lws/odrl/v1"
	// AccessProfile is the access profile of the drafts before 15 December
	// 2026.
	//
	// Deprecated: use ODRLProfile.
	AccessProfile     = LWSNamespace + "AccessProfile"
	TypeAccessRequest = "AccessRequest"
	TypeAccessGrant   = "AccessGrant"
	// TypeRequest is the ODRL policy type of an access request's policies.
	TypeRequest = "Request"
	// TypeAgreement is the ODRL policy type of an access grant's policies.
	TypeAgreement = "Agreement"
	// TypeAssetCollection is a container target with its members.
	TypeAssetCollection = "AssetCollection"
	// TypeAccessPolicy is the policy type of the drafts before 15 December
	// 2026, still read.
	//
	// Deprecated: policies are ODRL Requests and Agreements.
	TypeAccessPolicy = "AccessPolicy"
	// XSDDateTime is the datatype of a dateTime right operand.
	XSDDateTime = "xsd:dateTime"

	ActionRead   = "read"
	ActionModify = "modify"
	ActionCreate = "create"
	ActionDelete = "delete"

	OperandClient   = "client"
	OperandFormat   = "format"
	OperandType     = "type"
	OperandPurpose  = "purpose"
	OperandDateTime = "dateTime"

	OperatorEq      = "eq"
	OperatorIsAnyOf = "isAnyOf"
	OperatorGteq    = "gteq"
	OperatorLteq    = "lteq"

	// PublicAgent denotes public access (foaf:Agent).
	PublicAgent = "http://xmlns.com/foaf/0.1/Agent"
)

// Prefer header values.
const (
	PreferSetLinkset    = "set-linkset"
	PreferLinkRelations = LWSNamespace + "PreferLinkRelations"
)

// Activity Streams activity types used in notifications.
const (
	ActivityCreate = "Create"
	ActivityUpdate = "Update"
	ActivityDelete = "Delete"
	ActivityMove   = "Move"
	// TypeNotification is the type of a notification envelope.
	TypeNotification = "Notification"
)
