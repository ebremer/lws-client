// SPDX-License-Identifier: MIT

package lws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"time"
)

// Constraint is an ODRL constraint of a permission, or a refinement of an
// asset collection target, which has the same shape (the LWS ODRL Access
// Profile). A right operand that is a URI is a node object {"id": uri}, a
// plain string an xsd:string, and other values value objects
// {"@value": lexical, "type": datatype}; a decoded one is kept as received.
type Constraint struct {
	LeftOperand string `json:"leftOperand"`
	Operator    string `json:"operator"`
	// RightOperand is a string, a node object, a value object or an array
	// of them, as JSON values (map[string]any, []any, string…).
	RightOperand any `json:"rightOperand"`
}

// nodeObject is the JSON-LD node object of a URI right operand.
func nodeObject(uri string) map[string]any { return map[string]any{"id": uri} }

func nodeObjects(uris []string) []any {
	out := make([]any, len(uris))
	for i, u := range uris {
		out[i] = nodeObject(u)
	}
	return out
}

// dateTimeValue is the value object of a dateTime right operand.
func dateTimeValue(t time.Time) map[string]any {
	return map[string]any{"@value": t.UTC().Format(time.RFC3339), "type": XSDDateTime}
}

// PurposeConstraint restricts access to a purpose (purpose eq {"id": uri}).
func PurposeConstraint(uri string) Constraint {
	return Constraint{OperandPurpose, OperatorEq, nodeObject(uri)}
}

// PurposeAnyOf restricts access to any of the purposes.
func PurposeAnyOf(uris ...string) Constraint {
	return Constraint{OperandPurpose, OperatorIsAnyOf, nodeObjects(uris)}
}

// ClientConstraint restricts access to one client application, by the
// client identifier in the agent's authentication credential.
func ClientConstraint(clientID string) Constraint {
	return Constraint{OperandClient, OperatorEq, clientID}
}

// FormatConstraint is a refinement of an asset collection: members of one
// media type.
func FormatConstraint(mediaType string) Constraint {
	return Constraint{OperandFormat, OperatorEq, mediaType}
}

// FormatAnyOf is a refinement of an asset collection: members of any of the
// media types.
func FormatAnyOf(mediaTypes ...string) Constraint {
	return Constraint{OperandFormat, OperatorIsAnyOf, append([]string(nil), mediaTypes...)}
}

// TypeConstraint is a refinement of an asset collection: members of one type
// (their rel="type" links).
func TypeConstraint(typeIRI string) Constraint {
	return Constraint{OperandType, OperatorEq, nodeObject(typeIRI)}
}

// TypeAnyOf is a refinement of an asset collection: members of any of the
// types.
func TypeAnyOf(typeIRIs ...string) Constraint {
	return Constraint{OperandType, OperatorIsAnyOf, nodeObjects(typeIRIs)}
}

// NotBefore limits access to times at or after t (dateTime gteq, an
// xsd:dateTime value object).
func NotBefore(t time.Time) Constraint {
	return Constraint{OperandDateTime, OperatorGteq, dateTimeValue(t)}
}

// NotAfter limits access to times at or before t (dateTime lteq, an
// xsd:dateTime value object).
func NotAfter(t time.Time) Constraint {
	return Constraint{OperandDateTime, OperatorLteq, dateTimeValue(t)}
}

// AccessTarget is what a permission applies to: one Storage Resource
// (Resource; a container as a single resource does not cover its members),
// or the asset collection of a container (Source): the container and
// everything in it that satisfies every refinement.
type AccessTarget struct {
	Resource    string
	Source      string
	Refinements []Constraint
}

// ResourceTarget is a single Storage Resource.
func ResourceTarget(uri string) AccessTarget { return AccessTarget{Resource: uri} }

// CollectionTarget is the asset collection of a container, narrowed by
// refinements.
func CollectionTarget(container string, refinements ...Constraint) AccessTarget {
	return AccessTarget{Source: container, Refinements: refinements}
}

// IsCollection reports whether the target is an asset collection.
func (t AccessTarget) IsCollection() bool { return t.Source != "" }

// MarshalJSON writes a single resource as its URI and an asset collection as
// {"type": "AssetCollection", "source": …, "refinement": […]}.
func (t AccessTarget) MarshalJSON() ([]byte, error) {
	if t.Source != "" {
		return json.Marshal(struct {
			Type       string       `json:"type"`
			Source     string       `json:"source"`
			Refinement []Constraint `json:"refinement,omitempty"`
		}{TypeAssetCollection, t.Source, t.Refinements})
	}
	if t.Resource == "" {
		return nil, errors.New("lws: an access target needs a resource or a source container")
	}
	return json.Marshal(t.Resource)
}

// isAssetCollection reports whether types names ODRL's AssetCollection.
func isAssetCollection(types TypeList) bool {
	for _, t := range types {
		if t == TypeAssetCollection || t == odrlNamespace+TypeAssetCollection || t == "odrl:"+TypeAssetCollection {
			return true
		}
	}
	return false
}

const odrlNamespace = "http://www.w3.org/ns/odrl/2/"

// decodeTargets reads a target member: one value or an array; a string is a
// single resource, an AssetCollection with a source an asset collection, and
// anything else is skipped.
func decodeTargets(raw json.RawMessage) ([]AccessTarget, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var values []json.RawMessage
	if raw[0] == '[' {
		if err := json.Unmarshal(raw, &values); err != nil {
			return nil, err
		}
	} else {
		values = []json.RawMessage{raw}
	}
	var out []AccessTarget
	for _, v := range values {
		var uri string
		if json.Unmarshal(v, &uri) == nil {
			out = append(out, ResourceTarget(uri))
			continue
		}
		var collection struct {
			Type       TypeList     `json:"type"`
			Source     string       `json:"source"`
			Refinement []Constraint `json:"refinement"`
		}
		if json.Unmarshal(v, &collection) == nil && collection.Source != "" && isAssetCollection(collection.Type) {
			out = append(out, CollectionTarget(collection.Source, collection.Refinement...))
		}
	}
	return out, nil
}

// Permission is an ODRL permission: what may be done (Actions), by whom
// (Assignee), to what (Targets), granted by whom (Assigner, required in an
// access grant), under which Constraints.
type Permission struct {
	Actions     []string
	Assignee    string
	Assigner    string
	Targets     []AccessTarget
	Constraints []Constraint
}

// NewPermission returns a permission for assignee (or PublicAgent) with the
// given actions (ActionRead, ActionModify, ActionCreate, ActionDelete).
func NewPermission(assignee string, actions ...string) Permission {
	return Permission{Actions: actions, Assignee: assignee}
}

// WithTargets returns a copy of the permission with targets appended.
func (p Permission) WithTargets(ts ...AccessTarget) Permission {
	p.Targets = append(append([]AccessTarget(nil), p.Targets...), ts...)
	return p
}

// WithAssigner returns a copy of the permission granted by assigner.
func (p Permission) WithAssigner(assigner string) Permission {
	p.Assigner = assigner
	return p
}

// WithConstraints returns a copy of the permission with constraints appended.
func (p Permission) WithConstraints(cs ...Constraint) Permission {
	p.Constraints = append(append([]Constraint(nil), p.Constraints...), cs...)
	return p
}

// MarshalJSON writes the permission; one target is written as itself, several
// as an array.
func (p Permission) MarshalJSON() ([]byte, error) {
	var target any = p.Targets
	if len(p.Targets) == 1 {
		target = p.Targets[0]
	}
	return json.Marshal(struct {
		Action     []string     `json:"action"`
		Assigner   string       `json:"assigner,omitempty"`
		Assignee   string       `json:"assignee"`
		Target     any          `json:"target"`
		Constraint []Constraint `json:"constraint,omitempty"`
	}{p.Actions, p.Assigner, p.Assignee, target, p.Constraints})
}

// UnmarshalJSON reads a permission.
func (p *Permission) UnmarshalJSON(data []byte) error {
	var raw struct {
		Action     TypeList        `json:"action"`
		Assignee   string          `json:"assignee"`
		Assigner   string          `json:"assigner"`
		Target     json.RawMessage `json:"target"`
		Constraint []Constraint    `json:"constraint"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	targets, err := decodeTargets(raw.Target)
	if err != nil {
		return err
	}
	*p = Permission{Actions: []string(raw.Action), Assignee: raw.Assignee, Assigner: raw.Assigner, Targets: targets, Constraints: raw.Constraint}
	return nil
}

func (p Permission) validate(grant bool) error {
	if len(p.Actions) == 0 {
		return errors.New("lws: a permission needs at least one action")
	}
	if p.Assignee == "" {
		return errors.New("lws: a permission needs an assignee")
	}
	if grant && p.Assigner == "" {
		return errors.New("lws: a permission of an access grant needs an assigner")
	}
	if len(p.Targets) == 0 {
		return errors.New("lws: a permission needs at least one target")
	}
	for _, t := range p.Targets {
		if t.Source == "" && t.Resource == "" {
			return errors.New("lws: an access target needs a resource or a source container")
		}
	}
	return nil
}

// AccessPolicy is one entry of an access request's or grant's "access" set:
// an ODRL Request (in a request) or Agreement (in a grant) of the LWS ODRL
// Access Profile (lws10-odrl-profile, since 15 December 2026). A policy of
// the drafts before (type AccessPolicy, with its own action, assignee, target
// and constraint) decodes as a policy of one permission whose targets are its
// target's values, single resources, and is written again in the new shape.
type AccessPolicy struct {
	// Types defaults to Request or Agreement when written.
	Types TypeList
	// UID is the policy's identifier, if any.
	UID string
	// Profile defaults to ODRLProfile when written.
	Profile     string
	Permissions []Permission
}

// NewAccessPolicy returns a policy of the given permissions.
func NewAccessPolicy(permissions ...Permission) AccessPolicy {
	return AccessPolicy{Permissions: permissions}
}

// WithUID returns a copy of the policy identified by uid.
func (p AccessPolicy) WithUID(uid string) AccessPolicy {
	p.UID = uid
	return p
}

// UnmarshalJSON reads a policy of either shape.
func (p *AccessPolicy) UnmarshalJSON(data []byte) error {
	var raw struct {
		Type       TypeList        `json:"type"`
		UID        any             `json:"uid"`
		Profile    any             `json:"profile"`
		Permission json.RawMessage `json:"permission"`
		Action     TypeList        `json:"action"`
		Assignee   string          `json:"assignee"`
		Target     json.RawMessage `json:"target"`
		Constraint []Constraint    `json:"constraint"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if perm := bytes.TrimSpace(raw.Permission); len(perm) > 0 && perm[0] == '[' {
		var permissions []Permission
		if err := json.Unmarshal(perm, &permissions); err != nil {
			return err
		}
		uid, _ := raw.UID.(string)
		profile, _ := raw.Profile.(string)
		*p = AccessPolicy{Types: raw.Type, UID: uid, Profile: profile, Permissions: permissions}
		return nil
	}
	// The drafts before 15 December 2026.
	var target struct {
		Value TypeList `json:"value"`
	}
	var targets []AccessTarget
	if t := bytes.TrimSpace(raw.Target); len(t) > 0 && t[0] == '{' && json.Unmarshal(t, &target) == nil {
		for _, v := range target.Value {
			targets = append(targets, ResourceTarget(v))
		}
	}
	*p = AccessPolicy{Types: raw.Type, Permissions: []Permission{{
		Actions: []string(raw.Action), Assignee: raw.Assignee, Targets: targets, Constraints: raw.Constraint,
	}}}
	return nil
}

// policyJSON is a policy as written in a document of the given kind: its
// AccessPolicy type of the earlier drafts gives way to Request or Agreement,
// and it gets the profile when it has none.
func (p AccessPolicy) policyJSON(kind string) any {
	policyType := TypeRequest
	if kind == TypeAccessGrant {
		policyType = TypeAgreement
	}
	var types []string
	hasPolicyType := false
	for _, t := range p.Types {
		if TypeEquals(t, TypeAccessPolicy) {
			continue
		}
		if t == policyType {
			hasPolicyType = true
		}
		types = append(types, t)
	}
	if !hasPolicyType {
		types = append([]string{policyType}, types...)
	}
	profile := p.Profile
	if profile == "" {
		profile = ODRLProfile
	}
	return struct {
		Type       []string     `json:"type"`
		UID        string       `json:"uid,omitempty"`
		Profile    string       `json:"profile"`
		Permission []Permission `json:"permission"`
	}{types, p.UID, profile, p.Permissions}
}

func (p AccessPolicy) validate(grant bool) error {
	if len(p.Permissions) == 0 {
		return errors.New("lws: an access policy needs at least one permission")
	}
	for _, perm := range p.Permissions {
		if err := perm.validate(grant); err != nil {
			return err
		}
	}
	return nil
}

// accessDocument is the shared shape of access requests and grants.
type accessDocument struct {
	ID      string
	Types   TypeList
	Storage string
	Inbox   string
	Access  []AccessPolicy
	Raw     json.RawMessage
}

func (d accessDocument) marshal(requiredType string) ([]byte, error) {
	if err := d.validate(requiredType); err != nil {
		return nil, err
	}
	types := d.Types
	if len(types) == 0 {
		types = TypeList{requiredType}
	}
	policies := make([]any, len(d.Access))
	for i, p := range d.Access {
		policies[i] = p.policyJSON(requiredType)
	}
	doc := map[string]any{
		"@context": []string{LWSContext, ODRLContext},
		"type":     types,
		"storage":  d.Storage,
		"access":   policies,
	}
	if d.ID != "" {
		doc["id"] = d.ID
	}
	if d.Inbox != "" {
		doc["inbox"] = d.Inbox
	}
	return json.Marshal(doc)
}

func (d accessDocument) validate(requiredType string) error {
	if len(d.Types) > 0 && !d.Types.Has(requiredType) {
		return errors.New("lws: type must include " + requiredType)
	}
	if d.Storage == "" {
		return errors.New("lws: storage is required")
	}
	if len(d.Access) == 0 {
		return errors.New("lws: at least one access policy is required")
	}
	for _, p := range d.Access {
		if err := p.validate(requiredType == TypeAccessGrant); err != nil {
			return err
		}
	}
	return nil
}

func unmarshalAccess(data []byte, requiredType string) (accessDocument, error) {
	var doc struct {
		ID      string         `json:"id"`
		Type    TypeList       `json:"type"`
		Storage string         `json:"storage"`
		Inbox   string         `json:"inbox"`
		Access  []AccessPolicy `json:"access"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return accessDocument{}, err
	}
	if !doc.Type.Has(requiredType) {
		return accessDocument{}, protocolErr("document type %v does not include %s", []string(doc.Type), requiredType)
	}
	return accessDocument{ID: doc.ID, Types: doc.Type, Storage: doc.Storage, Inbox: doc.Inbox, Access: doc.Access,
		Raw: append(json.RawMessage(nil), data...)}, nil
}

// AccessRequest is a request by an agent for access to resources (the LWS
// Access Requests and Grants, lws10-access), its policies ODRL Requests.
type AccessRequest struct {
	// ID is the document's URL, when it has one (as read from a service).
	ID string
	// Types defaults to ["AccessRequest"].
	Types   TypeList
	Storage string
	// Inbox optionally receives notifications about the request.
	Inbox  string
	Access []AccessPolicy
	// Raw is the document as received (unset for locally built requests).
	Raw json.RawMessage
}

// NewAccessRequest returns an access request for storage.
func NewAccessRequest(storage string, policies ...AccessPolicy) *AccessRequest {
	return &AccessRequest{Types: TypeList{TypeAccessRequest}, Storage: storage, Access: policies}
}

func (r AccessRequest) document() accessDocument {
	return accessDocument{ID: r.ID, Types: r.Types, Storage: r.Storage, Inbox: r.Inbox, Access: r.Access}
}

// Validate checks the required members.
func (r *AccessRequest) Validate() error {
	return r.document().validate(TypeAccessRequest)
}

// MarshalJSON encodes the JSON-LD document in the LWS profile, with the ODRL
// profile's context.
func (r AccessRequest) MarshalJSON() ([]byte, error) {
	return r.document().marshal(TypeAccessRequest)
}

// UnmarshalJSON decodes an access request.
func (r *AccessRequest) UnmarshalJSON(data []byte) error {
	d, err := unmarshalAccess(data, TypeAccessRequest)
	if err != nil {
		return err
	}
	*r = AccessRequest{ID: d.ID, Types: d.Types, Storage: d.Storage, Inbox: d.Inbox, Access: d.Access, Raw: d.Raw}
	return nil
}

// AccessGrant is an authorization by a storage controller granting access
// to resources, its policies ODRL Agreements whose permissions name their
// assigner. A grant is a record, not a token: the server adjusts its access
// policies when grants are created or revoked.
type AccessGrant struct {
	// ID is the document's URL, when it has one (as read from a service).
	ID string
	// Types defaults to ["AccessGrant"].
	Types   TypeList
	Storage string
	Inbox   string
	Access  []AccessPolicy
	Raw     json.RawMessage
}

// NewAccessGrant returns an access grant for storage.
func NewAccessGrant(storage string, policies ...AccessPolicy) *AccessGrant {
	return &AccessGrant{Types: TypeList{TypeAccessGrant}, Storage: storage, Access: policies}
}

func (g AccessGrant) document() accessDocument {
	return accessDocument{ID: g.ID, Types: g.Types, Storage: g.Storage, Inbox: g.Inbox, Access: g.Access}
}

// Validate checks the required members.
func (g *AccessGrant) Validate() error {
	return g.document().validate(TypeAccessGrant)
}

// MarshalJSON encodes the JSON-LD document in the LWS profile, with the ODRL
// profile's context.
func (g AccessGrant) MarshalJSON() ([]byte, error) {
	return g.document().marshal(TypeAccessGrant)
}

// UnmarshalJSON decodes an access grant.
func (g *AccessGrant) UnmarshalJSON(data []byte) error {
	d, err := unmarshalAccess(data, TypeAccessGrant)
	if err != nil {
		return err
	}
	*g = AccessGrant{ID: d.ID, Types: d.Types, Storage: d.Storage, Inbox: d.Inbox, Access: d.Access, Raw: d.Raw}
	return nil
}

func (c *Client) postAccess(ctx context.Context, serviceURL string, doc json.Marshaler, opts []CallOption) (string, error) {
	data, err := doc.MarshalJSON()
	if err != nil {
		return "", err
	}
	o := applyCallOptions(opts)
	if o.accept == "" {
		o.accept = lwsJSONLDAccept
	}
	resp, _, err := c.executeJSON(ctx, http.MethodPost, serviceURL, json.RawMessage(data), MediaLWSJSONLD, o)
	if err != nil {
		return "", err
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", protocolErr("access endpoint response has no Location header")
	}
	return resolveURL(responseURL(resp), loc), nil
}

func (c *Client) getAccess(ctx context.Context, url string, v json.Unmarshaler, opts []CallOption) error {
	o := applyCallOptions(opts)
	if o.accept == "" {
		o.accept = lwsJSONLDAccept
	}
	_, body, err := c.execute(ctx, http.MethodGet, url, nil, "", o)
	if err != nil {
		return err
	}
	if err := v.UnmarshalJSON(body); err != nil {
		var pe *ProtocolError
		if errors.As(err, &pe) {
			return err
		}
		return &ProtocolError{Message: "malformed access document", Err: err}
	}
	return nil
}

// RequestAccess submits an access request to the AccessRequestService
// endpoint serviceURL and returns the URL of the created request.
func (c *Client) RequestAccess(ctx context.Context, serviceURL string, req *AccessRequest, opts ...CallOption) (string, error) {
	return c.postAccess(ctx, serviceURL, req, opts)
}

// ListAccessRequests iterates over the access requests listed by the
// endpoint.
func (c *Client) ListAccessRequests(ctx context.Context, serviceURL string, opts ...CallOption) iter.Seq2[ContainedResource, error] {
	return flattenPages(c.pages(ctx, serviceURL, false, opts))
}

// GetAccessRequest retrieves an access request.
func (c *Client) GetAccessRequest(ctx context.Context, url string, opts ...CallOption) (*AccessRequest, error) {
	var r AccessRequest
	if err := c.getAccess(ctx, url, &r, opts); err != nil {
		return nil, err
	}
	return &r, nil
}

// CancelAccessRequest deletes an access request.
func (c *Client) CancelAccessRequest(ctx context.Context, url string, opts ...CallOption) error {
	return c.Delete(ctx, url, opts...)
}

// GrantAccess creates an access grant at the AccessGrantService endpoint
// serviceURL and returns the URL of the grant.
func (c *Client) GrantAccess(ctx context.Context, serviceURL string, grant *AccessGrant, opts ...CallOption) (string, error) {
	return c.postAccess(ctx, serviceURL, grant, opts)
}

// ListAccessGrants iterates over the access grants listed by the endpoint.
func (c *Client) ListAccessGrants(ctx context.Context, serviceURL string, opts ...CallOption) iter.Seq2[ContainedResource, error] {
	return flattenPages(c.pages(ctx, serviceURL, false, opts))
}

// GetAccessGrant retrieves an access grant.
func (c *Client) GetAccessGrant(ctx context.Context, url string, opts ...CallOption) (*AccessGrant, error) {
	var g AccessGrant
	if err := c.getAccess(ctx, url, &g, opts); err != nil {
		return nil, err
	}
	return &g, nil
}

// RevokeAccessGrant deletes (revokes) an access grant.
func (c *Client) RevokeAccessGrant(ctx context.Context, url string, opts ...CallOption) error {
	return c.Delete(ctx, url, opts...)
}
