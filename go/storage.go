// SPDX-License-Identifier: MIT

package lws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// StorageDescription describes a storage: its services, capabilities and
// verification methods. It is a specialisation of a W3C Controlled
// Identifier document (media type application/cid; application/lws+cid in the
// drafts before 23 November 2026).
type StorageDescription struct {
	// ID is the canonical URI of the storage.
	ID                  string
	Types               TypeList
	Services            []Service
	Capabilities        []Capability
	VerificationMethods []VerificationMethod
	// Authentication lists the verification methods (by reference or
	// embedded) usable for authentication, e.g. webhook signing keys.
	Authentication []VerificationRelationship
	// Raw is the original JSON document.
	Raw json.RawMessage
}

// Service is an entry of a storage description's "service" set.
type Service struct {
	ID    string
	Types TypeList
	// ServiceEndpoint is the absolute URI of the service.
	ServiceEndpoint string
	// Raw holds every member of the service object, including extension
	// members such as subscriptionType or conformsTo.
	Raw map[string]json.RawMessage
}

// HasType reports whether the service has the given type.
func (s Service) HasType(t string) bool { return s.Types.Has(t) }

// Property decodes the named member of the service object into v.
func (s Service) Property(name string, v any) error {
	raw, ok := s.Raw[name]
	if !ok {
		return errors.New("lws: service has no property " + name)
	}
	return json.Unmarshal(raw, v)
}

// Strings returns the named member as a list of strings (accepting a single
// string or an array, whose entries that are not strings are skipped).
func (s Service) Strings(name string) []string { return stringList(s.Raw[name]) }

// SubscriptionTypes returns the "subscriptionType" member of a
// NotificationService.
func (s Service) SubscriptionTypes() []string { return s.Strings("subscriptionType") }

// ConformsTo returns the URIs of the specifications the service implements
// (lws10-core "Specification Versions"), as received; none when it names
// none, as in the drafts before 18 December 2026. Ignore the ones you do not
// recognise.
func (s Service) ConformsTo() []string { return s.Strings("conformsTo") }

// Capability is an entry of a storage description's "capability" set.
type Capability struct {
	ID    string
	Types TypeList
	Raw   map[string]json.RawMessage
}

// HasType reports whether the capability has the given type.
func (c Capability) HasType(t string) bool { return c.Types.Has(t) }

// ConformsTo returns the URIs of the specifications the capability names
// itself (lws10-core "Specification Versions"), as received; none when it
// names none.
func (c Capability) ConformsTo() []string { return stringList(c.Raw["conformsTo"]) }

// Property decodes the named member of the capability object into v.
func (c Capability) Property(name string, v any) error {
	raw, ok := c.Raw[name]
	if !ok {
		return errors.New("lws: capability has no property " + name)
	}
	return json.Unmarshal(raw, v)
}

// VerificationMethod is a Controlled Identifier verification method.
type VerificationMethod struct {
	// ID is the method identifier exactly as written (it may be relative,
	// e.g. "#key-1").
	ID           string          `json:"id"`
	Type         string          `json:"type"`
	Controller   string          `json:"controller,omitempty"`
	PublicKeyJWK *JWK            `json:"publicKeyJwk,omitempty"`
	Raw          json.RawMessage `json:"-"`
}

// VerificationRelationship is an entry of a verification relationship such as
// "authentication": either a reference to a verification method or an
// embedded one.
type VerificationRelationship struct {
	Reference string
	Embedded  *VerificationMethod
}

// ParseStorageDescription parses a storage description. Relative service
// endpoints are resolved against baseURL (which may be empty). It fails with
// a *ProtocolError if the document's type does not include "Storage".
func ParseStorageDescription(data []byte, baseURL string) (*StorageDescription, error) {
	var doc struct {
		ID                 string            `json:"id"`
		Type               TypeList          `json:"type"`
		Service            json.RawMessage   `json:"service"`
		Capability         json.RawMessage   `json:"capability"`
		VerificationMethod json.RawMessage   `json:"verificationMethod"`
		Authentication     []json.RawMessage `json:"authentication"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, &ProtocolError{Message: "malformed storage description", Err: err}
	}
	if !doc.Type.Has(TypeStorage) {
		return nil, protocolErr("storage description type %v does not include Storage", []string(doc.Type))
	}
	base := baseURL
	if doc.ID != "" {
		base = resolveURL(baseURL, doc.ID)
	}
	sd := &StorageDescription{ID: resolveURL(baseURL, doc.ID), Types: doc.Type, Raw: append(json.RawMessage(nil), data...)}
	for _, raw := range objectList(doc.Service) {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, &ProtocolError{Message: "malformed service", Err: err}
		}
		// A controlled identifier document may hold services whose endpoint is
		// a map or a set (CID 1.0): not services a client of LWS can use, and no
		// reason to refuse the description.
		var endpoint *string
		if json.Unmarshal(m["serviceEndpoint"], &endpoint) != nil || endpoint == nil {
			continue
		}
		s := Service{Raw: m}
		_ = json.Unmarshal(m["id"], &s.ID)
		_ = json.Unmarshal(m["type"], &s.Types)
		s.ServiceEndpoint = resolveURL(base, *endpoint)
		sd.Services = append(sd.Services, s)
	}
	for _, raw := range objectList(doc.Capability) {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, &ProtocolError{Message: "malformed capability", Err: err}
		}
		cp := Capability{Raw: m}
		_ = json.Unmarshal(m["id"], &cp.ID)
		_ = json.Unmarshal(m["type"], &cp.Types)
		sd.Capabilities = append(sd.Capabilities, cp)
	}
	for _, raw := range objectList(doc.VerificationMethod) {
		vm, err := parseVerificationMethod(raw)
		if err != nil {
			return nil, err
		}
		sd.VerificationMethods = append(sd.VerificationMethods, *vm)
	}
	for _, raw := range doc.Authentication {
		raw = bytes.TrimSpace(raw)
		if len(raw) > 0 && raw[0] == '"' {
			var ref string
			_ = json.Unmarshal(raw, &ref)
			sd.Authentication = append(sd.Authentication, VerificationRelationship{Reference: ref})
			continue
		}
		vm, err := parseVerificationMethod(raw)
		if err != nil {
			return nil, err
		}
		sd.Authentication = append(sd.Authentication, VerificationRelationship{Embedded: vm})
	}
	return sd, nil
}

func parseVerificationMethod(raw json.RawMessage) (*VerificationMethod, error) {
	var vm VerificationMethod
	if err := json.Unmarshal(raw, &vm); err != nil {
		return nil, &ProtocolError{Message: "malformed verification method", Err: err}
	}
	vm.Raw = append(json.RawMessage(nil), raw...)
	return &vm, nil
}

// objectList accepts a JSON object or an array of objects.
func objectList(raw json.RawMessage) []json.RawMessage {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if raw[0] == '{' {
		return []json.RawMessage{raw}
	}
	var list []json.RawMessage
	_ = json.Unmarshal(raw, &list)
	return list
}

// stringList reads a JSON string, or the strings of an array, as a list;
// entries and values of other types are skipped.
func stringList(raw json.RawMessage) []string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil
	}
	entries := []json.RawMessage{raw}
	if raw[0] == '[' {
		entries = nil
		_ = json.Unmarshal(raw, &entries)
	}
	var out []string
	for _, e := range entries {
		var s string
		if e = bytes.TrimSpace(e); len(e) > 0 && e[0] == '"' && json.Unmarshal(e, &s) == nil {
			out = append(out, s)
		}
	}
	return out
}

// StorageRoot returns the URI of the storage root container. It fails with
// a *ProtocolError if the description has no StorageRoot service.
func (sd *StorageDescription) StorageRoot() (string, error) {
	if s, ok := sd.Service(ServiceStorageRoot); ok && s.ServiceEndpoint != "" {
		return s.ServiceEndpoint, nil
	}
	return "", protocolErr("storage description %s has no StorageRoot service", sd.ID)
}

// Service returns the first service with the given type.
func (sd *StorageDescription) Service(typ string) (Service, bool) {
	for _, s := range sd.Services {
		if s.HasType(typ) {
			return s, true
		}
	}
	return Service{}, false
}

// ServicesOfType returns every service with the given type.
func (sd *StorageDescription) ServicesOfType(typ string) []Service {
	var out []Service
	for _, s := range sd.Services {
		if s.HasType(typ) {
			out = append(out, s)
		}
	}
	return out
}

// Capability returns the first capability with the given type.
func (sd *StorageDescription) Capability(typ string) (Capability, bool) {
	for _, c := range sd.Capabilities {
		if c.HasType(typ) {
			return c, true
		}
	}
	return Capability{}, false
}

// MoveCapability is a storage's MoveResource capability (lws10-core "Storage
// Description Capabilities"): the storage moves a resource into another
// container when its up link changes (see [Client.Move]).
type MoveCapability struct {
	// AppliesTo lists the kinds of resource the storage moves, as received;
	// ["DataResource"] when the capability does not say, which lws10-core
	// makes mean data resources only.
	AppliesTo TypeList
	// PreservesIdentifier is nil when the capability does not say; then a
	// client must not assume that a moved resource keeps its URL.
	PreservesIdentifier *bool
	// ConformsTo lists the URIs of the specifications the capability follows:
	// its own, or the StorageRoot service's when it names none.
	ConformsTo []string
	Raw        map[string]json.RawMessage
}

// MovesDataResources reports whether the storage moves data resources.
func (m MoveCapability) MovesDataResources() bool { return m.AppliesTo.Has(TypeDataResource) }

// MovesContainers reports whether the storage moves containers (with
// everything in them).
func (m MoveCapability) MovesContainers() bool { return m.AppliesTo.Has(TypeContainer) }

// MoveCapability returns the storage's MoveResource capability. Without one,
// the up link of a resource is not modifiable, and a client must not assume
// it is.
func (sd *StorageDescription) MoveCapability() (MoveCapability, bool) {
	c, ok := sd.Capability(CapabilityMoveResource)
	if !ok {
		return MoveCapability{}, false
	}
	m := MoveCapability{AppliesTo: TypeList{"DataResource"}, ConformsTo: sd.coreConformsTo(c), Raw: c.Raw}
	var appliesTo TypeList
	if json.Unmarshal(c.Raw["appliesTo"], &appliesTo) == nil && appliesTo != nil {
		m.AppliesTo = appliesTo
	}
	var preserves *bool
	if json.Unmarshal(c.Raw["preservesIdentifier"], &preserves) == nil {
		m.PreservesIdentifier = preserves
	}
	return m, true
}

// ExposedMetadataCapability is a storage's ExposedMetadata capability
// (lws10-core "Storage Capabilities"): its container listings carry, for each
// member, the values of these properties in the member's description resource
// (see [ContainedResource.Properties]).
type ExposedMetadataCapability struct {
	// Properties lists the exposed properties' IRIs, as received: a single
	// string counts as a list of one, a node object as its string "@id" (or
	// "id"), and any other entry is skipped. It is empty when the capability
	// lists none.
	Properties []string
	// ConformsTo lists the URIs of the specifications the capability follows:
	// its own, or the StorageRoot service's when it names none.
	ConformsTo []string
	Raw        map[string]json.RawMessage
}

// Exposes reports whether listings may carry the property iri (compared
// exactly).
func (x ExposedMetadataCapability) Exposes(iri string) bool {
	for _, p := range x.Properties {
		if p == iri {
			return true
		}
	}
	return false
}

// ExposedMetadataCapability returns the storage's ExposedMetadata capability.
// Without one, its container listings carry no properties from description
// resources.
func (sd *StorageDescription) ExposedMetadataCapability() (ExposedMetadataCapability, bool) {
	c, ok := sd.Capability(CapabilityExposedMetadata)
	if !ok {
		return ExposedMetadataCapability{}, false
	}
	x := ExposedMetadataCapability{Properties: []string{}, ConformsTo: sd.coreConformsTo(c), Raw: c.Raw}
	raw := bytes.TrimSpace(c.Raw["properties"])
	var entries []json.RawMessage
	switch {
	case len(raw) == 0 || bytes.Equal(raw, []byte("null")):
	case raw[0] == '[':
		_ = json.Unmarshal(raw, &entries)
	default:
		entries = []json.RawMessage{raw}
	}
	for _, e := range entries {
		if iri, ok := iriOf(e); ok {
			x.Properties = append(x.Properties, iri)
		}
	}
	return x, true
}

// coreConformsTo returns the specifications that a capability whose type
// lws10-core defines follows: its own conformsTo, or, when it has none, the
// StorageRoot service's (lws10-core "Specification Versions").
func (sd *StorageDescription) coreConformsTo(c Capability) []string {
	if own := bytes.TrimSpace(c.Raw["conformsTo"]); len(own) > 0 && !bytes.Equal(own, []byte("null")) {
		return c.ConformsTo()
	}
	root, _ := sd.Service(ServiceStorageRoot)
	return root.ConformsTo()
}

// iriOf reads an IRI of an ExposedMetadata capability's "properties": a
// string, or a node object's string "@id" (else "id").
func iriOf(raw json.RawMessage) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return "", false
	}
	var s string
	switch raw[0] {
	case '"':
		if json.Unmarshal(raw, &s) == nil {
			return s, true
		}
	case '{':
		var obj map[string]json.RawMessage
		if json.Unmarshal(raw, &obj) != nil {
			return "", false
		}
		for _, key := range []string{"@id", "id"} {
			if v := bytes.TrimSpace(obj[key]); len(v) > 0 && v[0] == '"' && json.Unmarshal(v, &s) == nil {
				return s, true
			}
		}
	}
	return "", false
}

// NotificationService returns the NotificationService, if advertised.
func (sd *StorageDescription) NotificationService() (Service, bool) {
	return sd.Service(ServiceNotification)
}

// AccessRequestService returns the AccessRequestService, if advertised.
func (sd *StorageDescription) AccessRequestService() (Service, bool) {
	return sd.Service(ServiceAccessRequest)
}

// AccessGrantService returns the AccessGrantService, if advertised.
func (sd *StorageDescription) AccessGrantService() (Service, bool) {
	return sd.Service(ServiceAccessGrant)
}

// TypeIndexService returns the TypeIndexService, if advertised.
func (sd *StorageDescription) TypeIndexService() (Service, bool) {
	return sd.Service(ServiceTypeIndex)
}

// TypeSearchService returns the TypeSearchService, if advertised.
func (sd *StorageDescription) TypeSearchService() (Service, bool) {
	return sd.Service(ServiceTypeSearch)
}

// VerificationMethod finds a verification method by full id, by fragment
// ("#key-1" or "key-1"), or by an id that resolves (against the storage id)
// to the given id.
func (sd *StorageDescription) VerificationMethod(idOrFragment string) (*VerificationMethod, bool) {
	for i := range sd.VerificationMethods {
		if sd.idMatches(sd.VerificationMethods[i].ID, idOrFragment) {
			return &sd.VerificationMethods[i], true
		}
	}
	return nil, false
}

// IsAuthenticationMethod reports whether the verification method id is
// referenced (or embedded) in the authentication relationship.
func (sd *StorageDescription) IsAuthenticationMethod(id string) bool {
	for _, a := range sd.Authentication {
		ref := a.Reference
		if a.Embedded != nil {
			ref = a.Embedded.ID
		}
		if ref != "" && (sd.idMatches(ref, id) || sd.idMatches(id, ref)) {
			return true
		}
	}
	return false
}

// idMatches reports whether the method identifier candidate (as written in
// the document) denotes want (a full id, "#frag" or "frag").
func (sd *StorageDescription) idMatches(candidate, want string) bool {
	if candidate == want {
		return true
	}
	absCandidate := resolveURL(sd.ID, candidate)
	absWant := want
	if !strings.Contains(want, ":") {
		w := want
		if !strings.HasPrefix(w, "#") {
			w = "#" + w
		}
		absWant = resolveURL(sd.ID, w)
	}
	return absCandidate == absWant
}

// storageDescriptionAccept is the Accept header of a storage description
// request: application/cid first, then application/lws+cid, the media type
// of the drafts before 23 November 2026.
const storageDescriptionAccept = MediaCID + ", " + MediaLWSCID + ";q=0.9, " + MediaLDJSON + ";q=0.8, " + MediaJSON + ";q=0.7"

// GetStorageDescription retrieves and parses the storage description at
// storageURL.
func (c *Client) GetStorageDescription(ctx context.Context, storageURL string, opts ...CallOption) (*StorageDescription, error) {
	o := applyCallOptions(opts)
	if o.accept == "" {
		o.accept = storageDescriptionAccept
	}
	resp, body, err := c.execute(ctx, http.MethodGet, storageURL, nil, "", o)
	if err != nil {
		return nil, err
	}
	return ParseStorageDescription(body, responseURL(resp))
}

// DiscoverStorage finds the storage that contains resourceURL (via the
// rel="https://www.w3.org/ns/lws#storage" link of a HEAD response, falling
// back to GET when HEAD is not allowed) and retrieves its description.
func (c *Client) DiscoverStorage(ctx context.Context, resourceURL string, opts ...CallOption) (*StorageDescription, error) {
	storage, err := c.storageLink(ctx, resourceURL, opts)
	if err != nil {
		return nil, err
	}
	return c.GetStorageDescription(ctx, storage, opts...)
}

func (c *Client) storageLink(ctx context.Context, resourceURL string, opts []CallOption) (string, error) {
	m, err := c.Head(ctx, resourceURL, opts...)
	if err != nil {
		var he *HTTPError
		if !errors.As(err, &he) {
			return "", err
		}
		// A 401 may still advertise the storage; a 405/501 means HEAD is not
		// supported, so fall back to GET.
		if l, ok := findOwnLink(ParseLinkHeader(he.URL, he.Header.Values("Link")...), RelStorage, he.URL); ok {
			return l.Href, nil
		}
		if he.StatusCode != http.StatusMethodNotAllowed && he.StatusCode != http.StatusNotImplemented {
			return "", err
		}
		r, gerr := c.Read(ctx, resourceURL, opts...)
		if gerr != nil {
			return "", gerr
		}
		m = &r.ResourceMetadata
	}
	if m.Storage == "" {
		return "", protocolErr("%s has no %s link", resourceURL, RelStorage)
	}
	return m.Storage, nil
}

// LinksetURL returns the URI of the resource's linkset (rel="linkset").
func (c *Client) LinksetURL(ctx context.Context, resourceURL string, opts ...CallOption) (string, error) {
	m, err := c.Head(ctx, resourceURL, opts...)
	if err != nil {
		return "", err
	}
	if m.Linkset == "" {
		return "", protocolErr("%s has no linkset link", resourceURL)
	}
	return m.Linkset, nil
}
