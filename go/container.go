// SPDX-License-Identifier: MIT

package lws

import (
	"bytes"
	"context"
	"encoding/json"
	"iter"
	"net/http"
	"strconv"
	"time"
)

// ContainerPage is one page of a container representation (or of a
// container-shaped result such as a type search).
type ContainerPage struct {
	// ID is the absolute URI of the container; for a page of search results
	// without one, the page's own URL.
	ID    string
	Types TypeList
	// TotalItems is the number of members visible to the client across all
	// pages (it may be approximate), or -1 when the server omitted it.
	TotalItems int64
	// Items are the members on this page.
	Items []ContainedResource
	// First, Next, Prev and Last are the absolute pagination URIs from the
	// Link header (empty when absent). They are opaque: follow them as-is.
	First, Next, Prev, Last string
	Metadata                ResourceMetadata
	Raw                     json.RawMessage
}

// IsContainer reports whether the page describes a container.
func (p *ContainerPage) IsContainer() bool {
	return p.Types.Has(TypeContainer) || p.Metadata.IsContainer()
}

// ContainedResource describes one member of a container.
type ContainedResource struct {
	// ID is the absolute URI of the member.
	ID    string
	Types TypeList
	// Representations are the representations of a data resource, in the
	// listing's order (a container has none).
	Representations []Representation
	// Format is the first representation's media type (empty when there is
	// none).
	Format string
	// Size is the first representation's size in bytes, or -1 when absent.
	Size int64
	// Modified is the parsed modification time; zero when absent or
	// unparseable (see ModifiedRaw).
	Modified    time.Time
	ModifiedRaw string
	// Properties is the exposed metadata (lws10-core "Enriching contained
	// resource descriptions"): the item's members whose names are absolute
	// IRIs, in document order, with their JSON-LD values as received. A
	// storage with an ExposedMetadata capability copies them from the
	// member's description resource.
	Properties []ExposedProperty
	Raw        json.RawMessage
}

// ExposedProperty is a member of a listed item whose name is an absolute IRI.
type ExposedProperty struct {
	// IRI is the member's name: the property's full IRI.
	IRI string
	// Value is the member's JSON-LD value as received: a string, a value or
	// node object ({"@value": …} or {"@id": …}), or an array of them. The
	// client does not interpret RDF.
	Value json.RawMessage
}

// Representation is a representation of a listed data resource: one member
// of its "representations".
type Representation struct {
	// Format is the media type.
	Format string
	// Size in bytes, or -1 unless the listing gives a non-negative integer.
	Size int64
	// Raw is the JSON object (for an item of the drafts before 23 November
	// 2026, the item).
	Raw json.RawMessage
}

// IsContainer reports whether the member is a container.
func (r ContainedResource) IsContainer() bool { return r.Types.Has(TypeContainer) }

// IsDataResource reports whether the member is a data resource.
func (r ContainedResource) IsDataResource() bool { return r.Types.Has(TypeDataResource) }

// HasType reports whether the member has the given type.
func (r ContainedResource) HasType(t string) bool { return r.Types.Has(t) }

// Property returns the JSON value of the item's member named iri (an exposed
// property), as received.
func (r ContainedResource) Property(iri string) (json.RawMessage, bool) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(r.Raw, &obj) != nil {
		return nil, false
	}
	v, ok := obj[iri]
	return v, ok
}

type containerJSON struct {
	ID         string            `json:"id"`
	Type       TypeList          `json:"type"`
	TotalItems *json.Number      `json:"totalItems"`
	Items      []json.RawMessage `json:"items"`
}

// ParseContainerPage parses a container representation. Relative ids are
// resolved against baseURL and pagination links are taken from linkHeaders.
func ParseContainerPage(data []byte, baseURL string, linkHeaders ...string) (*ContainerPage, error) {
	var doc containerJSON
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, &ProtocolError{Message: "malformed container representation", Err: err}
	}
	id := resolveURL(baseURL, doc.ID)
	if id == "" {
		id = baseURL // the page's own URL when the body names no id, as for a page of search results
	}
	p := &ContainerPage{
		ID:         id,
		Types:      doc.Type,
		TotalItems: -1,
		Raw:        append(json.RawMessage(nil), data...),
	}
	if doc.TotalItems != nil {
		if n, err := doc.TotalItems.Int64(); err == nil {
			p.TotalItems = n
		} else if f, err := doc.TotalItems.Float64(); err == nil {
			p.TotalItems = int64(f)
		}
	}
	p.Items = make([]ContainedResource, 0, len(doc.Items))
	for _, raw := range doc.Items {
		item, err := parseContainedResource(raw, baseURL)
		if err != nil {
			return nil, err
		}
		p.Items = append(p.Items, item)
	}
	links := ParseLinkHeader(baseURL, linkHeaders...)
	p.setPagination(links, baseURL)
	return p, nil
}

// setPagination takes the pagination URIs from the page's own links (see
// [Link.IsOwn]).
func (p *ContainerPage) setPagination(links []Link, pageURL string) {
	for _, l := range links {
		if !l.IsOwn(pageURL) {
			continue
		}
		switch {
		case relEquals(l.Rel, RelFirst) && p.First == "":
			p.First = l.Href
		case relEquals(l.Rel, RelNext) && p.Next == "":
			p.Next = l.Href
		case relEquals(l.Rel, RelPrev) && p.Prev == "":
			p.Prev = l.Href
		case relEquals(l.Rel, "previous") && p.Prev == "":
			p.Prev = l.Href
		case relEquals(l.Rel, RelLast) && p.Last == "":
			p.Last = l.Href
		}
	}
}

func parseContainedResource(raw json.RawMessage, baseURL string) (ContainedResource, error) {
	var item struct {
		ID              string          `json:"id"`
		Type            TypeList        `json:"type"`
		Representations json.RawMessage `json:"representations"`
		Modified        json.RawMessage `json:"modified"`
	}
	if err := json.Unmarshal(raw, &item); err != nil {
		return ContainedResource{}, &ProtocolError{Message: "malformed container item", Err: err}
	}
	r := ContainedResource{
		ID:              resolveURL(baseURL, item.ID),
		Types:           item.Type,
		Representations: parseRepresentations(raw, item.Representations),
		Size:            -1,
		Properties:      exposedProperties(raw),
		Raw:             append(json.RawMessage(nil), raw...),
	}
	if len(r.Representations) > 0 {
		r.Format, r.Size = r.Representations[0].Format, r.Representations[0].Size
	}
	if len(item.Modified) > 0 {
		var s string
		if json.Unmarshal(item.Modified, &s) == nil {
			r.ModifiedRaw = s
			r.Modified = parseDateTime(s)
		}
	}
	return r, nil
}

// exposedProperties returns the members of the item object raw whose names
// are absolute IRIs, in document order.
func exposedProperties(raw json.RawMessage) []ExposedProperty {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil
	}
	var out []ExposedProperty
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return out
		}
		name, _ := tok.(string)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return out
		}
		if isAbsoluteIRI(name) {
			out = append(out, ExposedProperty{IRI: name, Value: value})
		}
	}
	return out
}

// isAbsoluteIRI reports whether s begins with a scheme and a colon.
func isAbsoluteIRI(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ':':
			return i > 0
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return false
}

// parseRepresentations reads the representations an item describes: its
// "representations" (a single object counts as a list of one; an entry that
// is not an object or has no string "format" is skipped), or, without them,
// the "format" and "size" of its own (the drafts before 23 November 2026).
func parseRepresentations(item, representations json.RawMessage) []Representation {
	var entries []json.RawMessage
	switch trimmed := bytes.TrimSpace(representations); {
	case len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")):
		entries = []json.RawMessage{item}
	case trimmed[0] == '[':
		if json.Unmarshal(trimmed, &entries) != nil {
			return nil
		}
	default:
		entries = []json.RawMessage{trimmed}
	}
	var out []Representation
	for _, e := range entries {
		if r, ok := parseRepresentation(e); ok {
			out = append(out, r)
		}
	}
	return out
}

// parseRepresentation reads a JSON object with a string "format"; ok is
// false for anything else. Size is set only for a non-negative integer.
func parseRepresentation(raw json.RawMessage) (Representation, bool) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return Representation{}, false
	}
	var format string
	if f := bytes.TrimSpace(obj["format"]); len(f) == 0 || f[0] != '"' || json.Unmarshal(f, &format) != nil {
		return Representation{}, false
	}
	r := Representation{Format: format, Size: -1, Raw: append(json.RawMessage(nil), raw...)}
	if size, ok := obj["size"]; ok {
		if n, err := strconv.ParseInt(string(bytes.TrimSpace(size)), 10, 64); err == nil && n >= 0 {
			r.Size = n
		}
	}
	return r, true
}

// parseDateTime parses an ISO 8601 / RFC 3339 date-time; it returns the zero
// time if s cannot be parsed.
func parseDateTime(s string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05Z0700", "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// ReadContainer retrieves one page of the container at url (the first page,
// or any page URI previously returned in First/Next/Prev/Last). It fails with
// a *ProtocolError if the response is not a container representation.
//
// Honoured options: Accept (default JSON-LD in the LWS profile, then
// application/lws+json), IfNoneMatch, Header.
func (c *Client) ReadContainer(ctx context.Context, url string, opts ...CallOption) (*ContainerPage, error) {
	return c.readPage(ctx, url, true, applyCallOptions(opts))
}

func (c *Client) readPage(ctx context.Context, url string, requireContainer bool, o *callOptions) (*ContainerPage, error) {
	if o.accept == "" {
		o.accept = lwsJSONLDAccept
	}
	resp, body, err := c.execute(ctx, http.MethodGet, url, nil, "", o)
	if err != nil {
		return nil, err
	}
	return pageFromResponse(resp, body, requireContainer)
}

func pageFromResponse(resp *http.Response, body []byte, requireContainer bool) (*ContainerPage, error) {
	if !isContainerMediaType(resp.Header.Get("Content-Type")) {
		return nil, protocolErr("unexpected media type %q for a container listing", resp.Header.Get("Content-Type"))
	}
	base := responseURL(resp)
	page, err := ParseContainerPage(body, base, resp.Header.Values("Link")...)
	if err != nil {
		return nil, err
	}
	page.Metadata = newMetadata(resp)
	if requireContainer && !page.IsContainer() {
		return nil, protocolErr("%s is not a container", base)
	}
	return page, nil
}

// ListContainerPages iterates over every page of the container at url,
// following rel="next" links lazily.
func (c *Client) ListContainerPages(ctx context.Context, url string, opts ...CallOption) iter.Seq2[*ContainerPage, error] {
	return c.pages(ctx, url, true, opts)
}

// ListContainer iterates lazily over every member of the container at url
// across all pages. Iteration stops at the first error, which is yielded.
func (c *Client) ListContainer(ctx context.Context, url string, opts ...CallOption) iter.Seq2[ContainedResource, error] {
	return flattenPages(c.pages(ctx, url, true, opts))
}

func (c *Client) pages(ctx context.Context, url string, requireContainer bool, opts []CallOption) iter.Seq2[*ContainerPage, error] {
	return func(yield func(*ContainerPage, error) bool) {
		seen := map[string]bool{}
		next := url
		for next != "" {
			if seen[next] {
				yield(nil, protocolErr("pagination loop at %s", next))
				return
			}
			seen[next] = true
			page, err := c.readPage(ctx, next, requireContainer, applyCallOptions(opts))
			if err != nil {
				yield(nil, err)
				return
			}
			if !yield(page, nil) {
				return
			}
			next = page.Next
		}
	}
}

func flattenPages(pages iter.Seq2[*ContainerPage, error]) iter.Seq2[ContainedResource, error] {
	return func(yield func(ContainedResource, error) bool) {
		for page, err := range pages {
			if err != nil {
				yield(ContainedResource{}, err)
				return
			}
			for _, item := range page.Items {
				if !yield(item, nil) {
					return
				}
			}
		}
	}
}
