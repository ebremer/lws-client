// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"

	lws "github.com/ebremer/lws-client/go"
)

// errorJSON is the error member of a response (PROTOCOL.md section 4.2): its kind and message,
// and, where they apply, the HTTP status of the response that caused it and its problem details.
type errorJSON struct {
	Kind    string                     `json:"kind"`
	Message string                     `json:"message"`
	Status  int                        `json:"status,omitempty"`
	Problem map[string]json.RawMessage `json:"problem,omitempty"`
}

// errorResult maps an error to its protocol kind.
//
// The library's error types are checked from the outermost wrapper inwards: a
// SignatureVerificationError may wrap the failure to fetch the storage description (an HTTPError,
// a ProtocolError, a transport error), and an AuthenticationError may wrap a transport error, but
// never the other way round. Transport failures come last because the library's own errors can
// wrap them.
func errorResult(err error) errorJSON {
	var ae *adapterError
	if errors.As(err, &ae) {
		return errorJSON{Kind: ae.kind, Message: ae.message}
	}
	var sve *lws.SignatureVerificationError
	if errors.As(err, &sve) {
		return errorJSON{Kind: "verification", Message: err.Error()}
	}
	var authn *lws.AuthenticationError
	if errors.As(err, &authn) {
		// The status of a failed token or metadata request, when a response caused it.
		return errorJSON{Kind: "authentication", Message: err.Error(), Status: authn.StatusCode}
	}
	var pe *lws.ProtocolError
	if errors.As(err, &pe) {
		return errorJSON{Kind: "protocol", Message: err.Error()}
	}
	var he *lws.HTTPError
	if errors.As(err, &he) {
		e := errorJSON{Kind: "http", Status: he.StatusCode, Message: err.Error()}
		if he.Problem != nil {
			e.Problem = problemResult(he.Problem)
		}
		return e
	}
	// A URL that does not parse is a malformed argument; any other *url.Error comes from the
	// HTTP client's Do: no response (connection refused, TLS failure, timeout, redirect limit).
	var ue *url.Error
	if errors.As(err, &ue) && ue.Op == "parse" {
		return errorJSON{Kind: "invalidArguments", Message: err.Error()}
	}
	var ne net.Error
	if errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, io.ErrUnexpectedEOF) {
		return errorJSON{Kind: "transport", Message: err.Error()}
	}
	log.Printf("internal error: (%T) %v", err, err)
	return errorJSON{Kind: "internal", Message: fmt.Sprintf("(%T) %v", err, err)}
}

// problemResult rebuilds the RFC 9457 problem details object.
func problemResult(p *lws.ProblemDetails) map[string]json.RawMessage {
	m := map[string]json.RawMessage{}
	for k, v := range p.Extensions {
		m[k] = v
	}
	str := func(name, value string) {
		if value != "" {
			b, _ := json.Marshal(value)
			m[name] = b
		}
	}
	str("type", p.Type)
	str("title", p.Title)
	str("detail", p.Detail)
	str("instance", p.Instance)
	if p.Status != 0 {
		b, _ := json.Marshal(p.Status)
		m["status"] = b
	}
	return m
}
