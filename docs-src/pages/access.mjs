// SPDX-License-Identifier: MIT
import { callout, code, table, tabs } from "../lib.mjs";
import { S } from "../samples.mjs";

export default {
  path: "access.html",
  title: "Access requests & grants",
  description: "Request access to resources in a Linked Web Storage and record access grants as ODRL policies of the LWS ODRL Access Profile.",
  body: `
<h1>Access requests &amp; grants</h1>
<p class="lead">An agent asks for access by posting an <code>AccessRequest</code> to the storage's
<code>AccessRequestService</code>. A storage controller records a decision as an <code>AccessGrant</code>, and the server
then adjusts its access policies. Grants are records of what was allowed, not tokens you present. The
<a href="https://w3c.github.io/lws-protocol/lws10-access/">LWS Access Requests and Grants</a> defines the services and
documents, and the <a href="https://w3c.github.io/lws-protocol/lws10-odrl-profile/">LWS ODRL Access Profile</a> the
policies in them; both were part of the core protocol until the drafts of 3 December 2026.</p>
<div id="toc" class="toc"></div>

<h2 id="model">The access profile</h2>
<p>Since 15 December 2026 the access profile is an ODRL profile, identified by
<code>https://www.w3.org/TR/lws10-odrl-profile/</code>. Each policy in a request's <code>access</code> is an ODRL
<code>Request</code>, and each policy in a grant an <code>Agreement</code>. A policy is made of permissions, and the documents
add the profile's JSON-LD context.</p>
${code("json", `
{
  "@context": ["https://www.w3.org/ns/lws/v1", "https://www.w3.org/ns/lws/odrl/v1"],
  "type": ["AccessRequest"],
  "storage": "https://storage.example/",
  "inbox": "https://id.example/agent/inbox/",
  "access": [{
    "type": ["Request"],
    "uid": "https://id.example/agent/requests/1#policy",
    "profile": "https://www.w3.org/TR/lws10-odrl-profile/",
    "permission": [{
      "action": ["read", "create"],
      "assignee": "https://id.example/agent",
      "target": { "type": "AssetCollection", "source": "https://storage.example/root/projects/" },
      "constraint": [
        { "leftOperand": "purpose", "operator": "eq", "rightOperand": { "id": "https://purpose.example/collaboration" } },
        { "leftOperand": "dateTime", "operator": "lteq", "rightOperand": { "@value": "2026-12-31T23:59:59Z", "type": "xsd:dateTime" } }
      ]
    }]
  }]
}`)}
${table(
  ["Member", "Meaning"],
  [
    ["<code>type</code>, <code>uid</code>, <code>profile</code>", "<code>Request</code> (in a request) or <code>Agreement</code> (in a grant); the policy's identifier; the profile's URL, which the clients add"],
    ["<code>action</code>", "<code>read</code> (GET/HEAD), <code>modify</code> (PUT/PATCH), <code>create</code> (POST), <code>delete</code> (DELETE)"],
    ["<code>assignee</code>", "The agent requesting or receiving access; <code>http://xmlns.com/foaf/0.1/Agent</code> means everyone"],
    ["<code>assigner</code>", "The party granting access: required on every permission of a grant, optional in a request"],
    ["<code>target</code>", "One or more: a resource's URI (a container as a single resource, not its members), or an <code>AssetCollection</code> whose <code>source</code> is a container, covering it and everything in it, narrowed by <code>refinement</code>s"],
    ["<code>constraint</code>", "All must hold. Operands are <code>purpose</code>, <code>client</code> and <code>dateTime</code>; operators include <code>eq</code>, <code>isAnyOf</code>, <code>gteq</code> and <code>lteq</code>"],
    ["<code>refinement</code>", "On an asset collection: <code>format</code> (media type) and <code>type</code> (a <code>rel=\"type\"</code> link) narrow its members"],
  ],
)}
<p>A right operand that is a URI is written <code>{"id": …}</code>, a time <code>{"@value": …, "type": "xsd:dateTime"}</code>. Policies
of the drafts before 15 December 2026 (<code>AccessPolicy</code>, with their own action, assignee and target) still parse,
as one permission each, and are written back in the new shape.</p>
<h3 id="constraints">Constraint and refinement helpers</h3>
${table(
  ["Helper (concept)", "Produces"],
  [
    ["<code>purpose(uri)</code> / <code>purposeAnyOf(uris)</code>", "<code>purpose eq {id}</code> / <code>purpose isAnyOf [{id}…]</code>"],
    ["<code>client(clientId)</code>", "<code>client eq</code>: limit access to one application"],
    ["<code>notBefore(time)</code> / <code>notAfter(time)</code>", "<code>dateTime gteq</code> / <code>dateTime lteq</code> (an access window, as <code>xsd:dateTime</code> values)"],
    ["<code>format(mediaType)</code> / <code>formatAnyOf(types)</code>", "Refinements: <code>format eq</code> / <code>isAnyOf</code>"],
    ["<code>type(iri)</code> / <code>typeAnyOf(iris)</code>", "Refinements: <code>type eq {id}</code> / <code>isAnyOf [{id}…]</code> (Rust and Python: <code>resource_type…</code>)"],
    ["<code>AccessTarget.resource(uri)</code> / <code>AccessTarget.collection(container, refinements…)</code>", "A single resource, or a container with its members (single resource: Python <code>AccessTarget.single</code>, C++ <code>AccessTarget::for_resource</code>, C# <code>AccessTarget.SingleResource</code>; Go <code>ResourceTarget</code> / <code>CollectionTarget</code>)"],
  ],
)}

<h2 id="request">Requesting access</h2>
${tabs(S["access-request"])}

<h2 id="grant">Granting and revoking</h2>
<p>Creating grants is normally reserved to the storage controller. Revoking a grant (<code>DELETE</code>) tells the
server to withdraw the permissions it recorded.</p>
${tabs(S["access-grant"])}
${callout("note", "Notifications", " If a request or grant has an <code>inbox</code>, the server should notify it: the controller about new requests, and the requester when a grant is created. These deliveries use the LWS notification format, so you can verify them with the same <a href=\"notifications.html#verify\">webhook verifier</a>.")}

<h2 id="endpoints">Endpoints</h2>
${table(
  ["Operation", "HTTP", "Client method"],
  [
    ["Create request", "<code>POST {AccessRequestService}</code>", "<code>requestAccess</code> → URL of the request"],
    ["List requests", "<code>GET {AccessRequestService}</code> (an LWS container)", "<code>listAccessRequests</code>"],
    ["Read / cancel request", "<code>GET</code> / <code>DELETE {request}</code>", "<code>getAccessRequest</code> / <code>cancelAccessRequest</code>"],
    ["Create grant", "<code>POST {AccessGrantService}</code>", "<code>grantAccess</code> → URL of the grant"],
    ["List grants", "<code>GET {AccessGrantService}</code>", "<code>listAccessGrants</code>"],
    ["Read / revoke grant", "<code>GET</code> / <code>DELETE {grant}</code>", "<code>getAccessGrant</code> / <code>revokeAccessGrant</code>"],
  ],
)}
`,
};
