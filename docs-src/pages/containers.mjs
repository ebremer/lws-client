// SPDX-License-Identifier: MIT
import { callout, code, table, tabs } from "../lib.mjs";
import { S } from "../samples.mjs";

export default {
  path: "containers.html",
  title: "Containers & pagination",
  description: "Read LWS container listings (JSON-LD in the LWS profile), iterate lazily across server-issued pages and work with contained resource metadata.",
  body: `
<h1>Containers &amp; pagination</h1>
<p class="lead">A container lists its members in a JSON-LD representation in the LWS profile. Large
containers are split into pages linked with <code>first</code>, <code>next</code>, <code>prev</code> and
<code>last</code>. The clients give you one page at a time, or a lazy sequence over all of them.</p>
<div id="toc" class="toc"></div>

<h2 id="representation">The container representation</h2>
${code("json", `
{
  "@context": "https://www.w3.org/ns/lws/v1",
  "id": "/alice/photos/",
  "type": "Container",
  "totalItems": 150,
  "items": [
    { "type": "DataResource", "id": "/alice/photos/vacation.jpg",
      "representations": [{ "format": "image/jpeg", "size": 248392 }],
      "modified": "2025-11-20T10:30:00Z",
      "http://purl.org/dc/terms/title": "Vacation" },
    { "type": "Container", "id": "albums/" }
  ]
}`, { title: 'GET /alice/photos/  (Accept: application/ld+json; profile="https://www.w3.org/ns/lws/v1")' })}
${table(
  ["Field", "Model property", "Notes"],
  [
    ["<code>id</code>", "<code>id</code>", "Resolved to an absolute URL"],
    ["<code>type</code>", "<code>types</code>", "Always a list. <code>Container</code>, <code>lws:Container</code> and the full IRI all match <code>isContainer()</code>"],
    ["<code>totalItems</code>", "<code>totalItems</code>", "All visible members across pages; may be approximate (optional or <code>-1</code> in Go when absent)"],
    ["<code>items</code>", "<code>items</code>", "This page's members as <code>ContainedResource</code>"],
    ["<code>representations</code>", "<code>representations</code>", "Required for data resources: each with a <code>format</code> (media type) and, usually, a <code>size</code>. One is in the media type the resource was last created or replaced with. An entry without a <code>format</code> is skipped; a member of the earlier drafts, with its own <code>format</code> and <code>size</code>, reads as one representation"],
    ["(first representation)", "<code>format</code> / <code>size</code>", "The first representation's media type and size, for convenience"],
    ["<code>modified</code>", "<code>modified</code>", "Optional. An unparseable date never fails the listing (the raw string is kept)"],
    ["Members named by full IRIs", "<code>properties</code>, <code>property(iri)</code>", "Exposed metadata (below), with JSON-LD values as received"],
  ],
)}

<h2 id="exposed">Exposed metadata</h2>
<p>A storage that describes an <code>ExposedMetadata</code> capability (see <a href="discovery.html#capabilities">capabilities</a>)
copies some properties of each member's <a href="metadata.html#description">description resource</a> into its listing.
It copies the triples whose subject is the member and whose predicate is one of the capability's <code>properties</code>.
Each predicate becomes a member named by its full IRI, and each value is written in JSON-LD: a string, an object
with <code>@value</code> and <code>@language</code> or <code>@type</code>, an <code>{"@id": …}</code> for an IRI, or an
array of several. <code>item.properties</code> holds every member whose name is an absolute IRI, and
<code>item.property(iri)</code> gives one. The values stay JSON, as the clients do not interpret RDF.</p>
${code("json", `
{ "type": "DataResource", "id": "/alice/photos/vacation.jpg",
  "representations": [{ "format": "image/jpeg", "size": 248392 }],
  "http://purl.org/dc/terms/title": "Vacation",
  "http://www.w3.org/ns/dcat#keyword": ["beach", { "@value": "plage", "@language": "fr" }] }`, { title: "A listed item with exposed metadata" })}
${callout("tip", "Relative identifiers", " Servers may return path-relative ids such as <code>/alice/photos/</code> or <code>albums/</code>. The clients always resolve them against the response URL, so every id you receive is absolute and can be passed straight to <code>read</code>.")}

<h2 id="pages">Reading one page</h2>
<p><code>readContainer</code> returns a single page with its pagination links and response metadata. Page URLs are
opaque: follow them, but never construct them.</p>
${tabs(S["read-container"])}
<p>The clients ask for JSON-LD in the LWS profile, <code>application/ld+json; profile="https://www.w3.org/ns/lws/v1"</code>, the one container media type
every server must honour, then for <code>application/lws+json</code> at a lower quality. They also read an
<code>application/lws+json</code> or <code>application/json</code> answer as the same document, a leniency towards servers
of earlier drafts. Any other content type, or a body whose type is not a container, is reported as a
protocol error.</p>

<h2 id="iterate">Iterating every member</h2>
<p><code>listContainer</code> follows <code>rel="next"</code> lazily. A page is only fetched when you iterate past
the previous one, so you can stop early without loading the rest. Each language uses its native
lazy-sequence type:</p>
${table(
  ["Language", "Type returned by listContainer"],
  [
    ["Java", "<code>Stream&lt;ContainedResource&gt;</code> (lazy, spliterator-backed)"],
    ["TypeScript", "<code>AsyncGenerator&lt;ContainedResource&gt;</code> (<code>for await</code>)"],
    ["C++", "<code>lws::ContainerRange</code>, a C++20 input range (<code>for (auto&amp; item : …)</code>, <code>.to_vector()</code>)"],
    ["Rust", "<code>LwsStream&lt;ContainedResource&gt;</code>, a <code>futures::Stream</code> (<code>try_next</code>, <code>try_collect</code>)"],
    ["Go", "<code>iter.Seq2[ContainedResource, error]</code> (<code>for item, err := range …</code>)"],
    ["Python", "<code>Iterator[ContainedResource]</code>; <code>AsyncIterator</code> on <code>AsyncLwsClient</code>"],
    ["C#", "<code>IAsyncEnumerable&lt;ContainedResource&gt;</code> (<code>await foreach</code>, <code>System.Linq.AsyncEnumerable</code> operators)"],
    ["Swift", "<code>PagedSequence&lt;ContainedResource&gt;</code>, an <code>AsyncSequence</code> (<code>for try await</code>, <code>where</code>, <code>collect()</code>)"],
    ["PHP", "<code>PagedSequence</code>, an <code>IteratorAggregate</code> (<code>foreach</code>, <code>toArray()</code>, <code>take($n)</code>)"],
    ["Kotlin", "<code>Flow&lt;ContainedResource&gt;</code>, a cold flow (<code>collect</code>, <code>filter</code>, <code>take(n)</code>, <code>toList()</code>)"],
  ],
)}
${tabs(S["list-container"])}

<h2 id="visibility">What you can see</h2>
<p>If you can read a container, its listing includes every member you can access. It may also list members
you cannot read. Being able to list a container does not imply access to its members, and access to a
member does not imply you can list its container. Expect <code>403</code> or <code>404</code> when you follow ids from a listing.</p>

<h2 id="other-listings">Other listings use the same model</h2>
<p>Subscriptions, access requests and access grants are exposed as LWS containers too, and type search
results use the same <code>ContainerPage</code> shape. The same pagination helpers
(<code>listSubscriptions</code>, <code>listAccessRequests</code>, <code>searchAll</code>…) work for all of them.</p>
`,
};
