// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { after, before, describe, test } from "node:test";
import { authed, launch, LWS, LWS_JSONLD, links, linkTo, login } from "./helpers.mjs";

let server;
let base;
let http;

before(async () => {
  server = await launch();
  base = server.url;
  http = authed((await login(base)).token);
});
after(() => server.close());

const SHAPE_REL = "http://www.w3.org/ns/ldp#constrainedBy";
const CC_BY = "https://creativecommons.org/licenses/by/4.0/";

async function newResource(slug, headers = {}) {
  const r = await http(`${base}/root/`, { method: "POST", headers: { "content-type": "application/json", slug, ...headers }, body: "{}" });
  assert.equal(r.status, 201);
  const location = r.headers.get("location");
  return { location, linkset: linkTo(r, base, "linkset")[0], description: linkTo(r, base, "describedby")[0] };
}

const put = (url, doc, headers = {}) => http(url, { method: "PUT", headers: { "content-type": "application/linkset+json", ...headers }, body: JSON.stringify(doc) });
const patch = (url, ops, headers = {}) => http(url, { method: "PATCH", headers: { "content-type": "application/json-patch+json", ...headers }, body: JSON.stringify(ops) });

/** The server-managed links of a data resource in the root, as its linkset lists them (lws10-core, #323). */
const managed = (location, parent = `${base}/root/`, type = `${LWS}DataResource`) => ({
  anchor: location,
  linkset: [{ href: `${location}.meta`, type: "application/linkset+json" }],
  describedby: [{ href: `${location}.desc`, type: "text/turtle" }],
  [`${LWS}storage`]: [{ href: `${base}/` }],
  type: [{ href: type }],
  ...(parent ? { up: [{ href: parent }] } : {}),
});

describe("linkset resources", () => {
  test("GET returns application/linkset+json: the server-managed links, then the user's", async () => {
    const { location, linkset, description } = await newResource("ls-get.json", { link: `<https://example.org/s>; rel="${SHAPE_REL}"; type="application/schema+json"` });
    assert.equal(linkset, `${location}.meta`);
    assert.equal(description, `${location}.desc`);
    const r = await http(linkset);
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("content-type"), "application/linkset+json");
    assert.equal(r.headers.get("allow"), "GET, HEAD, PUT, PATCH");
    assert.equal(r.headers.get("accept-patch"), "application/json-patch+json");
    assert.ok(r.headers.get("etag"));
    assert.deepEqual(await r.json(), {
      linkset: [{ ...managed(location), [SHAPE_REL]: [{ href: "https://example.org/s", type: "application/schema+json" }] }],
    });
    assert.equal((await http(linkset, { headers: { "if-none-match": r.headers.get("etag") } })).status, 304);
    assert.equal((await http(linkset, { method: "DELETE" })).status, 405);
  });

  test("the storage root's linkset has no up link", async () => {
    const r = await http(`${base}/root/.meta`);
    assert.deepEqual((await r.json()).linkset, [managed(`${base}/root/`, null, `${LWS}Container`)]);
  });

  test("PUT replaces the user's links (conditional); the read-only links stay as they are", async () => {
    const { location, linkset } = await newResource("ls-put.json");
    const etag = (await http(linkset)).headers.get("etag");
    const doc = {
      linkset: [
        {
          anchor: location,
          license: [{ href: CC_BY }],
          "https://example.org/rel/reviewer": [{ href: "https://id.example/carol", hreflang: ["en", "de"], "title*": [{ value: "Carol", language: "en" }] }],
        },
        { anchor: `${location}#address`, type: [{ href: "https://schema.org/PostalAddress" }] },
      ],
    };
    const elsewhere = { linkset: [{ ...doc.linkset[0], up: [{ href: "https://evil.example/" }] }] };
    assert.equal((await put(linkset, elsewhere, { "if-match": etag })).status, 409, "an up link outside the storage is refused");
    const schema = { linkset: [{ ...doc.linkset[0], describedby: [{ href: "/schemas/personal-info.json" }] }] };
    assert.equal((await put(linkset, schema, { "if-match": etag })).status, 409, "describedby is read-only");
    const otherLinkset = { linkset: [{ ...doc.linkset[0], linkset: [{ href: "https://other.example/ls" }] }] };
    assert.equal((await put(linkset, otherLinkset, { "if-match": etag })).status, 409, "linkset is read-only");
    const asContainer = { linkset: [{ ...doc.linkset[0], type: [{ href: `${LWS}Container` }] }] };
    assert.equal((await put(linkset, asContainer, { "if-match": etag })).status, 409, "a data resource stays one");
    const r = await put(linkset, doc, { "if-match": etag });
    assert.equal(r.status, 204);
    assert.notEqual(r.headers.get("etag"), etag);
    const got = (await (await http(linkset)).json()).linkset;
    assert.deepEqual(got[0], { ...managed(location), license: doc.linkset[0].license, "https://example.org/rel/reviewer": doc.linkset[0]["https://example.org/rel/reviewer"] });
    assert.deepEqual(got[1], doc.linkset[1], "a context anchored elsewhere is kept");
    assert.equal((await put(linkset, { linkset: got }, { "if-match": (await http(linkset)).headers.get("etag") })).status, 204, "the linkset as read goes back unchanged");
    assert.equal((await put(linkset, doc, { "if-match": etag })).status, 412);
    assert.equal((await put(linkset, { linkset: [{ anchor: "https://elsewhere.example/", up: [{ href: `${base}/root/` }] }] })).status, 409, "up anchored elsewhere");
    assert.equal((await put(linkset, { linkset: [{ anchor: location }, { anchor: location }] })).status, 422, "two contexts for the resource");
    assert.equal((await put(linkset, { linkset: [{ anchor: location, license: [{ title: "no href" }] }] })).status, 422);
    assert.equal((await put(linkset, { notALinkset: true })).status, 422);
    assert.equal((await http(linkset, { method: "PUT", headers: { "content-type": "text/plain" }, body: "x" })).status, 415);
    assert.equal((await http(linkset, { method: "PUT", headers: { "content-type": "application/linkset+json" }, body: "{" })).status, 400);
  });

  test("PATCH applies JSON Patch to the linkset document", async () => {
    const { location, linkset } = await newResource("ls-patch.json");
    const etag = (await http(linkset)).headers.get("etag");
    let r = await patch(linkset, [{ op: "add", path: "/linkset/0/license", value: [{ href: CC_BY }] }], { "if-match": etag });
    assert.equal(r.status, 204);
    r = await patch(linkset, [{ op: "add", path: "/linkset/0/license/-", value: { href: "https://example.org/license-2" } }]);
    assert.equal(r.status, 204);
    r = await patch(linkset, [{ op: "add", path: "/linkset/0/https:~1~1example.org~1rel~1reviewer", value: [{ href: "https://id.example/bob" }] }]);
    assert.equal(r.status, 204);
    r = await patch(linkset, [{ op: "add", path: "/linkset/-", value: { anchor: `${location}#address`, license: [{ href: CC_BY }] } }]);
    assert.equal(r.status, 204);
    const got = (await (await http(linkset)).json()).linkset;
    assert.equal(got[0].anchor, location);
    assert.deepEqual(got[0].license.map((l) => l.href), [CC_BY, "https://example.org/license-2"]);
    assert.deepEqual(got[0]["https://example.org/rel/reviewer"], [{ href: "https://id.example/bob" }]);
    assert.deepEqual(got[1], { anchor: `${location}#address`, license: [{ href: CC_BY }] });
    assert.equal((await patch(linkset, [{ op: "add", path: "/x" }], { "if-match": etag })).status, 412);
    assert.equal((await patch(linkset, [{ op: "test", path: "/linkset/0/license/0/href", value: "nope" }])).status, 409);
    assert.equal((await patch(linkset, [{ op: "add", path: "/linkset/0/license/-", value: { nohref: true } }])).status, 422);
    assert.equal((await patch(linkset, [{ op: "replace", path: "/linkset/0/anchor", value: "https://other.example/" }])).status, 409, "the resource's context must stay");
    for (const rel of ["linkset", "describedby", `${LWS}storage`.replaceAll("/", "~1")]) {
      assert.equal((await patch(linkset, [{ op: "remove", path: `/linkset/0/${rel}` }])).status, 409, `${rel} cannot be removed`);
      assert.equal((await patch(linkset, [{ op: "replace", path: `/linkset/0/${rel}/0/href`, value: "https://example.org/x" }])).status, 409, `${rel} cannot change`);
    }
    assert.equal((await patch(linkset, [{ op: "remove", path: "/linkset/0/type" }])).status, 409, "the LWS type stays");
    assert.equal((await patch(linkset, [{ op: "add", path: "/linkset/1/up", value: [{ href: `${base}/root/` }] }])).status, 409, "no up anchored elsewhere");
    const wrongType = await http(linkset, { method: "PATCH", headers: { "content-type": "application/merge-patch+json" }, body: "{}" });
    assert.equal(wrongType.status, 415);
    assert.equal(wrongType.headers.get("accept-patch"), "application/json-patch+json");
  });

  test("a read answers with the whole linkset as Link headers, anchors and attributes included", async () => {
    const { location, linkset } = await newResource("ls-headers.json", {
      link: [`<${CC_BY}>; rel="license"`, `<https://schema.org/PostalAddress>; rel="type"; anchor="#address"`, `<https://id.example/bob>; rel="https://example.org/rel/reviewer"; title="Bob"; anchor="/root/other.json"`].join(", "),
    });
    await patch(linkset, [{ op: "add", path: "/linkset/0/https:~1~1example.org~1rel~1reviewer", value: [{ href: "https://id.example/carol", hreflang: ["en", "de"], "title*": [{ value: "Carol ü", language: "en" }] }] }]);
    const r = await http(location, { method: "HEAD" });
    const all = links(r, base);
    const own = all.filter((l) => l.params.anchor === undefined);
    assert.deepEqual(
      own.map((l) => [l.rel, l.href]),
      [
        ["linkset", `${location}.meta`],
        ["describedby", `${location}.desc`],
        [`${LWS}storage`, `${base}/`],
        ["type", `${LWS}DataResource`],
        ["up", `${base}/root/`],
        ["license", CC_BY],
        ["https://example.org/rel/reviewer", "https://id.example/carol"],
      ],
    );
    assert.equal(own[1].params.type, "text/turtle");
    assert.match(r.headers.get("link"), /hreflang="en"; hreflang="de"; title\*=UTF-8'en'Carol%20%C3%BC/);
    const elsewhere = all.filter((l) => l.params.anchor !== undefined);
    assert.deepEqual(
      elsewhere.map((l) => [l.params.anchor, l.rel, l.href, l.params.title]),
      [
        [`${location}#address`, "type", "https://schema.org/PostalAddress", undefined],
        [`${base}/root/other.json`, "https://example.org/rel/reviewer", "https://id.example/bob", "Bob"],
      ],
    );
    const ls = (await (await http(linkset)).json()).linkset;
    assert.equal(ls.length, 3, "the resource's context, then one per other anchor");
    const listing = await http(`${base}/root/`, { headers: { accept: LWS_JSONLD } });
    assert.ok(links(listing, base).some((l) => l.rel === "describedby" && l.href === `${base}/root/.desc`), "containers too");
  });

  test("type links in the linkset become resource types", async () => {
    const { location, linkset } = await newResource("ls-type.json");
    await patch(linkset, [{ op: "add", path: "/linkset/0/type/-", value: { href: "https://schema.org/Person" } }]);
    const r = await http(location, { method: "HEAD" });
    assert.deepEqual(linkTo(r, base, "type"), [`${LWS}DataResource`, "https://schema.org/Person"]);
  });

  test("containers have linksets and description resources, deleted with their resource", async () => {
    const c = await http(`${base}/root/`, { method: "POST", headers: { link: `<${LWS}Container>; rel="type"`, slug: "ls-container" } });
    const container = c.headers.get("location");
    const r = await http(`${container}.meta`);
    assert.equal(r.status, 200);
    assert.deepEqual((await r.json()).linkset[0], managed(container, `${base}/root/`, `${LWS}Container`));
    assert.equal((await http(`${container}.desc`)).status, 200);
    const { location, linkset, description } = await newResource("ls-del.json");
    assert.equal((await http(location, { method: "DELETE" })).status, 204);
    assert.equal((await http(linkset)).status, 404);
    assert.equal((await http(description)).status, 404);
  });
});

describe("description resources", () => {
  const TURTLE = "text/turtle";
  const putTurtle = (url, body, headers = {}) => http(url, { method: "PUT", headers: { "content-type": TURTLE, ...headers }, body });

  test("each resource has a text/turtle description, empty at first and replaced with PUT", async () => {
    const { location, description } = await newResource("desc.json");
    let r = await http(description);
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("content-type"), TURTLE);
    assert.equal(r.headers.get("allow"), "GET, HEAD, PUT, OPTIONS");
    assert.equal(await r.text(), "");
    const etag = r.headers.get("etag");
    const turtle = `@prefix dct: <http://purl.org/dc/terms/> .\n<${location}> dct:title "Profile"@en .\n`;
    r = await putTurtle(description, turtle, { "if-match": etag });
    assert.equal(r.status, 204);
    assert.notEqual(r.headers.get("etag"), etag);
    r = await http(description, { headers: { accept: `${TURTLE}, */*;q=0.1` } });
    assert.equal(await r.text(), turtle);
    assert.equal((await http(description, { headers: { "if-none-match": r.headers.get("etag") } })).status, 304);
    assert.equal((await putTurtle(description, turtle, { "if-match": etag })).status, 412);
    assert.equal((await putTurtle(description, "<a> <b> .")).status, 400, "not Turtle");
    assert.equal((await http(description, { method: "PUT", headers: { "content-type": "application/ld+json" }, body: "{}" })).status, 415);
    assert.equal((await http(description, { headers: { accept: "application/ld+json" } })).status, 406);
    assert.equal((await http(description, { method: "DELETE" })).status, 405);
    assert.equal((await http(description, { method: "OPTIONS" })).headers.get("allow"), "GET, HEAD, PUT, OPTIONS");
  });

  test("a container listing carries the exposed properties of its members' descriptions", async () => {
    const sd = await (await fetch(`${base}/`)).json();
    assert.deepEqual(sd.capability.find((c) => c.type === "ExposedMetadata"), {
      type: "ExposedMetadata",
      properties: ["http://purl.org/dc/terms/title", "http://www.w3.org/ns/dcat#keyword"],
    });
    const c = await http(`${base}/root/`, { method: "POST", headers: { link: `<${LWS}Container>; rel="type"`, slug: "exposed" } });
    const container = c.headers.get("location");
    const created = await http(container, { method: "POST", headers: { "content-type": "text/plain", slug: "a.txt" }, body: "a" });
    const a = created.headers.get("location");
    const turtle = [
      "PREFIX dct: <http://purl.org/dc/terms/>",
      "PREFIX dcat: <http://www.w3.org/ns/dcat#>",
      `<${a}> dct:title "A note" ; dcat:keyword "one", "un"@fr, <https://example.org/kw> ;`,
      '  dct:description "not exposed" .',
      '<https://example.org/other> dct:title "about something else" .',
    ].join("\n");
    assert.equal((await putTurtle(`${a}.desc`, turtle)).status, 204);
    const listing = await (await http(container, { headers: { accept: LWS_JSONLD } })).json();
    const item = listing.items.find((i) => i.id === "/root/exposed/a.txt");
    assert.equal(item["http://purl.org/dc/terms/title"], "A note");
    assert.deepEqual(item["http://www.w3.org/ns/dcat#keyword"], ["one", { "@value": "un", "@language": "fr" }, { "@id": "https://example.org/kw" }]);
    assert.equal(item["http://purl.org/dc/terms/description"], undefined);

    const to = (await http(`${base}/root/`, { method: "POST", headers: { link: `<${LWS}Container>; rel="type"`, slug: "exposed-to" } })).headers.get("location");
    const moved = await patch(`${a}.meta`, [{ op: "replace", path: "/linkset/0/up/0/href", value: to }]);
    assert.equal(moved.status, 200);
    const after = await (await http(to, { headers: { accept: LWS_JSONLD } })).json();
    assert.equal(after.items[0]["http://purl.org/dc/terms/title"], "A note", "the description moves with its resource");
    const old = await http(`${a}.desc`, { redirect: "manual" });
    assert.equal(old.status, 301);
    assert.equal(old.headers.get("location"), `${to}a.txt.desc`);
  });
});

describe("moving resources", () => {
  const LS = "application/linkset+json";
  const move = (linkset, destination, headers = {}) => patch(linkset, [{ op: "replace", path: "/linkset/0/up/0/href", value: destination }], headers);
  async function newContainer(slug, parent = `${base}/root/`) {
    const r = await http(parent, { method: "POST", headers: { link: `<${LWS}Container>; rel="type"`, slug } });
    assert.equal(r.status, 201);
    return r.headers.get("location");
  }
  const items = async (container) => (await (await http(container, { headers: { accept: "application/lws+json" } })).json()).items.map((i) => i.id);

  test("a data resource moves to another container under a new identifier", async () => {
    const from = await newContainer("mv-from");
    const to = await newContainer("mv-to");
    const created = await http(from, { method: "POST", headers: { "content-type": "text/plain", slug: "note.txt", link: `<https://example.org/s>; rel="${SHAPE_REL}"` }, body: "hello" });
    const location = created.headers.get("location");
    const linkset = `${location}.meta`;
    const etag = (await http(linkset)).headers.get("etag");
    const fromEtag = (await http(from)).headers.get("etag");

    const r = await move(linkset, to, { "if-match": etag });
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("content-type"), LS);
    assert.equal(r.headers.get("content-location"), "/root/mv-to/note.txt.meta");
    assert.notEqual(r.headers.get("etag"), etag);
    const moved = `${to}note.txt`;
    assert.deepEqual(await r.json(), { linkset: [{ ...managed(moved, to), [SHAPE_REL]: [{ href: "https://example.org/s" }] }] });

    assert.equal(await (await http(moved)).text(), "hello");
    assert.deepEqual(await items(to), ["/root/mv-to/note.txt"]);
    assert.deepEqual(await items(from), []);
    assert.notEqual((await http(from)).headers.get("etag"), fromEtag);
    const old = await http(location, { redirect: "manual" });
    assert.equal(old.status, 301);
    assert.equal(old.headers.get("location"), moved);
    assert.equal((await http(linkset, { redirect: "manual" })).headers.get("location"), `${moved}.meta`);
    assert.equal((await move(`${moved}.meta`, to, { "if-match": etag })).status, 412);
  });

  test("a container moves with everything in it", async () => {
    const parent = await newContainer("mv-parent");
    const box = await newContainer("box", parent);
    const inner = await (await http(box, { method: "POST", headers: { "content-type": "text/plain", slug: "inner.txt" }, body: "x" })).headers.get("location");
    const to = await newContainer("mv-dest");
    const r = await move(`${box}.meta`, to);
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("content-location"), "/root/mv-dest/box/.meta");
    assert.equal(await (await http(`${to}box/inner.txt`)).text(), "x");
    const old = await http(inner, { redirect: "manual" });
    assert.equal(old.status, 301);
    assert.equal(old.headers.get("location"), `${to}box/inner.txt`);
  });

  test("moves that would break containment are refused", async () => {
    const a = await newContainer("mv-a");
    const b = await newContainer("b", a);
    const file = (await http(a, { method: "POST", headers: { "content-type": "text/plain", slug: "f.txt" }, body: "f" })).headers.get("location");
    assert.equal((await move(`${a}.meta`, b)).status, 409, "into its own descendant");
    assert.equal((await move(`${a}.meta`, a)).status, 409, "into itself");
    assert.equal((await move(`${file}.meta`, `${base}/root/nowhere/`)).status, 409, "into a container that does not exist");
    assert.equal((await move(`${file}.meta`, `${a}f.txt`)).status, 409, "into a data resource");
    assert.equal((await move(`${file}.meta`, "https://other.example/c/")).status, 409, "out of the storage");
    assert.equal((await patch(`${file}.meta`, [{ op: "remove", path: "/linkset/0/up" }])).status, 409, "without an up link");
    assert.equal((await patch(`${base}/root/.meta`, [{ op: "add", path: "/linkset/0/up", value: [{ href: a }] }])).status, 409, "the storage root");
    const twin = await newContainer("mv-twin");
    await http(twin, { method: "POST", headers: { "content-type": "text/plain", slug: "f.txt" }, body: "g" });
    assert.equal((await move(`${file}.meta`, twin)).status, 409, "onto a name that is taken");
    assert.equal(await (await http(file)).text(), "f", "nothing moved");
  });
});
