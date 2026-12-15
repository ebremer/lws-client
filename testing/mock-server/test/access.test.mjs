// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { after, before, describe, test } from "node:test";
import { activitiesOf, authed, launch, login, LWS_JSONLD, startInbox, verifyDelivery } from "./helpers.mjs";

let server;
let base;
let http;

before(async () => {
  server = await launch();
  base = server.url;
  http = authed((await login(base)).token);
});
after(() => server.close());

const ODRL_PROFILE = "https://www.w3.org/TR/lws10-odrl-profile/";

/** A permission of the LWS ODRL Access Profile (since 15 December 2026, #324). */
const permission = (overrides = {}) => ({
  action: ["read", "create"],
  assignee: "https://id.example/agent",
  target: { type: "AssetCollection", source: `${base}/root/projects/` },
  constraint: [
    { leftOperand: "purpose", operator: "eq", rightOperand: { id: "https://purpose.example/collaboration" } },
    { leftOperand: "dateTime", operator: "lteq", rightOperand: { "@value": "2026-06-09T10:00:00Z", type: "xsd:dateTime" } },
  ],
  ...overrides,
});

/** An ODRL policy: a Request in a request, an Agreement (whose permissions name their assigner) in a grant. */
const policy = (type, overrides = {}, permissionOverrides = {}) => ({
  type: [type === "AccessGrant" ? "Agreement" : "Request"],
  uid: `https://id.example/agent/${type}#policy`,
  profile: ODRL_PROFILE,
  permission: [permission({ ...(type === "AccessGrant" ? { assigner: "https://id.example/owner" } : {}), ...permissionOverrides })],
  ...overrides,
});

/** A policy of the drafts before 15 December 2026, which the services still take. */
const earlierPolicy = (overrides = {}) => ({
  type: ["AccessPolicy"],
  action: ["read", "create"],
  assignee: "https://id.example/agent",
  target: { type: "StorageResource", value: [`${base}/root/projects/`] },
  constraint: [{ leftOperand: "purpose", operator: "eq", rightOperand: "https://purpose.example/collaboration" }],
  ...overrides,
});

const document = (type, overrides = {}) => ({
  "@context": ["https://www.w3.org/ns/lws/v1", "https://www.w3.org/ns/lws/odrl/v1"],
  type: [type],
  storage: `${base}/`,
  access: [policy(type)],
  ...overrides,
});

const post = (path, body, headers = {}) =>
  http(`${base}${path}`, { method: "POST", headers: { "content-type": LWS_JSONLD, ...headers }, body: JSON.stringify(body) });

for (const [path, type] of [
  ["/access/requests/", "AccessRequest"],
  ["/access/grants/", "AccessGrant"],
]) {
  describe(`${type} endpoint`, () => {
    test("create, list, read, delete", async () => {
      const doc = document(type, { inbox: "https://id.example/agent/inbox/" });
      const r = await post(path, doc);
      assert.equal(r.status, 201);
      const location = r.headers.get("location");
      assert.ok(location.startsWith(`${base}${path}`));
      const got = await http(location);
      assert.equal(got.status, 200);
      assert.equal(got.headers.get("content-type"), LWS_JSONLD);
      assert.equal((await http(location, { headers: { accept: "application/lws+json" } })).headers.get("content-type"), "application/lws+json");
      const stored = await got.json();
      assert.deepEqual({ ...stored, id: undefined }, { ...doc, id: undefined });
      assert.equal(stored.id, location);

      const list = await (await http(`${base}${path}`)).json();
      assert.equal(list.type, "Container");
      const item = list.items.find((i) => new URL(i.id, base).href === location);
      assert.deepEqual(item.type, ["DataResource", type]);
      assert.deepEqual(item.representations.map((r) => r.format), [LWS_JSONLD]);
      assert.ok(item.representations[0].size > 0);
      assert.equal(item.format, undefined);

      assert.equal((await http(location, { method: "DELETE" })).status, 204);
      assert.equal((await http(location)).status, 404);
    });

    test("targets: a resource's URI, an asset collection with refinements, or several", async () => {
      const targets = [
        `${base}/root/notes/note1`,
        { type: "AssetCollection", source: `${base}/root/photos/`, refinement: [{ leftOperand: "format", operator: "isAnyOf", rightOperand: ["image/jpeg", "image/png"] }] },
      ];
      for (const target of [targets[0], targets[1], targets]) {
        assert.equal((await post(path, document(type, { access: [policy(type, {}, { target })] }))).status, 201, JSON.stringify(target));
      }
      const pub = document(type, { access: [policy(type, {}, { assignee: "http://xmlns.com/foaf/0.1/Agent", constraint: undefined })] });
      assert.equal((await post(path, pub)).status, 201);
    });

    test("the earlier policy shape is still taken", async () => {
      const doc = document(type, { "@context": ["https://www.w3.org/ns/lws/v1"], access: [earlierPolicy()] });
      assert.equal((await post(path, doc)).status, 201);
      assert.equal((await post(path, document(type, { access: [earlierPolicy({ target: { type: "StorageResource", value: [] } })] }))).status, 400);
    });

    test("validation", async () => {
      const bad = [
        document(type, { "@context": ["https://example.org/other"] }),
        document(type, { type: ["Something"] }),
        document(type, { storage: "https://other.example/" }),
        document(type, { access: [] }),
        document(type, { access: [policy(type, { type: ["Policy"] })] }),
        document(type, { access: [policy(type, { type: [type === "AccessGrant" ? "Request" : "Agreement"] })] }),
        document(type, { access: [policy(type, { profile: undefined })] }),
        document(type, { access: [policy(type, { profile: "https://www.w3.org/ns/lws#AccessProfile" })] }),
        document(type, { access: [policy(type, { permission: [] })] }),
        document(type, { access: [policy(type, { uid: "not a uri" })] }),
        document(type, { access: [policy(type, {}, { action: [] })] }),
        document(type, { access: [policy(type, {}, { action: ["write"] })] }),
        document(type, { access: [policy(type, {}, { assignee: undefined })] }),
        document(type, { access: [policy(type, {}, { assigner: "not a uri" })] }),
        document(type, { access: [policy(type, {}, { target: undefined })] }),
        document(type, { access: [policy(type, {}, { target: { type: "StorageResource", value: [`${base}/root/`] } })] }),
        document(type, { access: [policy(type, {}, { target: { type: "AssetCollection" } })] }),
        document(type, { access: [policy(type, {}, { target: { type: "AssetCollection", source: `${base}/root/`, refinement: [{ leftOperand: "format" }] } })] }),
        document(type, { access: [policy(type, {}, { constraint: [{ leftOperand: "purpose" }] })] }),
        document(type, { inbox: "not a uri" }),
      ];
      for (const doc of bad) assert.equal((await post(path, doc)).status, 400, JSON.stringify(doc));
      assert.equal((await post(path, document(type), { "content-type": "text/plain" })).status, 415);
      assert.equal((await http(`${base}${path}`, { method: "POST", headers: { "content-type": "application/lws+json" }, body: "{" })).status, 400);
      const text = await http(`${base}${path}`, { method: "POST", headers: { "content-type": "text/plain" }, body: "{}" });
      assert.equal(text.status, 415);
      assert.match(text.headers.get("accept-post"), /^application\/ld\+json; profile=/);
    });
  });
}

describe("grants", () => {
  test("every permission of an agreement names its assigner", async () => {
    const doc = document("AccessGrant", { access: [policy("AccessGrant", {}, { assigner: undefined })] });
    assert.equal((await post("/access/grants/", doc)).status, 400);
    const request = document("AccessRequest", { access: [policy("AccessRequest", {}, { assigner: "https://id.example/owner" })] });
    assert.equal((await post("/access/requests/", request)).status, 201, "an assigner is optional in a request");
  });

  test("the requesting agent's inbox is notified when a grant is created", async () => {
    const inbox = await startInbox();
    try {
      await post("/access/requests/", document("AccessRequest", { inbox: inbox.url, access: [policy("AccessRequest", {}, { assignee: "https://id.example/requester" })] }));
      const grant = await post("/access/grants/", document("AccessGrant", { access: [policy("AccessGrant", {}, { assignee: "https://id.example/requester", action: ["read"] })] }));
      const [delivery] = await inbox.waitFor(1);
      const { notification } = await verifyDelivery(delivery, inbox.url);
      const [activity] = activitiesOf(notification);
      assert.deepEqual(activity.type, ["Create"]);
      assert.equal(activity.object.id, grant.headers.get("location"));
      assert.deepEqual(activity.object.type, ["DataResource", "AccessGrant"]);
    } finally {
      await inbox.close();
    }
  });
});
