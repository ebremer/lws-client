// SPDX-License-Identifier: MIT
// AccessRequestService / AccessGrantService (lws10-access, "LWS Access Requests and Grants"; core's
// "Access Requests and Grants" before 3 December 2026), whose policies follow the LWS ODRL Access Profile
// (lws10-odrl-profile, an ODRL profile since 15 December 2026, #324), or its earlier shape.

import { randomUUID } from "node:crypto";
import { renderListing } from "./resources.mjs";
import {
  ACCEPT_POST,
  asArray,
  HttpError,
  isAbsoluteIri,
  isObject,
  LWS_BODY_MEDIA,
  LWS_CONTEXT,
  LWS_NS,
  makeEtag,
  MEDIA,
  mediaTypeOf,
  negotiateLwsJson,
  parseJsonBody,
  readBody,
  REL_STORAGE,
  send,
  serializeLink,
  TYPE_CONTAINER,
  TYPE_DATA_RESOURCE,
} from "./util.mjs";

export const ACCESS_REQUESTS_PATH = "/access/requests/";
export const ACCESS_GRANTS_PATH = "/access/grants/";
/** The LWS ODRL Access Profile's URL: a policy's profile, and the access services' conformsTo. */
export const ODRL_PROFILE = "https://www.w3.org/TR/lws10-odrl-profile/";
const ODRL_NS = "http://www.w3.org/ns/odrl/2/";
const ACTIONS = new Set(["read", "modify", "create", "delete"]);

const hasTerm = (types, term) => types.includes(term) || types.includes(`${LWS_NS}${term}`) || types.includes(`lws:${term}`);
const hasOdrlTerm = (types, term) => types.includes(term) || types.includes(`${ODRL_NS}${term}`) || types.includes(`odrl:${term}`);
const isUri = (v) => typeof v === "string" && isAbsoluteIri(v);

/** The assignees of a document's policies, in either shape. */
const assigneesOf = (doc) => doc.access.flatMap((p) => (Array.isArray(p.permission) ? p.permission.map((x) => x.assignee) : [p.assignee]));

export function createAccessService(app) {
  const collections = [
    { path: ACCESS_REQUESTS_PATH, type: "AccessRequest", items: new Map() },
    { path: ACCESS_GRANTS_PATH, type: "AccessGrant", items: new Map() },
  ];

  const bad = (detail) => new HttpError(400, detail);

  function validateOperands(list, where) {
    if (list === undefined) return;
    if (!Array.isArray(list)) throw bad(`${where} must be an array`);
    list.forEach((c, j) => {
      if (!isObject(c) || typeof c.leftOperand !== "string" || typeof c.operator !== "string" || !("rightOperand" in c)) {
        throw bad(`${where}[${j}] requires leftOperand, operator and rightOperand`);
      }
    });
  }

  /** An ODRL policy of the LWS ODRL Access Profile (lws10-odrl-profile since 15 December 2026). */
  function validateOdrlPolicy(policy, where, expectedType) {
    const policyType = expectedType === "AccessGrant" ? "Agreement" : "Request";
    if (!hasOdrlTerm(asArray(policy.type), policyType)) throw bad(`${where}.type must include ${policyType}`);
    if (policy.uid !== undefined && !isUri(policy.uid)) throw bad(`${where}.uid must be a URI`);
    if (policy.profile !== ODRL_PROFILE) throw bad(`${where}.profile must be ${ODRL_PROFILE}`);
    if (!Array.isArray(policy.permission) || policy.permission.length === 0) throw bad(`${where}.permission must be a non-empty array`);
    policy.permission.forEach((perm, k) => {
      const at = `${where}.permission[${k}]`;
      if (!isObject(perm)) throw bad(`${at} must be an object`);
      if (!Array.isArray(perm.action) || perm.action.length === 0) throw bad(`${at}.action must be a non-empty array`);
      for (const a of perm.action) if (!ACTIONS.has(a)) throw bad(`${at}.action contains unsupported action ${JSON.stringify(a)}`);
      if (!isUri(perm.assignee)) throw bad(`${at}.assignee must be a URI`);
      if (perm.assigner !== undefined && !isUri(perm.assigner)) throw bad(`${at}.assigner must be a URI`);
      if (policyType === "Agreement" && perm.assigner === undefined) throw bad(`${at}.assigner is required in a grant`);
      const targets = asArray(perm.target);
      if (targets.length === 0) throw bad(`${at}.target is required`);
      targets.forEach((t, m) => {
        if (isUri(t)) return;
        if (!isObject(t) || !hasOdrlTerm(asArray(t.type), "AssetCollection") || !isUri(t.source)) {
          throw bad(`${at}.target[${m}] must be a URI or an AssetCollection with a source container`);
        }
        validateOperands(t.refinement, `${at}.target[${m}].refinement`);
      });
      validateOperands(perm.constraint, `${at}.constraint`);
    });
  }

  function validate(doc, expectedType) {
    if (!isObject(doc)) throw bad("The document must be a JSON object");
    if (!asArray(doc["@context"]).includes(LWS_CONTEXT)) throw bad(`@context must include ${LWS_CONTEXT}`);
    const types = asArray(doc.type);
    if (!types.every((t) => typeof t === "string") || !hasTerm(types, expectedType)) throw bad(`type must include ${expectedType}`);
    if (doc.storage !== app.storageId) throw bad(`storage must be ${app.storageId}`);
    if (doc.inbox !== undefined && !isAbsoluteIri(doc.inbox)) throw bad("inbox must be an absolute URI");
    if (!Array.isArray(doc.access) || doc.access.length === 0) throw bad("access must be a non-empty array");
    doc.access.forEach((policy, i) => {
      const where = `access[${i}]`;
      if (!isObject(policy)) throw bad(`${where} must be an object`);
      if (policy.permission !== undefined) return validateOdrlPolicy(policy, where, expectedType);
      // The earlier shape (the drafts before 15 December 2026): a policy with its own action, assignee and target.
      if (!hasTerm(asArray(policy.type), "AccessPolicy")) throw bad(`${where}.type must include AccessPolicy, or the policy must have a permission`);
      if (!Array.isArray(policy.action) || policy.action.length === 0) throw bad(`${where}.action must be a non-empty array`);
      for (const a of policy.action) if (!ACTIONS.has(a)) throw bad(`${where}.action contains unsupported action ${JSON.stringify(a)}`);
      if (typeof policy.assignee !== "string" || !isAbsoluteIri(policy.assignee)) throw bad(`${where}.assignee must be a URI`);
      if (policy.target !== undefined) {
        const t = policy.target;
        if (!isObject(t) || typeof t.type !== "string") throw bad(`${where}.target must be an object with a type`);
        if (!Array.isArray(t.value) || t.value.length === 0 || !t.value.every((v) => typeof v === "string")) {
          throw bad(`${where}.target.value must be a non-empty array of strings`);
        }
      }
      validateOperands(policy.constraint, `${where}.constraint`);
    });
  }

  const itemUrl = (coll, entry) => `${app.base}${coll.path}${entry.id}`;

  function notifyGrant(coll, entry, agent) {
    const grant = entry.doc;
    const assignees = new Set(assigneesOf(grant));
    const inboxes = new Set();
    if (typeof grant.inbox === "string") inboxes.add(grant.inbox);
    else {
      for (const req of collections[0].items.values()) {
        if (typeof req.doc.inbox === "string" && assigneesOf(req.doc).some((a) => assignees.has(a))) inboxes.add(req.doc.inbox);
      }
    }
    for (const inbox of inboxes) {
      if (!/^https?:/i.test(inbox)) continue;
      app.notifications.deliver(inbox, [
        {
          id: `urn:uuid:${randomUUID()}`,
          type: ["Create"],
          object: { id: itemUrl(coll, entry), type: ["DataResource", "AccessGrant"] },
          target: `${app.base}${coll.path}`,
          ...(agent?.sub && agent.sub !== "anonymous" ? { actor: agent.sub } : {}),
          published: new Date().toISOString(),
        },
      ]);
    }
  }

  async function createEntry(req, res, coll, agent) {
    if (!LWS_BODY_MEDIA.includes(mediaTypeOf(req.headers["content-type"]))) {
      throw new HttpError(415, `${coll.type} documents must use ${MEDIA.LWS_JSONLD}`, { headers: { "Accept-Post": ACCEPT_POST } });
    }
    const doc = parseJsonBody(await readBody(req), `${coll.type} document`);
    validate(doc, coll.type);
    const entry = { id: randomUUID(), doc, owner: agent.sub, created: new Date() };
    entry.doc = { ...doc, id: itemUrl(coll, entry) };
    entry.json = JSON.stringify(entry.doc);
    entry.etag = makeEtag(entry.json);
    coll.items.set(entry.id, entry);
    if (coll.type === "AccessGrant") notifyGrant(coll, entry, agent);
    send(
      req,
      res,
      201,
      {
        Location: itemUrl(coll, entry),
        "Content-Type": negotiateLwsJson(req.headers.accept) ?? MEDIA.LWS_JSONLD,
        ETag: entry.etag,
        Link: [serializeLink(coll.path, "up"), serializeLink(TYPE_DATA_RESOURCE, "type"), serializeLink(app.storageId, REL_STORAGE)],
      },
      entry.json,
    );
  }

  async function handle(req, res, url, agent) {
    const path = url.pathname;
    const coll = collections.find((c) => path.startsWith(c.path));
    if (!coll) throw new HttpError(404, `No resource at ${path}`);
    const rest = path.slice(coll.path.length);
    if (rest === "") {
      switch (req.method) {
        case "GET":
        case "HEAD":
          return renderListing(app, req, res, url, {
            path: coll.path,
            items: [...coll.items.values()].map((e) => ({
              type: ["DataResource", coll.type],
              id: `${coll.path}${e.id}`,
              representations: [{ format: MEDIA.LWS_JSONLD, size: Buffer.byteLength(e.json) }],
              modified: e.created.toISOString(),
            })),
            links: [serializeLink(TYPE_CONTAINER, "type"), serializeLink(app.storageId, REL_STORAGE)],
            headers: { Allow: "GET, HEAD, POST, OPTIONS" },
          });
        case "POST":
          return createEntry(req, res, coll, agent);
        default:
          throw new HttpError(405, undefined, { headers: { Allow: "GET, HEAD, POST, OPTIONS" } });
      }
    }
    const entry = coll.items.get(rest);
    if (!entry) throw new HttpError(404, `No ${coll.type} at ${path}`);
    switch (req.method) {
      case "GET":
      case "HEAD":
        return send(
          req,
          res,
          200,
          {
            "Content-Type": negotiateLwsJson(req.headers.accept) ?? MEDIA.LWS_JSONLD,
            ETag: entry.etag,
            Allow: "GET, HEAD, DELETE, OPTIONS",
            Link: [serializeLink(coll.path, "up"), serializeLink(TYPE_DATA_RESOURCE, "type"), serializeLink(app.storageId, REL_STORAGE)],
          },
          entry.json,
        );
      case "DELETE":
        coll.items.delete(entry.id);
        return send(req, res, 204);
      default:
        throw new HttpError(405, undefined, { headers: { Allow: "GET, HEAD, DELETE, OPTIONS" } });
    }
  }

  return { handle, collections };
}
