// SPDX-License-Identifier: MIT
// Storage resources under /root/: read, create, update, delete (lws10-core "Operations"), their linkset and
// description resources (lws10-core "Metadata") and moves (lws10-core "Moving Resources").

import { applyPatch, PatchError } from "./jsonpatch.mjs";
import { DESCRIPTION_SUFFIX, EXPOSED_PROPERTIES, LINKSET_SUFFIX, sanitizeSlug, Store } from "./store.mjs";
import { parseTurtle, TurtleError } from "./turtle.mjs";
import {
  checkPreconditions,
  CONTAINER_MEDIA,
  HttpError,
  isJsonMedia,
  isNotModified,
  isObject,
  makeEtag,
  MEDIA,
  mediaTypeOf,
  negotiate,
  negotiateLwsJson,
  normalizeRel,
  parseJsonBody,
  parseLinkHeader,
  preferences,
  readBody,
  READ_ONLY_RELS,
  REL_DESCRIBEDBY,
  REL_STORAGE,
  send,
  serializeLink,
  serializeLinksetLink,
  STRUCTURAL_RELS,
  TYPE_CONTAINER,
  TYPE_DATA_RESOURCE,
  LWS_CONTEXT,
} from "./util.mjs";

const LINKSET_ALLOW = "GET, HEAD, PUT, PATCH";
export const DESCRIPTION_ALLOW = "GET, HEAD, PUT, OPTIONS";

export function allowFor(resource) {
  if (!resource.isContainer) return "GET, HEAD, PUT, PATCH, DELETE, OPTIONS";
  return resource.parent ? "GET, HEAD, POST, DELETE, OPTIONS" : "GET, HEAD, POST, OPTIONS";
}

/**
 * The Link headers of a read: every link of the resource's linkset (lws10-core "Read resource", #323), those of
 * the resource's own context without an anchor and the others with theirs.
 */
export function resourceLinks(app, resource) {
  const links = [];
  linksetDocument(app, resource).linkset.forEach((ctx, k) => {
    for (const [rel, targets] of Object.entries(ctx)) {
      if (rel === "anchor") continue;
      for (const { href, ...attributes } of targets) links.push(serializeLinksetLink(href, rel, attributes, k === 0 ? undefined : ctx.anchor));
    }
  });
  return links;
}

function patchHeaders(resource) {
  return !resource.isContainer && isJsonMedia(resource.contentType) ? { "Accept-Patch": MEDIA.JSON_PATCH } : {};
}

/**
 * Renders an LWS container representation (also used for the subscription and access collections),
 * honouring media type equivalence, conditional requests and link-based pagination.
 */
export function renderListing(app, req, res, url, { path, items, links = [], lastModified, headers = {} }) {
  const contentType = negotiateLwsJson(req.headers.accept);
  if (!contentType) {
    throw new HttpError(406, `Container representations are available as ${CONTAINER_MEDIA.join(", ")}`, { headers: { Vary: "Accept" } });
  }
  const pageSize = app.pageSize;
  const total = items.length;
  const paginated = total > pageSize;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  let page = 1;
  const pageParam = url.searchParams.get("page");
  if (pageParam !== null) {
    if (!/^[1-9][0-9]*$/.test(pageParam) || Number(pageParam) > pages) throw new HttpError(404, `Page ${pageParam} does not exist`);
    page = Number(pageParam);
  }
  const body = {
    "@context": LWS_CONTEXT,
    id: path,
    type: "Container",
    totalItems: total,
    items: paginated ? items.slice((page - 1) * pageSize, page * pageSize) : items,
  };
  const json = JSON.stringify(body);
  const etag = makeEtag(mediaTypeOf(contentType), json);
  const linkHeaders = [...links];
  if (paginated) {
    const pageUrl = (n) => `${path}?page=${n}`;
    linkHeaders.push(serializeLink(pageUrl(1), "first"));
    linkHeaders.push(serializeLink(pageUrl(pages), "last"));
    if (page > 1) linkHeaders.push(serializeLink(pageUrl(page - 1), "prev"));
    if (page < pages) linkHeaders.push(serializeLink(pageUrl(page + 1), "next"));
  }
  const common = {
    ETag: etag,
    Vary: "Accept",
    Link: linkHeaders,
    "Last-Modified": lastModified?.toUTCString(),
    ...headers,
  };
  if (isNotModified(req, etag, lastModified)) return send(req, res, 304, common);
  send(req, res, 200, { ...common, "Content-Type": contentType }, json);
}

// ---------------------------------------------------------------------------
// Link metadata helpers
// ---------------------------------------------------------------------------

/** The absolute form of an anchor or href, or null when it is not a valid URI reference. */
function absoluteRef(ref, base) {
  try {
    return new URL(ref, base).href;
  } catch {
    return null;
  }
}

/**
 * Converts parsed request Link headers into the user's links: { links: rel -> targets } for those about the
 * resource and { contexts: [{ anchor, links }] } for those whose anchor names something else. Server-managed
 * links are ignored, as are the intrinsic LWS types.
 */
function linksFromHeaders(parsed, resourceUrl) {
  const links = {};
  const contexts = [];
  for (const { href, rel, params } of parsed) {
    const anchor = params.anchor === undefined ? resourceUrl : absoluteRef(params.anchor, resourceUrl);
    if (anchor === null) continue;
    const own = anchor === resourceUrl;
    if (STRUCTURAL_RELS.has(rel)) continue;
    if (own && rel === "type" && (href === TYPE_CONTAINER || href === TYPE_DATA_RESOURCE)) continue;
    const target = { href };
    for (const [k, v] of Object.entries(params)) if (k !== "anchor") target[k] = v;
    let into = links;
    if (!own) {
      let ctx = contexts.find((c) => c.anchor === anchor);
      if (!ctx) contexts.push((ctx = { anchor, links: {} }));
      into = ctx.links;
    }
    (into[rel] ??= []).push(target);
  }
  return { links, contexts };
}

function mergeRelations(existing, added) {
  const merged = structuredClone(existing);
  for (const [rel, targets] of Object.entries(added)) {
    const list = (merged[rel] ??= []);
    for (const t of targets) if (!list.some((x) => x.href === t.href)) list.push(t);
  }
  return merged;
}

function mergeContexts(existing, added) {
  const merged = structuredClone(existing);
  for (const { anchor, links } of added) {
    const ctx = merged.find((c) => c.anchor === anchor);
    if (ctx) ctx.links = mergeRelations(ctx.links, links);
    else merged.push({ anchor, links: structuredClone(links) });
  }
  return merged;
}

/** The server-managed links of a resource, in its linkset's order: the read-only three, then type and up. */
function managedLinks(app, resource) {
  const out = {
    linkset: [{ href: app.base + resource.linksetPath, type: MEDIA.LINKSET_JSON }],
    [REL_DESCRIBEDBY]: [{ href: app.base + resource.descriptionPath, type: MEDIA.TURTLE }],
    [REL_STORAGE]: [{ href: app.storageId }],
    type: [{ href: resource.isContainer ? TYPE_CONTAINER : TYPE_DATA_RESOURCE }],
  };
  if (resource.parent) out.up = [{ href: app.base + resource.parent.path }];
  return out;
}

/**
 * The linkset of a resource (lws10-core "Linkset resource", #323): its own context, with an explicit anchor, holds
 * the server-managed links (linkset, describedby, storage, type and up), the user's types after the intrinsic one,
 * then the user's links; the user's links anchored elsewhere follow in contexts of their own.
 */
function linksetDocument(app, resource) {
  const managed = managedLinks(app, resource);
  const { type: userTypes = [], ...userLinks } = structuredClone(resource.links);
  managed.type.push(...userTypes);
  return {
    linkset: [
      { anchor: app.base + resource.path, ...managed, ...userLinks },
      ...resource.contexts.map(({ anchor, links }) => ({ anchor, ...structuredClone(links) })),
    ],
  };
}

/**
 * Validates an application/linkset+json document describing `resource` and returns the user's part of it:
 * { links, contexts, own }, where `own` is the resource's context (or null when the document has none). The
 * read-only links (linkset, describedby, storage) cannot change: a document that changes one, or a patch that
 * removes one, is refused with 409; a full replacement that leaves one out keeps it. The intrinsic type stays; a
 * link anchored elsewhere cannot have a server-managed relation other than type.
 */
function linksFromLinksetDocument(app, resource, doc, method) {
  const unprocessable = (detail) => new HttpError(422, detail);
  const conflict = (detail) => new HttpError(409, detail);
  if (!isObject(doc) || !Array.isArray(doc.linkset)) throw unprocessable('A linkset document must be an object with a "linkset" array');
  const resourceUrl = app.base + resource.path;
  const managed = managedLinks(app, resource);
  const intrinsic = managed.type[0].href;
  let own = null;
  const contexts = [];
  for (const ctx of doc.linkset) {
    if (!isObject(ctx)) throw unprocessable("Link context objects must be JSON objects");
    let anchor = resourceUrl;
    if (ctx.anchor !== undefined) {
      anchor = typeof ctx.anchor === "string" ? absoluteRef(ctx.anchor, resourceUrl) : null;
      if (anchor === null) throw unprocessable("anchor is not a valid URI reference");
    }
    const relations = {};
    for (const [member, targets] of Object.entries(ctx)) {
      if (member === "anchor") continue;
      if (!Array.isArray(targets)) throw unprocessable(`Relation "${member}" must map to an array of target objects`);
      for (const t of targets) {
        if (!isObject(t) || typeof t.href !== "string") throw unprocessable(`Targets of "${member}" must be objects with a string "href"`);
        if (absoluteRef(t.href, resourceUrl) === null) throw unprocessable(`"${t.href}" is not a valid URI reference`);
      }
      const rel = normalizeRel(member);
      if (relations[rel]) relations[rel].push(...structuredClone(targets));
      else relations[rel] = structuredClone(targets);
    }
    if (anchor === resourceUrl) {
      if (own) throw unprocessable("The linkset must hold one link context object for the resource");
      own = relations;
      continue;
    }
    for (const rel of Object.keys(relations)) {
      if (STRUCTURAL_RELS.has(rel)) throw conflict(`"${rel}" is managed by the server; a link anchored at ${anchor} cannot have it`);
    }
    if (Object.keys(relations).length === 0) continue;
    const existing = contexts.find((c) => c.anchor === anchor);
    if (existing) existing.links = mergeRelations(existing.links, relations);
    else contexts.push({ anchor, links: relations });
  }
  if (!own) {
    if (method === "PATCH") throw conflict("The linkset must keep the resource's own link context, with its server-managed links");
    return { links: {}, contexts, own: null };
  }
  for (const rel of READ_ONLY_RELS) {
    const targets = own[rel];
    if (targets === undefined) {
      if (method === "PATCH") throw conflict(`The "${rel}" link is read-only and cannot be removed`);
      continue;
    }
    const expected = managed[rel][0].href;
    if (targets.length !== 1 || absoluteRef(targets[0].href, resourceUrl) !== expected) {
      throw conflict(`The "${rel}" link is read-only: its one target is ${expected}`);
    }
  }
  if (own.type === undefined && method === "PATCH") throw conflict(`The type link ${intrinsic} cannot be removed`);
  const links = {};
  for (const [rel, targets] of Object.entries(own)) {
    if (rel === "type") {
      const hrefs = targets.map((t) => absoluteRef(t.href, resourceUrl));
      const other = intrinsic === TYPE_CONTAINER ? TYPE_DATA_RESOURCE : TYPE_CONTAINER;
      if (hrefs.includes(other)) throw conflict(`This resource's type is ${intrinsic}, not ${other}`);
      if (!hrefs.includes(intrinsic) && method === "PATCH") throw conflict(`The type link ${intrinsic} cannot be removed`);
      const user = targets.filter((_, k) => hrefs[k] !== intrinsic);
      if (user.length) links.type = user;
      continue;
    }
    if (STRUCTURAL_RELS.has(rel)) continue; // up is a move (destinationOf); the rest is read-only or not a link
    links[rel] = targets;
  }
  return { links, contexts, own };
}

function patchErrorToHttp(e) {
  if (e instanceof PatchError) return new HttpError(e.kind === "malformed" ? 400 : 409, e.message);
  return e;
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

export function createResourceHandlers(app) {
  const absolute = (resource) => app.base + resource.path;
  const objectOf = (resource) => ({ id: absolute(resource), type: resource.isContainer ? ["Container", ...resource.userTypes(app.base)] : ["DataResource", ...resource.userTypes(app.base)] });

  function getData(req, res, resource) {
    const headers = {
      ETag: resource.etag,
      "Last-Modified": resource.modified.toUTCString(),
      Link: resourceLinks(app, resource),
      Allow: allowFor(resource),
      "Accept-Ranges": "bytes",
      ...patchHeaders(resource),
    };
    if (isNotModified(req, resource.etag, resource.modified)) return send(req, res, 304, headers);
    const size = resource.body.length;
    const rangeHeader = req.headers.range;
    const ifRange = req.headers["if-range"];
    if (rangeHeader && (!ifRange || ifRange === resource.etag)) {
      const range = parseRange(rangeHeader, size);
      if (range === "unsatisfiable") {
        throw new HttpError(416, "Range not satisfiable", { headers: { "Content-Range": `bytes */${size}`, ...headers } });
      }
      if (range) {
        return send(
          req,
          res,
          206,
          { ...headers, "Content-Type": resource.contentType, "Content-Range": `bytes ${range.start}-${range.end}/${size}` },
          resource.body.subarray(range.start, range.end + 1),
        );
      }
    }
    send(req, res, 200, { ...headers, "Content-Type": resource.contentType }, resource.body);
  }

  function getContainer(req, res, url, resource) {
    renderListing(app, req, res, url, {
      path: resource.path,
      items: [...resource.children.values()].map((c) => c.describe(app.base, { exposed: EXPOSED_PROPERTIES })),
      links: resourceLinks(app, resource),
      lastModified: resource.modified,
      headers: { Allow: allowFor(resource), "Accept-Post": "*/*" },
    });
  }

  async function create(req, res, container, agent) {
    const body = await readBody(req);
    const parsed = parseLinkHeader(req.headers.link, absolute(container));
    const isContainer = parsed.some((l) => l.rel === "type" && l.href === TYPE_CONTAINER);
    const slug = sanitizeSlug(req.headers.slug);
    const resource = app.store.create(container, {
      slug,
      isContainer,
      contentType: isContainer ? null : req.headers["content-type"] || "application/octet-stream",
      body: isContainer ? Buffer.alloc(0) : body,
    });
    // The links are about the new resource: targets resolve against the request URL, anchors against the resource.
    const { links, contexts } = linksFromHeaders(parsed, absolute(resource));
    resource.setLinks(links, contexts);
    app.notify([{ kind: "Create", object: objectOf(resource), path: resource.path, target: absolute(container) }], agent);
    send(req, res, 201, {
      Location: absolute(resource),
      Link: resourceLinks(app, resource),
      ETag: resource.etag ?? undefined,
      "Last-Modified": resource.modified.toUTCString(),
    });
  }

  function applyPreferredLinks(req, resource, replace) {
    if (!preferences(req.headers.prefer).has("set-linkset")) return false;
    const added = linksFromHeaders(parseLinkHeader(req.headers.link, absolute(resource)), absolute(resource));
    if (replace) resource.setLinks(added.links, added.contexts);
    else resource.setLinks(mergeRelations(resource.links, added.links), mergeContexts(resource.contexts, added.contexts));
    return true;
  }

  async function put(req, res, resource, agent) {
    if (resource.isContainer) {
      throw new HttpError(405, "Container representations are server-managed", { headers: { Allow: allowFor(resource) } });
    }
    checkPreconditions(req, { etag: resource.etag, lastModified: resource.modified });
    const body = await readBody(req);
    resource.setContent(req.headers["content-type"] || resource.contentType, body);
    const applied = applyPreferredLinks(req, resource, true);
    app.notify([{ kind: "Update", object: objectOf(resource), path: resource.path }], agent);
    send(req, res, 204, { ETag: resource.etag, "Last-Modified": resource.modified.toUTCString(), "Preference-Applied": applied ? "set-linkset" : undefined });
  }

  async function patch(req, res, resource, agent) {
    if (resource.isContainer) {
      throw new HttpError(405, "Container representations are server-managed", { headers: { Allow: allowFor(resource) } });
    }
    if (mediaTypeOf(req.headers["content-type"]) !== MEDIA.JSON_PATCH) {
      throw new HttpError(415, `Supported patch formats: ${MEDIA.JSON_PATCH}`, { headers: patchHeaders(resource) });
    }
    if (!isJsonMedia(resource.contentType)) {
      throw new HttpError(415, "JSON Patch can only be applied to JSON resources");
    }
    checkPreconditions(req, { etag: resource.etag, lastModified: resource.modified });
    const patchDoc = parseJsonBody(await readBody(req), "JSON Patch document");
    let current;
    try {
      current = JSON.parse(resource.body.toString("utf8"));
    } catch {
      throw new HttpError(409, "The stored resource is not valid JSON");
    }
    let result;
    try {
      result = applyPatch(current, patchDoc);
    } catch (e) {
      throw patchErrorToHttp(e);
    }
    resource.setContent(resource.contentType, Buffer.from(JSON.stringify(result)));
    const applied = applyPreferredLinks(req, resource, false);
    app.notify([{ kind: "Update", object: objectOf(resource), path: resource.path }], agent);
    send(req, res, 204, { ETag: resource.etag, "Last-Modified": resource.modified.toUTCString(), "Preference-Applied": applied ? "set-linkset" : undefined });
  }

  function del(req, res, resource, agent) {
    if (!resource.parent) throw new HttpError(405, "The storage root cannot be deleted", { headers: { Allow: allowFor(resource) } });
    const depth = req.headers.depth;
    let recursive = false;
    if (depth !== undefined) {
      const d = String(depth).trim().toLowerCase();
      if (d === "infinity") recursive = true;
      else if (d !== "0") throw new HttpError(400, 'Depth must be "0" or "infinity"');
    }
    checkPreconditions(req, { etag: resource.etag ?? makeEtag(resource.path, resource.modified.toISOString()), lastModified: resource.modified });
    if (resource.isContainer && resource.children.size > 0 && !recursive) {
      throw new HttpError(409, `Cannot delete container ${resource.path} - container is not empty.`);
    }
    const events = app.store.remove(resource).map((r) => ({ kind: "Delete", object: objectOf(r), path: r.path, origin: absolute(r.parent) }));
    app.notify(events, agent);
    send(req, res, 204);
  }

  function getLinkset(req, res, resource) {
    const headers = {
      ETag: resource.linksetEtag,
      "Last-Modified": resource.linksetModified.toUTCString(),
      Allow: LINKSET_ALLOW,
      "Accept-Patch": MEDIA.JSON_PATCH,
      Link: serializeLink(app.storageId, REL_STORAGE),
    };
    if (isNotModified(req, resource.linksetEtag, resource.linksetModified)) return send(req, res, 304, headers);
    send(req, res, 200, { ...headers, "Content-Type": MEDIA.LINKSET_JSON }, linksetDocument(app, resource));
  }

  /**
   * Where a new linkset document puts the resource: null to leave it where it is, else the container to move it
   * to. `own` is the resource's link context in the document. A patch must leave the one up link a non-root
   * resource has; a full replacement without one keeps it.
   */
  function destinationOf(resource, own, method) {
    const conflict = (detail) => new HttpError(409, detail);
    const up = own?.up;
    if (up === undefined || (Array.isArray(up) && up.length === 0)) {
      if (resource.parent && method === "PATCH") throw conflict("Every resource but the storage root has an up link");
      return null;
    }
    if (!resource.parent) throw conflict("The storage root has no up link");
    if (up.length !== 1) throw conflict("A resource has exactly one up link");
    let href;
    try {
      href = new URL(up[0]?.href, absolute(resource));
    } catch {
      throw new HttpError(422, "The up link's href is not a valid URI reference");
    }
    if (href.href === absolute(resource.parent)) return null;
    const destination = href.origin === new URL(app.base).origin && !href.search && !href.hash ? app.store.resolve(href.pathname) : null;
    if (!destination?.isContainer) throw conflict(`The up link must name an existing container of this storage, not ${href.href}`);
    if (resource.isContainer && Store.within(destination, resource)) {
      throw conflict(`Cannot move a container into itself or one of its own descendants: ${destination.path} is inside ${resource.path}`);
    }
    if (destination.children.has(resource.name)) throw conflict(`${destination.path} already holds a resource named ${resource.name}`);
    return destination;
  }

  async function updateLinkset(req, res, resource, agent, method) {
    if (method === "PUT") {
      const ct = mediaTypeOf(req.headers["content-type"]);
      if (ct !== MEDIA.LINKSET_JSON && ct !== MEDIA.JSON) {
        throw new HttpError(415, `Linksets are replaced with ${MEDIA.LINKSET_JSON}`);
      }
    } else if (mediaTypeOf(req.headers["content-type"]) !== MEDIA.JSON_PATCH) {
      throw new HttpError(415, `Supported patch formats: ${MEDIA.JSON_PATCH}`, { headers: { "Accept-Patch": MEDIA.JSON_PATCH } });
    }
    checkPreconditions(req, { etag: resource.linksetEtag, lastModified: resource.linksetModified });
    const input = parseJsonBody(await readBody(req), method === "PUT" ? "linkset document" : "JSON Patch document");
    let doc = input;
    if (method === "PATCH") {
      try {
        doc = applyPatch(linksetDocument(app, resource), input);
      } catch (e) {
        throw patchErrorToHttp(e);
      }
    }
    const { links, contexts, own } = linksFromLinksetDocument(app, resource, doc, method);
    const destination = destinationOf(resource, own, method);
    resource.setLinks(links, contexts);
    if (!destination) {
      app.notify([{ kind: "Update", object: objectOf(resource), path: resource.path }], agent);
      return send(req, res, 204, { ETag: resource.linksetEtag });
    }
    // A move: one atomic change of containment, announced as one Move activity, and answered with the linkset
    // under the resource's new identifier, since paths are identifiers here.
    const origin = absolute(resource.parent);
    const from = app.store.move(resource, destination);
    app.notify([{ kind: "Move", object: objectOf(resource), paths: [from, resource.path], origin, target: absolute(destination) }], agent);
    app.notifications.relocate(from, resource.path);
    send(
      req,
      res,
      200,
      { "Content-Type": MEDIA.LINKSET_JSON, "Content-Location": resource.linksetPath, ETag: resource.linksetEtag, Link: resourceLinks(app, resource) },
      linksetDocument(app, resource),
    );
  }

  // The description resource (lws10-core "Auxiliary description resource"): Turtle, replaced with PUT.

  function descriptionHeaders(resource) {
    return {
      ETag: resource.descriptionEtag,
      "Last-Modified": resource.description.modified.toUTCString(),
      Allow: DESCRIPTION_ALLOW,
      Link: serializeLink(app.storageId, REL_STORAGE),
    };
  }

  function getDescription(req, res, resource) {
    const headers = descriptionHeaders(resource);
    if (req.headers.accept && !negotiate(req.headers.accept, [MEDIA.TURTLE])) {
      throw new HttpError(406, `Description resources are available as ${MEDIA.TURTLE}`, { headers: { Vary: "Accept" } });
    }
    if (isNotModified(req, resource.descriptionEtag, resource.description.modified)) return send(req, res, 304, headers);
    send(req, res, 200, { ...headers, "Content-Type": MEDIA.TURTLE }, resource.description.body);
  }

  async function putDescription(req, res, resource) {
    if (mediaTypeOf(req.headers["content-type"]) !== MEDIA.TURTLE) {
      throw new HttpError(415, `A description resource is replaced with ${MEDIA.TURTLE}`);
    }
    checkPreconditions(req, { etag: resource.descriptionEtag, lastModified: resource.description.modified });
    const body = await readBody(req);
    let triples;
    try {
      triples = parseTurtle(body.toString("utf8"), app.base + resource.descriptionPath);
    } catch (e) {
      if (e instanceof TurtleError) throw new HttpError(400, e.message);
      throw e;
    }
    const self = triples.filter(({ s }) => s.termType === "NamedNode" && s.value === absolute(resource));
    resource.setDescription(body, self);
    send(req, res, 204, { ETag: resource.descriptionEtag, "Last-Modified": resource.description.modified.toUTCString() });
  }

  async function handleDescription(req, res, resource) {
    switch (req.method) {
      case "GET":
      case "HEAD":
        return getDescription(req, res, resource);
      case "PUT":
        return putDescription(req, res, resource);
      case "OPTIONS":
        return send(req, res, 204, { Allow: DESCRIPTION_ALLOW });
      default:
        throw new HttpError(405, undefined, { headers: { Allow: DESCRIPTION_ALLOW } });
    }
  }

  async function handleLinkset(req, res, resource, agent) {
    switch (req.method) {
      case "GET":
      case "HEAD":
        return getLinkset(req, res, resource);
      case "PUT":
      case "PATCH":
        return updateLinkset(req, res, resource, agent, req.method);
      case "OPTIONS":
        return send(req, res, 204, { Allow: LINKSET_ALLOW, "Accept-Patch": MEDIA.JSON_PATCH });
      default:
        throw new HttpError(405, undefined, { headers: { Allow: LINKSET_ALLOW } });
    }
  }

  /** Looks up the resource, or its linkset or description resource, a /root/ path refers to. */
  function lookup(path) {
    for (const [suffix, aux] of [
      [LINKSET_SUFFIX, "linkset"],
      [DESCRIPTION_SUFFIX, "description"],
    ]) {
      if (!path.endsWith(suffix)) continue;
      const target = app.store.resolve(path.slice(0, -suffix.length));
      if (target) return { resource: target, linkset: aux === "linkset", description: aux === "description" };
    }
    const resource = app.store.resolve(path);
    return resource ? { resource, linkset: false, description: false } : null;
  }

  /** Where what was at `path` before a move is now, the auxiliary resources of a moved resource included, or null. */
  function relocated(path) {
    for (const suffix of [LINKSET_SUFFIX, DESCRIPTION_SUFFIX]) {
      if (!path.endsWith(suffix)) continue;
      const target = app.store.relocated(path.slice(0, -suffix.length));
      if (target) return `${target}${suffix}`;
    }
    return app.store.relocated(path);
  }

  async function handle(req, res, url, agent) {
    const found = lookup(url.pathname);
    if (!found) {
      const moved = relocated(url.pathname);
      if (moved) return send(req, res, 301, { Location: app.base + moved + url.search });
      throw new HttpError(404, `No resource at ${url.pathname}`);
    }
    const { resource, linkset, description } = found;
    if (linkset) return handleLinkset(req, res, resource, agent);
    if (description) return handleDescription(req, res, resource);
    switch (req.method) {
      case "GET":
      case "HEAD":
        return resource.isContainer ? getContainer(req, res, url, resource) : getData(req, res, resource);
      case "POST":
        if (!resource.isContainer) throw new HttpError(405, "Resources are created by POSTing to a container", { headers: { Allow: allowFor(resource) } });
        return create(req, res, resource, agent);
      case "PUT":
        return put(req, res, resource, agent);
      case "PATCH":
        return patch(req, res, resource, agent);
      case "DELETE":
        return del(req, res, resource, agent);
      case "OPTIONS":
        return send(req, res, 204, { Allow: allowFor(resource), ...patchHeaders(resource), ...(resource.isContainer ? { "Accept-Post": "*/*" } : {}) });
      default:
        throw new HttpError(405, undefined, { headers: { Allow: allowFor(resource) } });
    }
  }

  return { handle, lookup };
}

/** Parses a single-range "bytes=" Range header. Returns {start,end}, "unsatisfiable", or null (ignore). */
export function parseRange(header, size) {
  const m = /^\s*bytes\s*=\s*(\d*)\s*-\s*(\d*)\s*$/i.exec(header);
  if (!m || (m[1] === "" && m[2] === "")) return null;
  let start;
  let end;
  if (m[1] === "") {
    const suffix = Number(m[2]);
    if (suffix === 0 || size === 0) return "unsatisfiable";
    start = Math.max(0, size - suffix);
    end = size - 1;
  } else {
    start = Number(m[1]);
    if (m[2] !== "" && Number(m[2]) < start) return null;
    end = m[2] === "" ? size - 1 : Math.min(Number(m[2]), size - 1);
    if (start >= size) return "unsatisfiable";
  }
  return { start, end };
}
