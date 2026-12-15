// SPDX-License-Identifier: MIT
// In-memory containment hierarchy for the storage root. Container names end with "/".

import { randomUUID } from "node:crypto";
import { toJsonLd } from "./turtle.mjs";
import { makeEtag, mediaTypeOf, MEDIA, normalizeRel, STRUCTURAL_RELS, TYPE_CONTAINER, TYPE_DATA_RESOURCE } from "./util.mjs";

export const ROOT_PATH = "/root/";
const INTRINSIC = new Set([TYPE_CONTAINER, TYPE_DATA_RESOURCE]);

/**
 * The exposed properties (lws10-core "Enriching contained resource descriptions"): a listing gives each member
 * the objects of these predicates in its description resource, the member as subject. The storage description
 * declares them in its ExposedMetadata capability.
 */
export const EXPOSED_PROPERTIES = ["http://purl.org/dc/terms/title", "http://www.w3.org/ns/dcat#keyword"];

/** The suffixes of a resource's auxiliary resources: its linkset and its description resource. */
export const LINKSET_SUFFIX = ".meta";
export const DESCRIPTION_SUFFIX = ".desc";

export class Resource {
  constructor({ name, isContainer, parent = null, contentType = null, body = Buffer.alloc(0) }) {
    this.name = name;
    this.isContainer = isContainer;
    this.parent = parent;
    this.children = isContainer ? new Map() : null;
    this.contentType = isContainer ? null : contentType || "application/octet-stream";
    this.body = isContainer ? Buffer.alloc(0) : body;
    /** User-managed metadata anchored at the resource: relation -> array of RFC 9264 target objects. */
    this.links = {};
    /** User-defined links anchored elsewhere (lws10-core "User-defined links"): [{ anchor, links }]. */
    this.contexts = [];
    this.modified = new Date();
    this.linksetModified = this.modified;
    /**
     * The description resource (lws10-core "Auxiliary description resource"): Turtle, empty at first. `self` holds
     * the triples whose subject was the resource when they were written, so a move keeps them about it.
     */
    this.description = { body: Buffer.alloc(0), self: [], modified: this.modified };
    this.refreshEtag();
  }

  get path() {
    return this.parent ? this.parent.path + this.name : ROOT_PATH;
  }

  get linksetPath() {
    return `${this.path}${LINKSET_SUFFIX}`;
  }

  get descriptionPath() {
    return `${this.path}${DESCRIPTION_SUFFIX}`;
  }

  get descriptionEtag() {
    return makeEtag(MEDIA.TURTLE, this.description.body);
  }

  setDescription(body, self) {
    this.description = { body, self, modified: new Date() };
  }

  refreshEtag() {
    this.etag = this.isContainer ? null : makeEtag(this.contentType, this.body);
  }

  /** The linkset shows the up link and the anchor as well as the user's links, so a move changes it too. */
  get linksetEtag() {
    return makeEtag(this.path, JSON.stringify(this.links), JSON.stringify(this.contexts));
  }

  setContent(contentType, body) {
    this.contentType = contentType || this.contentType;
    this.body = body;
    this.modified = new Date();
    this.refreshEtag();
  }

  setLinks(links, contexts = this.contexts) {
    this.links = links;
    this.contexts = contexts;
    this.linksetModified = new Date();
  }

  /** User-declared types (rel="type" metadata), resolved to absolute IRIs, intrinsic classes excluded. */
  userTypes(base) {
    const out = [];
    for (const t of this.links.type ?? []) {
      try {
        const iri = new URL(t.href, base + this.path).href;
        if (!INTRINSIC.has(iri) && !out.includes(iri)) out.push(iri);
      } catch {
        // ignore unresolvable targets
      }
    }
    return out;
  }

  /** All types used for indexing and notifications: the intrinsic LWS class plus user types. */
  allTypes(base) {
    return [this.isContainer ? TYPE_CONTAINER : TYPE_DATA_RESOURCE, ...this.userTypes(base)];
  }

  /** Absolute targets of a descriptive (indexable) relation. */
  relationTargets(rel, base) {
    const key = normalizeRel(rel);
    const out = new Set();
    if (key === "type" || STRUCTURAL_RELS.has(key)) return out;
    for (const [r, targets] of Object.entries(this.links)) {
      if (normalizeRel(r) !== key) continue;
      for (const t of targets) {
        try {
          out.add(new URL(t.href, base + this.path).href);
        } catch {
          // ignore
        }
      }
    }
    return out;
  }

  /**
   * The exposed properties of the resource's description: predicate IRI -> JSON-LD value (an array when there
   * are several), in the order of `properties`.
   */
  exposedMetadata(properties) {
    const out = {};
    for (const iri of properties) {
      const values = [];
      for (const { p, o } of this.description.self) {
        if (p.value !== iri) continue;
        const value = toJsonLd(o);
        if (!values.some((v) => JSON.stringify(v) === JSON.stringify(value))) values.push(value);
      }
      if (values.length) out[iri] = values.length === 1 ? values[0] : values;
    }
    return out;
  }

  /** Contained-resource description used in container listings (with `exposed` properties) and search results. */
  describe(base, { absolute = false, exposed = [] } = {}) {
    const intrinsic = this.isContainer ? "Container" : "DataResource";
    const user = this.userTypes(base);
    const item = { type: user.length ? [intrinsic, ...user] : intrinsic, id: absolute ? base + this.path : this.path };
    if (!this.isContainer) {
      // lws10-core (#277): a data resource describes its representations; this store keeps one, in the media
      // type it was last created or replaced with.
      item.representations = [{ format: mediaTypeOf(this.contentType), size: this.body.length }];
    }
    item.modified = this.modified.toISOString();
    return { ...item, ...this.exposedMetadata(exposed) };
  }
}

/** Sanitises an RFC 5023 Slug (percent-encoded UTF-8) into a safe path segment. */
export function sanitizeSlug(raw) {
  if (raw === undefined || raw === null) return null;
  let s = String(raw).trim();
  try {
    s = decodeURIComponent(s);
  } catch {
    // keep the raw value
  }
  s = s
    .normalize("NFKC")
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/-{2,}/g, "-")
    .replace(/^[.-]+/, "")
    .replace(/-+$/, "");
  for (const suffix of [LINKSET_SUFFIX, DESCRIPTION_SUFFIX]) {
    if (s.toLowerCase().endsWith(suffix)) s = `${s.slice(0, -suffix.length)}-${suffix.slice(1)}`;
  }
  s = s.slice(0, 100);
  return s || null;
}

export class Store {
  constructor() {
    this.root = new Resource({ name: "root/", isContainer: true });
    /** Paths resources were moved away from, oldest first: [oldPath, resource]. */
    this.moves = [];
  }

  /** Finds the resource for a URL path, or null. */
  resolve(path) {
    if (!path.startsWith(ROOT_PATH)) return null;
    let node = this.root;
    let rest = path.slice(ROOT_PATH.length);
    while (rest.length) {
      if (!node.isContainer) return null;
      const slash = rest.indexOf("/");
      const name = slash >= 0 ? rest.slice(0, slash + 1) : rest;
      rest = slash >= 0 ? rest.slice(slash + 1) : "";
      if (name === "/") return null;
      node = node.children.get(name);
      if (!node) return null;
    }
    return node;
  }

  *walk(node = this.root) {
    yield node;
    if (node.isContainer) for (const child of node.children.values()) yield* this.walk(child);
  }

  #taken(container, base) {
    return container.children.has(base) || container.children.has(`${base}/`);
  }

  uniqueName(container, slug, isContainer) {
    let base = slug ?? randomUUID();
    if (this.#taken(container, base)) {
      const dot = isContainer ? -1 : base.lastIndexOf(".");
      const stem = dot > 0 ? base.slice(0, dot) : base;
      const ext = dot > 0 ? base.slice(dot) : "";
      let i = 1;
      while (this.#taken(container, `${stem}-${i}${ext}`)) i++;
      base = `${stem}-${i}${ext}`;
    }
    return isContainer ? `${base}/` : base;
  }

  create(container, { slug, isContainer, contentType, body, links }) {
    const name = this.uniqueName(container, slug, isContainer);
    const resource = new Resource({ name, isContainer, parent: container, contentType, body });
    if (links) resource.setLinks(links);
    container.children.set(name, resource);
    container.modified = new Date();
    return resource;
  }

  /** Whether `node` is `ancestor` or lies below it. */
  static within(node, ancestor) {
    for (let n = node; n; n = n.parent) if (n === ancestor) return true;
    return false;
  }

  /**
   * Moves a resource, with everything below it, into `destination` under the same name (lws10-core "Moving
   * Resources"). Paths are identifiers here, so the identifiers change. The caller has checked that the move is
   * allowed. Returns the resource's previous path.
   */
  move(resource, destination) {
    const from = resource.path;
    const now = new Date();
    resource.parent.children.delete(resource.name);
    resource.parent.modified = now;
    resource.parent = destination;
    destination.children.set(resource.name, resource);
    destination.modified = now;
    resource.linksetModified = now;
    this.moves.push([from, resource]);
    return from;
  }

  /** Where the resource that was at `path` (or, for a moved container, below it) is now, or null. */
  relocated(path) {
    for (let i = this.moves.length - 1; i >= 0; i--) {
      const [from, resource] = this.moves[i];
      if (this.resolve(resource.path) !== resource) continue;
      if (path === from) return resource.path;
      if (from.endsWith("/") && path.startsWith(from)) return resource.path + path.slice(from.length);
    }
    return null;
  }

  /** Removes a resource (and, for containers, everything below it). Returns removed resources, deepest first. */
  remove(resource) {
    const removed = [];
    const collect = (node) => {
      if (node.isContainer) for (const child of node.children.values()) collect(child);
      removed.push(node);
    };
    collect(resource);
    resource.parent.children.delete(resource.name);
    resource.parent.modified = new Date();
    return removed;
  }
}
