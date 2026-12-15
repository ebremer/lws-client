// SPDX-License-Identifier: MIT
import { LwsType, Rel } from "../constants.js";
import { ProtocolError } from "../errors.js";
import { parseDateTime, resolveUrl } from "../util/http.js";
import { hasType, isAbsoluteIri, isObject, toStringList } from "../util/types.js";
import type { ResourceMetadata } from "./resource.js";

/** A representation of a data resource, as a container listing describes it (lws10-core, #277). */
export class Representation {
  /** Media type. */
  readonly format: string;
  /** Size in bytes, when given as a non-negative integer. */
  readonly size: number | undefined;
  /** The raw JSON object (the item itself for a member of the earlier drafts). */
  readonly raw: Readonly<Record<string, unknown>>;

  constructor(format: string, size?: number, raw: Record<string, unknown> = {}) {
    this.format = format;
    this.size = size;
    this.raw = raw;
  }
}

/** A `size` member: a non-negative integer, else absent. */
const sizeOf = (value: unknown): number | undefined =>
  typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : undefined;

/**
 * The representations of a listed item: its `representations` (a single object counts as a list
 * of one; an entry that is not an object or has no string `format` is skipped), else one of the
 * item's own `format` (the drafts before 23 November 2026), else none.
 */
function parseRepresentations(raw: Record<string, unknown>): Representation[] {
  const reps = raw["representations"];
  if (reps !== undefined && reps !== null) {
    return (Array.isArray(reps) ? reps : [reps])
      .filter(isObject)
      .filter((r) => typeof r["format"] === "string")
      .map((r) => new Representation(r["format"] as string, sizeOf(r["size"]), r));
  }
  return typeof raw["format"] === "string" ? [new Representation(raw["format"], sizeOf(raw["size"]), raw)] : [];
}

/** A member of a container listing (or of a search result page). */
export class ContainedResource {
  /** Absolute resource URL. */
  readonly id: string;
  /** Types as received (`DataResource`, `Container`, user-defined type IRIs…). */
  readonly types: string[];
  /** The representations the listing describes, in order (none for a container). */
  readonly representations: readonly Representation[];
  /** Media type of the first representation (present for data resources). */
  readonly format: string | undefined;
  /** Size in bytes of the first representation. */
  readonly size: number | undefined;
  /** Last modification time, when present and parseable. */
  readonly modified: Date | undefined;
  /** Last modification time exactly as received. */
  readonly modifiedRaw: string | undefined;
  /**
   * Exposed metadata (lws10-core, #323): the members whose names are absolute
   * IRIs, in order, each with its JSON-LD value as received.
   */
  readonly properties: ReadonlyMap<string, unknown>;
  /** The raw JSON object. */
  readonly raw: Readonly<Record<string, unknown>>;

  constructor(raw: Record<string, unknown>, base: string) {
    if (typeof raw["id"] !== "string") throw new ProtocolError("contained resource without an id");
    this.raw = raw;
    this.id = resolveUrl(raw["id"], base);
    this.types = toStringList(raw["type"]);
    this.representations = parseRepresentations(raw);
    this.format = this.representations[0]?.format;
    this.size = this.representations[0]?.size;
    this.modifiedRaw = typeof raw["modified"] === "string" ? raw["modified"] : undefined;
    this.modified = parseDateTime(raw["modified"]);
    this.properties = new Map(Object.entries(raw).filter(([name]) => isAbsoluteIri(name)));
  }

  /** The value of the member named `iri` (an exposed property), as received. */
  property(iri: string): unknown {
    return Object.prototype.hasOwnProperty.call(this.raw, iri) ? this.raw[iri] : undefined;
  }

  isContainer(): boolean {
    return hasType(this.types, LwsType.CONTAINER);
  }
  isDataResource(): boolean {
    return hasType(this.types, LwsType.DATA_RESOURCE);
  }
  hasType(type: string): boolean {
    return hasType(this.types, type);
  }
}

/** Pagination links of a page (absolute URLs). */
export interface PageLinks {
  readonly first: string | undefined;
  readonly next: string | undefined;
  readonly prev: string | undefined;
  readonly last: string | undefined;
}

/** One page of a container listing (JSON-LD in the LWS profile; `application/lws+json` of the earlier drafts). */
export class ContainerPage implements PageLinks {
  /** Absolute container URL (the page URL when the body has no `id`). */
  readonly id: string;
  /** Types as received (`Container`, or `ContainerPage` for search results). */
  readonly types: string[];
  /** Total number of members visible to the client (may be approximate). */
  readonly totalItems: number | undefined;
  /** Members on this page. */
  readonly items: readonly ContainedResource[];
  readonly first: string | undefined;
  readonly next: string | undefined;
  readonly prev: string | undefined;
  readonly last: string | undefined;
  /** Response metadata (ETag, links…). */
  readonly metadata: ResourceMetadata;
  /** The raw JSON document. */
  readonly raw: Readonly<Record<string, unknown>>;

  constructor(json: unknown, metadata: ResourceMetadata) {
    if (!isObject(json)) throw new ProtocolError("container representation is not a JSON object");
    const base = metadata.url;
    this.raw = json;
    this.metadata = metadata;
    this.id = typeof json["id"] === "string" ? resolveUrl(json["id"], base) : base;
    this.types = toStringList(json["type"]);
    this.totalItems = typeof json["totalItems"] === "number" ? json["totalItems"] : undefined;
    const items = json["items"] ?? [];
    if (!Array.isArray(items)) throw new ProtocolError("container 'items' is not an array");
    this.items = items.filter(isObject).map((i) => new ContainedResource(i, base));
    this.first = metadata.link(Rel.FIRST)?.href;
    this.next = metadata.link(Rel.NEXT)?.href;
    this.prev = metadata.link(Rel.PREV)?.href;
    this.last = metadata.link(Rel.LAST)?.href;
  }

  /** True when the body or the `rel="type"` links identify a Container. */
  isContainer(): boolean {
    return hasType(this.types, LwsType.CONTAINER) || this.metadata.isContainer();
  }

  /** The container's ETag. */
  get etag(): string | undefined {
    return this.metadata.etag;
  }

  /** The container's linkset URL. */
  get linkset(): string | undefined {
    return this.metadata.linkset;
  }

  /** The parent container URL. */
  get parent(): string | undefined {
    return this.metadata.parent;
  }

  /** The storage URL. */
  get storage(): string | undefined {
    return this.metadata.storage;
  }
}

/** A Type Search result page (same shape as a container page, type `ContainerPage`). */
export type SearchPage = ContainerPage;
