// SPDX-License-Identifier: MIT
// Access requests and access grants (lws10-access), whose policies follow the LWS ODRL Access Profile
// (lws10-odrl-profile, an ODRL profile since 15 December 2026).
import { AccessType, LWS_CONTEXT, ODRL_CONTEXT, ODRL_PROFILE, Operand, Operator, XSD_DATE_TIME } from "../constants.js";
import { ProtocolError } from "../errors.js";
import { formatDateTime } from "../util/http.js";
import { hasType, isObject, toStringList } from "../util/types.js";

/**
 * A constraint (ODRL constraint model), or a refinement of an asset collection, which has the same shape.
 * A `rightOperand` that is a URI is a node object `{ id }`, a plain string an `xsd:string`, and other values
 * value objects `{ "@value", type }`; it is kept as received.
 */
export interface Constraint {
  leftOperand: string;
  operator: string;
  rightOperand: unknown;
}

const node = (uri: string): { id: string } => ({ id: uri });
const dateTime = (value: Date | string): { "@value": string; type: string } => ({ "@value": formatDateTime(value), type: XSD_DATE_TIME });

/** Factories for the constraints and refinements of the LWS ODRL Access Profile. */
export const Constraints = {
  /** The intended use of the access (`purpose eq`). */
  purpose: (uri: string): Constraint => ({ leftOperand: Operand.PURPOSE, operator: Operator.EQ, rightOperand: node(uri) }),
  purposeAnyOf: (uris: string[]): Constraint => ({ leftOperand: Operand.PURPOSE, operator: Operator.IS_ANY_OF, rightOperand: uris.map(node) }),
  /** The client application, by the client identifier in the agent's credential (`client eq`). */
  client: (id: string): Constraint => ({ leftOperand: Operand.CLIENT, operator: Operator.EQ, rightOperand: id }),
  /** A refinement: the media type of a member of an asset collection. */
  format: (mediaType: string): Constraint => ({ leftOperand: Operand.FORMAT, operator: Operator.EQ, rightOperand: mediaType }),
  formatAnyOf: (mediaTypes: string[]): Constraint => ({ leftOperand: Operand.FORMAT, operator: Operator.IS_ANY_OF, rightOperand: [...mediaTypes] }),
  /** A refinement: a type of a member of an asset collection (its `rel="type"` links). */
  type: (uri: string): Constraint => ({ leftOperand: Operand.TYPE, operator: Operator.EQ, rightOperand: node(uri) }),
  typeAnyOf: (uris: string[]): Constraint => ({ leftOperand: Operand.TYPE, operator: Operator.IS_ANY_OF, rightOperand: uris.map(node) }),
  /** Access starts at `dateTime` (`dateTime gteq`). */
  notBefore: (value: Date | string): Constraint => ({ leftOperand: Operand.DATE_TIME, operator: Operator.GTEQ, rightOperand: dateTime(value) }),
  /** Access ends at `dateTime` (`dateTime lteq`). */
  notAfter: (value: Date | string): Constraint => ({ leftOperand: Operand.DATE_TIME, operator: Operator.LTEQ, rightOperand: dateTime(value) }),
} as const;

/**
 * What a permission applies to: one Storage Resource (`resource`; a container as a single resource does not
 * cover its members), or the asset collection of a container (`source`): the container and everything in it
 * that satisfies every refinement.
 */
export interface AccessTarget {
  resource?: string;
  source?: string;
  refinements?: Constraint[];
}

/** Factories and helpers for {@link AccessTarget}. */
export const AccessTarget = {
  /** A single Storage Resource. */
  resource: (uri: string): AccessTarget => ({ resource: uri }),
  /** The asset collection of a container, narrowed by refinements. */
  collection: (container: string, ...refinements: Constraint[]): AccessTarget => ({ source: container, refinements }),
  /** True for an asset collection. */
  isCollection: (target: AccessTarget): boolean => target.source !== undefined,
} as const;

/** An ODRL permission: what may be done (`actions`), by whom (`assignee`), to what (`targets`). */
export interface Permission {
  /** Actions: `read`, `modify`, `create`, `delete`. */
  actions: string[];
  /** The agent requesting or receiving access (or `PUBLIC_AGENT`). */
  assignee: string;
  /** The party granting access (REQUIRED in a grant). */
  assigner?: string;
  /** One or more targets. */
  targets: AccessTarget[];
  constraints?: Constraint[];
}

/** One access policy: an ODRL `Request` (in a request) or `Agreement` (in a grant). */
export interface AccessPolicy {
  /** Policy types; `Request` or `Agreement` when built without. */
  types?: string[];
  /** The policy's identifier. */
  uid?: string;
  /** The ODRL profile; {@link ODRL_PROFILE} when built without. */
  profile?: string;
  permissions: Permission[];
}

/** Fields shared by access requests and grants. */
export interface AccessDocumentInit {
  /** The document's URL, when it has one (as read from a service). */
  id?: string;
  /** The storage the access is scoped to. */
  storage: string;
  /** Inbox for notifications about this request/grant. */
  inbox?: string;
  /** One or more access policies. */
  access: AccessPolicy[];
  /** Extra types besides `AccessRequest` / `AccessGrant`. */
  types?: string[];
  /** Extra JSON members (extension terms). */
  extra?: Record<string, unknown>;
}

const isAssetCollection = (types: string[]): boolean =>
  types.some((t) => t === AccessType.ASSET_COLLECTION || t === `http://www.w3.org/ns/odrl/2/${AccessType.ASSET_COLLECTION}` || t === `odrl:${AccessType.ASSET_COLLECTION}`);

function constraintsFromJson(value: unknown): Constraint[] {
  return (Array.isArray(value) ? value : []).filter(isObject).map((c) => ({
    leftOperand: String(c["leftOperand"] ?? ""),
    operator: String(c["operator"] ?? ""),
    rightOperand: c["rightOperand"],
  }));
}

const constraintsToJson = (list: Constraint[]): Record<string, unknown>[] =>
  list.map((c) => ({ leftOperand: c.leftOperand, operator: c.operator, rightOperand: c.rightOperand }));

function targetToJson(t: AccessTarget): unknown {
  if (t.source !== undefined) {
    const out: Record<string, unknown> = { type: AccessType.ASSET_COLLECTION, source: t.source };
    if (t.refinements && t.refinements.length) out["refinement"] = constraintsToJson(t.refinements);
    return out;
  }
  if (!t.resource) throw new TypeError("an access target needs a resource or a source container");
  return t.resource;
}

function permissionToJson(p: Permission, kind: string): Record<string, unknown> {
  if (!p.actions.length) throw new TypeError("a permission needs at least one action");
  if (!p.assignee) throw new TypeError("a permission needs an assignee");
  if (kind === AccessType.GRANT && !p.assigner) throw new TypeError("a permission of an access grant needs an assigner");
  if (!p.targets.length) throw new TypeError("a permission needs at least one target");
  const out: Record<string, unknown> = { action: [...p.actions] };
  if (p.assigner) out["assigner"] = p.assigner;
  out["assignee"] = p.assignee;
  const targets = p.targets.map(targetToJson);
  out["target"] = targets.length === 1 ? targets[0] : targets;
  if (p.constraints && p.constraints.length) out["constraint"] = constraintsToJson(p.constraints);
  return out;
}

function policyToJson(p: AccessPolicy, kind: string): Record<string, unknown> {
  if (!p.permissions.length) throw new TypeError("an access policy needs at least one permission");
  // A policy read in the earlier shape is written in the new one: its AccessPolicy type gives way to the ODRL type.
  const policyType = kind === AccessType.GRANT ? AccessType.AGREEMENT : AccessType.ODRL_REQUEST;
  const types = (p.types ?? []).filter((t) => !hasType([t], AccessType.POLICY));
  if (!types.includes(policyType)) types.unshift(policyType);
  const out: Record<string, unknown> = { type: types };
  if (p.uid) out["uid"] = p.uid;
  out["profile"] = p.profile ?? ODRL_PROFILE;
  out["permission"] = p.permissions.map((x) => permissionToJson(x, kind));
  return out;
}

function targetsFromJson(value: unknown): AccessTarget[] {
  const list = Array.isArray(value) ? value : value === undefined || value === null ? [] : [value];
  const out: AccessTarget[] = [];
  for (const t of list) {
    if (typeof t === "string") out.push({ resource: t });
    else if (isObject(t) && typeof t["source"] === "string" && isAssetCollection(toStringList(t["type"]))) {
      out.push({ source: t["source"], refinements: constraintsFromJson(t["refinement"]) });
    }
  }
  return out;
}

function permissionFromJson(raw: Record<string, unknown>): Permission {
  const permission: Permission = {
    actions: toStringList(raw["action"]),
    assignee: typeof raw["assignee"] === "string" ? raw["assignee"] : "",
    targets: targetsFromJson(raw["target"]),
    constraints: constraintsFromJson(raw["constraint"]),
  };
  if (typeof raw["assigner"] === "string") permission.assigner = raw["assigner"];
  return permission;
}

function policyFromJson(raw: Record<string, unknown>): AccessPolicy {
  const policy: AccessPolicy = { types: toStringList(raw["type"]), permissions: [] };
  if (Array.isArray(raw["permission"])) {
    if (typeof raw["uid"] === "string") policy.uid = raw["uid"];
    if (typeof raw["profile"] === "string") policy.profile = raw["profile"];
    policy.permissions = raw["permission"].filter(isObject).map(permissionFromJson);
  } else {
    // The drafts before 15 December 2026: one policy with its own action, assignee, target and constraint; the
    // target's values are read as single resources.
    const target = raw["target"];
    policy.permissions = [
      {
        actions: toStringList(raw["action"]),
        assignee: typeof raw["assignee"] === "string" ? raw["assignee"] : "",
        targets: isObject(target) ? toStringList(target["value"]).map((uri) => ({ resource: uri })) : [],
        constraints: constraintsFromJson(raw["constraint"]),
      },
    ];
  }
  return policy;
}

abstract class AccessDocument {
  readonly #kind: string;
  /** The document's URL, when it has one. */
  readonly id: string | undefined;
  readonly types: string[];
  readonly storage: string;
  readonly inbox: string | undefined;
  readonly access: readonly AccessPolicy[];
  /** Raw JSON (for parsed documents) or extension members. */
  readonly raw: Readonly<Record<string, unknown>>;

  protected constructor(kind: string, init: AccessDocumentInit, raw?: Record<string, unknown>) {
    if (!init.storage) throw new TypeError(`${kind} needs a storage`);
    if (!init.access.length) throw new TypeError(`${kind} needs at least one access policy`);
    const types = init.types ? [...init.types] : [];
    if (!hasType(types, kind)) types.unshift(kind);
    this.#kind = kind;
    this.id = init.id;
    this.types = types;
    this.storage = init.storage;
    this.inbox = init.inbox;
    this.access = init.access;
    this.raw = raw ?? { ...(init.extra ?? {}) };
  }

  /** The JSON-LD representation, in the LWS profile with the ODRL profile's context. */
  toJSON(): Record<string, unknown> {
    const extra = Object.fromEntries(
      Object.entries(this.raw).filter(([k]) => !["@context", "id", "type", "storage", "inbox", "access"].includes(k)),
    );
    const out: Record<string, unknown> = { "@context": [LWS_CONTEXT, ODRL_CONTEXT] };
    if (this.id !== undefined) out["id"] = this.id;
    out["type"] = [...this.types];
    if (this.inbox !== undefined) out["inbox"] = this.inbox;
    out["storage"] = this.storage;
    out["access"] = this.access.map((p) => policyToJson(p, this.#kind));
    return { ...out, ...extra };
  }
}

function parseInit(kind: string, json: unknown): { init: AccessDocumentInit; raw: Record<string, unknown> } {
  if (!isObject(json)) throw new ProtocolError(`${kind} is not a JSON object`);
  const types = toStringList(json["type"]);
  if (!hasType(types, kind)) throw new ProtocolError(`document type must include "${kind}"`);
  if (typeof json["storage"] !== "string") throw new ProtocolError(`${kind} without a storage`);
  const access = Array.isArray(json["access"]) ? json["access"].filter(isObject).map(policyFromJson) : [];
  if (!access.length) throw new ProtocolError(`${kind} without access policies`);
  const init: AccessDocumentInit = { storage: json["storage"], access, types };
  if (typeof json["id"] === "string") init.id = json["id"];
  if (typeof json["inbox"] === "string") init.inbox = json["inbox"];
  return { init, raw: json };
}

/** A request by an agent for access to resources. */
export class AccessRequest extends AccessDocument {
  constructor(init: AccessDocumentInit, raw?: Record<string, unknown>) {
    super(AccessType.REQUEST, init, raw);
  }
  /** Parse an access request document. */
  static parse(json: unknown): AccessRequest {
    const { init, raw } = parseInit(AccessType.REQUEST, json);
    return new AccessRequest(init, raw);
  }
}

/** A storage controller's record of granted access. */
export class AccessGrant extends AccessDocument {
  constructor(init: AccessDocumentInit, raw?: Record<string, unknown>) {
    super(AccessType.GRANT, init, raw);
  }
  /** Parse an access grant document. */
  static parse(json: unknown): AccessGrant {
    const { init, raw } = parseInit(AccessType.GRANT, json);
    return new AccessGrant(init, raw);
  }
}
