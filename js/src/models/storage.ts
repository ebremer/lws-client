// SPDX-License-Identifier: MIT
// Storage description resource (a Controlled Identifier document specialisation).
import { CapabilityType, MediaType, ServiceType, SUBSCRIPTION_WEBHOOK } from "../constants.js";
import { ProtocolError } from "../errors.js";
import { resolveUrl } from "../util/http.js";
import { hasType, isObject, toStringList } from "../util/types.js";

/** The `Accept` of a storage description request: `application/cid` first, `application/lws+cid` of the earlier drafts after it. */
export const STORAGE_DESCRIPTION_ACCEPT = `${MediaType.CID}, application/lws+cid;q=0.9, ${MediaType.LD_JSON};q=0.8, ${MediaType.JSON};q=0.7`;

/** A service entry of a storage description. */
export class Service {
  /** Optional service id (absolute). */
  readonly id: string | undefined;
  /** Service types as received. */
  readonly types: string[];
  /** Absolute service endpoint URL. */
  readonly serviceEndpoint: string;
  /** The raw JSON object (extra properties such as `subscriptionType`, `conformsTo`). */
  readonly raw: Readonly<Record<string, unknown>>;

  constructor(raw: Record<string, unknown>, base: string) {
    this.raw = raw;
    this.types = toStringList(raw["type"]);
    this.id = typeof raw["id"] === "string" ? resolveUrl(raw["id"], base) : undefined;
    const endpoint = raw["serviceEndpoint"];
    if (typeof endpoint !== "string") throw new ProtocolError("service entry without a serviceEndpoint URI");
    this.serviceEndpoint = resolveUrl(endpoint, base);
  }

  /** True when the service has the given type (LWS term aware). */
  hasType(type: string): boolean {
    return hasType(this.types, type);
  }

  /** An extra property of the service object. */
  property(name: string): unknown {
    return this.raw[name];
  }

  /** `subscriptionType` values of a NotificationService. */
  get subscriptionTypes(): string[] {
    return toStringList(this.raw["subscriptionType"]);
  }

  /**
   * The URIs of the specifications the service implements (lws10-core "Specification Versions"), as received;
   * empty when it names none, as in the drafts before 18 December 2026. Ignore the ones you do not recognise.
   */
  get conformsTo(): string[] {
    return toStringList(this.raw["conformsTo"]);
  }

  /** True when a NotificationService supports webhook subscriptions. */
  supportsWebhooks(): boolean {
    return this.subscriptionTypes.some((t) => hasType([t], SUBSCRIPTION_WEBHOOK));
  }
}

/** A capability entry of a storage description. */
export class Capability {
  readonly id: string | undefined;
  readonly types: string[];
  /**
   * The URIs of the specifications the capability implements (lws10-core "Specification Versions"), as received;
   * empty when it names none. A capability lws10-core defines ({@link MoveCapability},
   * {@link ExposedMetadataCapability}) then has the `StorageRoot` service's.
   */
  readonly conformsTo: string[];
  readonly raw: Readonly<Record<string, unknown>>;

  /** @param inherited the `conformsTo` of a capability that has none of its own */
  constructor(raw: Record<string, unknown>, base: string, inherited: readonly string[] = []) {
    this.raw = raw;
    this.types = toStringList(raw["type"]);
    this.id = typeof raw["id"] === "string" ? resolveUrl(raw["id"], base) : undefined;
    const own = raw["conformsTo"];
    this.conformsTo = own === undefined || own === null ? [...inherited] : toStringList(own);
  }

  hasType(type: string): boolean {
    return hasType(this.types, type);
  }

  property(name: string): unknown {
    return this.raw[name];
  }
}

/**
 * The `MoveResource` capability (lws10-core "Storage Description Capabilities"):
 * the storage lets clients move resources between containers by changing
 * their `up` link.
 */
export class MoveCapability extends Capability {
  /** The resource types that can be moved; `["DataResource"]` when the capability does not say. */
  readonly appliesTo: string[];
  /** Whether a moved resource keeps its URL; `undefined` (do not assume it does) when the capability does not say. */
  readonly preservesIdentifier: boolean | undefined;

  constructor(raw: Record<string, unknown>, base: string, inherited: readonly string[] = []) {
    super(raw, base, inherited);
    const appliesTo = raw["appliesTo"];
    this.appliesTo = appliesTo === undefined || appliesTo === null ? ["DataResource"] : toStringList(appliesTo);
    const preserves = raw["preservesIdentifier"];
    this.preservesIdentifier = typeof preserves === "boolean" ? preserves : undefined;
  }

  /** True when data resources can be moved. */
  movesDataResources(): boolean {
    return hasType(this.appliesTo, "DataResource");
  }

  /** True when containers (with everything in them) can be moved. */
  movesContainers(): boolean {
    return hasType(this.appliesTo, "Container");
  }
}

/** An IRI of an `ExposedMetadata` capability's `properties`: a string, or a node object's string `@id` or `id`. */
function iriOf(value: unknown): string | undefined {
  if (typeof value === "string") return value;
  if (!isObject(value)) return undefined;
  const id = value["@id"] ?? value["id"];
  return typeof id === "string" ? id : undefined;
}

/**
 * The `ExposedMetadata` capability (lws10-core "Storage Capabilities", #323):
 * the storage's container listings carry, for each member, the values of these
 * properties in the member's description resource.
 */
export class ExposedMetadataCapability extends Capability {
  /** The exposed properties' IRIs, as received (empty when the capability lists none). */
  readonly properties: string[];

  constructor(raw: Record<string, unknown>, base: string, inherited: readonly string[] = []) {
    super(raw, base, inherited);
    const props = raw["properties"];
    this.properties = (Array.isArray(props) ? props : props === undefined || props === null ? [] : [props])
      .map(iriOf)
      .filter((iri): iri is string => iri !== undefined);
  }

  /** True when listings may carry the property `iri` (compared exactly). */
  exposes(iri: string): boolean {
    return this.properties.includes(iri);
  }
}

/** A verification method (public key) of a controlled identifier document. */
export interface VerificationMethod {
  /** The id as written (may be absolute, `#fragment` or a bare fragment). */
  readonly id: string;
  readonly type: string | undefined;
  readonly controller: string | undefined;
  readonly publicKeyJwk: JsonWebKey | undefined;
  readonly raw: Readonly<Record<string, unknown>>;
}

function toVerificationMethod(raw: Record<string, unknown>): VerificationMethod {
  return {
    id: typeof raw["id"] === "string" ? raw["id"] : "",
    type: typeof raw["type"] === "string" ? raw["type"] : undefined,
    controller: typeof raw["controller"] === "string" ? raw["controller"] : undefined,
    publicKeyJwk: isObject(raw["publicKeyJwk"]) ? (raw["publicKeyJwk"] as JsonWebKey) : undefined,
    raw,
  };
}

const asObjects = (value: unknown): Record<string, unknown>[] =>
  (Array.isArray(value) ? value : value === undefined ? [] : [value]).filter(isObject);

/** A parsed storage description resource (`application/cid`; `application/lws+cid` before 23 November 2026). */
export class StorageDescription {
  /** Canonical storage URI. */
  readonly id: string;
  /** Types as received (must include `Storage`). */
  readonly types: string[];
  /** Verification methods (keys), e.g. webhook signing keys. */
  readonly verificationMethods: readonly VerificationMethod[];
  /** `authentication` verification relationship entries (references or embedded methods). */
  readonly authentication: readonly (string | VerificationMethod)[];
  /** The raw JSON document. */
  readonly raw: Readonly<Record<string, unknown>>;
  readonly #services: Service[];
  readonly #capabilities: Capability[];

  /**
   * @param json the parsed document
   * @param url the URL it was retrieved from (base for relative references)
   */
  constructor(json: unknown, url?: string) {
    if (!isObject(json)) throw new ProtocolError("storage description is not a JSON object");
    this.raw = json;
    const base = typeof json["id"] === "string" ? resolveUrl(json["id"], url) : url;
    if (!base) throw new ProtocolError("storage description has no id");
    this.id = base;
    this.types = toStringList(json["type"]);
    if (!hasType(this.types, "Storage")) {
      throw new ProtocolError(`storage description type must include "Storage" (got ${JSON.stringify(json["type"])})`);
    }
    // A controlled identifier document may hold services whose endpoint is a map or a set (CID 1.0): not services
    // a client of LWS can use, and no reason to refuse the description.
    this.#services = asObjects(json["service"])
      .filter((s) => typeof s["serviceEndpoint"] === "string")
      .map((s) => new Service(s, base));
    // The version of lws10-core its own capabilities follow when they name none (lws10-core "Specification Versions").
    const core = this.service(ServiceType.STORAGE_ROOT)?.conformsTo ?? [];
    this.#capabilities = asObjects(json["capability"]).map((c) => {
      const types = toStringList(c["type"]);
      if (hasType(types, CapabilityType.MOVE_RESOURCE)) return new MoveCapability(c, base, core);
      if (hasType(types, CapabilityType.EXPOSED_METADATA)) return new ExposedMetadataCapability(c, base, core);
      return new Capability(c, base);
    });
    this.verificationMethods = asObjects(json["verificationMethod"]).map(toVerificationMethod);
    this.authentication = (Array.isArray(json["authentication"]) ? json["authentication"] : [])
      .map((a: unknown) => (typeof a === "string" ? a : isObject(a) ? toVerificationMethod(a) : undefined))
      .filter((a): a is string | VerificationMethod => a !== undefined);
  }

  /** All services, or the services of a given type. */
  services(type?: string): Service[] {
    return type === undefined ? [...this.#services] : this.#services.filter((s) => s.hasType(type));
  }

  /** The first service of a type. */
  service(type: string): Service | undefined {
    return this.#services.find((s) => s.hasType(type));
  }

  /** All capabilities, or those of a given type. */
  capabilities(type?: string): Capability[] {
    return type === undefined ? [...this.#capabilities] : this.#capabilities.filter((c) => c.hasType(type));
  }

  /** The first capability of a type. */
  capability(type: string): Capability | undefined {
    return this.#capabilities.find((c) => c.hasType(type));
  }

  /**
   * The storage's `MoveResource` capability, or `undefined` when it describes
   * none: then the `up` link is not modifiable, and resources cannot be moved.
   */
  moveCapability(): MoveCapability | undefined {
    return this.#capabilities.find((c): c is MoveCapability => c instanceof MoveCapability);
  }

  /**
   * The storage's `ExposedMetadata` capability, or `undefined` when it
   * describes none: then its listings carry no properties from description
   * resources.
   */
  exposedMetadataCapability(): ExposedMetadataCapability | undefined {
    return this.#capabilities.find((c): c is ExposedMetadataCapability => c instanceof ExposedMetadataCapability);
  }

  /** The storage root container URL. Throws {@link ProtocolError} when missing. */
  storageRoot(): string {
    const root = this.service(ServiceType.STORAGE_ROOT);
    if (!root) throw new ProtocolError("storage description has no StorageRoot service");
    return root.serviceEndpoint;
  }

  notificationService(): Service | undefined {
    return this.service(ServiceType.NOTIFICATION);
  }
  accessRequestService(): Service | undefined {
    return this.service(ServiceType.ACCESS_REQUEST);
  }
  accessGrantService(): Service | undefined {
    return this.service(ServiceType.ACCESS_GRANT);
  }
  typeIndexService(): Service | undefined {
    return this.service(ServiceType.TYPE_INDEX);
  }
  typeSearchService(): Service | undefined {
    return this.service(ServiceType.TYPE_SEARCH);
  }

  /**
   * Find a verification method by absolute id, `#fragment` or bare fragment;
   * relative ids are resolved against the storage id.
   */
  verificationMethod(idOrFragment: string): VerificationMethod | undefined {
    const target = this.#resolveKeyRef(idOrFragment);
    return this.verificationMethods.find((vm) => this.#resolveKeyRef(vm.id) === target);
  }

  /** True when the key `idOrFragment` is referenced from `authentication`. */
  isAuthenticationKey(idOrFragment: string): boolean {
    const target = this.#resolveKeyRef(idOrFragment);
    return this.authentication.some((a) => this.#resolveKeyRef(typeof a === "string" ? a : a.id) === target);
  }

  #resolveKeyRef(ref: string): string {
    if (!ref.includes(":") && !ref.startsWith("#") && !ref.startsWith("/")) ref = "#" + ref;
    return resolveUrl(ref, this.id);
  }
}
