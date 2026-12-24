#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Checks a touchstone-driver/1 adapter (driver/PROTOCOL.md) against the mock LWS server: starts the mock
// server on a free port, starts the adapter with LWS_DRIVER_INSECURE_HTTP=1 (the mock server is plain http),
// runs every operation through the protocol and checks its result.
//
//   node driver/adapters/check.mjs [--verbose] -- <adapter command line>
//
// An operation the adapter does not list must answer unsupported, and the checks that need it are skipped.
// Exit status 0 when every check passes, 1 when one fails, 2 on a usage error.

import { spawn } from "node:child_process";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { startServer } from "../../testing/mock-server/lib/server.mjs";

const argv = process.argv.slice(2);
const dashdash = argv.indexOf("--");
if (dashdash < 0 || dashdash === argv.length - 1) {
  console.error(`Usage: node ${fileURLToPath(import.meta.url)} [--verbose] -- <adapter command line>`);
  process.exit(2);
}
const verbose = argv.slice(0, dashdash).includes("--verbose");
const [command, ...commandArgs] = argv.slice(dashdash + 1);

const PROTOCOL = "touchstone-driver/1";
const SCHEMA = JSON.parse(readFileSync(new URL("../protocol.schema.json", import.meta.url), "utf8"));
const LWS = "https://www.w3.org/ns/lws#";
const PERSON = "https://schema.org/Person";
const FOAF_PERSON = "http://xmlns.com/foaf/0.1/Person";
const NOTE = "https://schema.org/NoteDigitalDocument";
const SHAPE = "https://example.org/shapes/note";
// A user-defined relation for a shape: lws10-core (#323) makes describedby a read-only link to the description resource.
const SHAPE_REL = "http://www.w3.org/ns/ldp#constrainedBy";
// Every operation of PROTOCOL.md section 5. A hello listing any other name is a defect here: this script checks
// lws-client's adapters against this version, so it is stricter than the driver, which ignores unknown names.
const OPERATIONS = [
  "configure", "discover_storage", "head", "read", "list_container", "create", "create_container", "update",
  "patch", "delete", "read_linkset", "update_linkset", "patch_linkset", "move", "request_access",
  "get_access_request", "list_access_requests", "cancel_access_request", "grant_access", "get_access_grant",
  "list_access_grants", "revoke_access_grant", "subscribe", "list_subscriptions", "get_subscription",
  "unsubscribe", "verify_notification", "list_types", "search", "shutdown",
];
// Implemented by every adapter, listed or not (PROTOCOL.md section 3).
const ALWAYS = new Set(["configure", "shutdown"]);
// lws-driver/1's operations that touchstone-driver/1 removed (PROTOCOL.md section 7): unknown now, so unsupported.
const REMOVED = [
  "get_storage_description", "linkset_url", "read_container", "read_type_index", "search_types", "search_all",
  "accepted_query_formats",
];
const AUTH_KINDS = ["none", "bearer", "cid", "openid", "saml"];
const ERROR_KINDS = ["http", "authentication", "protocol", "verification", "transport", "invalidArguments", "unsupported", "internal"];

// ---------------------------------------------------------------------------------------------
// Reporting

let failures = 0;
let passes = 0;
let skips = 0;

class CheckFailure extends Error {}
class Skip extends Error {}

function expect(condition, message) {
  if (!condition) throw new CheckFailure(message);
}

/** Skips a check whose input an earlier check did not produce (it failed or was skipped, and said so). */
function need(value, what) {
  if (value === undefined || value === null) throw new Skip(`no ${what}: an earlier check did not produce it`);
}

const hasType = (types, term) =>
  Array.isArray(types) && types.some((t) => t === term || t === `lws:${term}` || t === `${LWS}${term}`);

async function check(name, fn) {
  try {
    await fn();
    passes++;
    console.log(`ok    ${name}`);
  } catch (e) {
    if (e instanceof Skip) {
      skips++;
      console.log(`skip  ${name} (${e.message})`);
    } else {
      failures++;
      console.log(`FAIL  ${name}: ${e instanceof CheckFailure ? e.message : e.stack}`);
    }
  }
}

// ---------------------------------------------------------------------------------------------
// Message shapes (PROTOCOL.md sections 3 and 4, protocol.schema.json). An optional member may be absent or null.

const absent = (v) => v === undefined || v === null;
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isString = (v) => typeof v === "string";
const isBoolean = (v) => typeof v === "boolean";
const isStrings = (v) => Array.isArray(v) && v.every(isString);
const isUrl = (v) => isString(v) && /^[A-Za-z][A-Za-z0-9+.-]*:[^\s]*$/.test(v);
const isCount = (v) => Number.isInteger(v) && v >= 0;
const isStatus = (v, low = 100, high = 599) => Number.isInteger(v) && v >= low && v <= high;
const isBase64 = (v) => isString(v) && /^[A-Za-z0-9+/]*={0,2}$/.test(v);
const isLink = (l) => isObject(l) && isUrl(l.href) && isString(l.rel) && (absent(l.params) || (isObject(l.params) && Object.values(l.params).every(isString)));
const isResponseBody = (b) => isObject(b) && Object.keys(b).length === 1 && (isString(b.text) || isBase64(b.base64));
const isActivity = (a) => isObject(a) && isStrings(a.types) && isUrl(a.object) && (absent(a.id) || isString(a.id)) && (absent(a.objectTypes) || isStrings(a.objectTypes));
const isItem = (i) => isObject(i) && isUrl(i.id) && (absent(i.types) || isStrings(i.types));
const isService = (s) => isObject(s) && isStrings(s.types) && isUrl(s.serviceEndpoint) && (absent(s.id) || isString(s.id));
const show = (v) => (v === undefined ? "missing" : String(JSON.stringify(v)).slice(0, 300));

/** A required member. */
function must(where, value, name, test, what) {
  expect(test(value?.[name]), `${where}.${name} is ${show(value?.[name])}, not ${what}`);
}

/** An optional member: absent, null, or as `test` says. */
function may(where, value, name, test, what) {
  if (!absent(value?.[name])) must(where, value, name, test, what);
}

function metadataShape(where, m) {
  expect(isObject(m), `${where} is ${show(m)}, not an object`);
  must(where, m, "url", isUrl, "an absolute URL");
  must(where, m, "status", isStatus, "an HTTP status");
  for (const name of ["etag", "lastModified", "contentType"]) may(where, m, name, isString, "a string");
  may(where, m, "contentLength", isCount, "a count");
  may(where, m, "links", (v) => Array.isArray(v) && v.every(isLink), "a list of links");
  for (const name of ["types", "allow", "acceptPatch"]) may(where, m, name, isStrings, "a list of strings");
}

function optionalMetadata(where, r) {
  if (!absent(r.metadata)) metadataShape(`${where}.metadata`, r.metadata);
}

function itemsShape(where, r) {
  must(where, r, "items", (v) => Array.isArray(v) && v.every(isItem), "a list of items, each with an absolute id");
  must(where, r, "truncated", isBoolean, "a boolean");
}

function createdShape(where, r) {
  must(where, r, "location", isUrl, "an absolute URL");
  optionalMetadata(where, r);
}

function updateShape(where, r) {
  must(where, r, "status", (v) => isStatus(v, 200, 299), "a 2xx status");
  may(where, r, "etag", isString, "a string");
  optionalMetadata(where, r);
}

function storageShape(where, r) {
  must(where, r, "id", isUrl, "an absolute URL");
  may(where, r, "storageRoot", isUrl, "an absolute URL");
  must(where, r, "services", (v) => Array.isArray(v) && v.every(isService), "a list of services, each with types and a serviceEndpoint");
  may(where, r, "raw", isObject, "an object");
}

function subscriptionShape(where, r) {
  must(where, r, "subscription", isUrl, "an absolute URL");
  may(where, r, "raw", isObject, "an object");
}

/** The required members of each operation's result (PROTOCOL.md sections 4.1 and 5). Results are open. */
const RESULT_SHAPES = {
  configure: (w, r) => may(w, r, "agent", isUrl, "an absolute URL"),
  discover_storage: storageShape,
  head: metadataShape,
  read: (w, r) => {
    metadataShape(`${w}.metadata`, r.metadata);
    must(w, r, "notModified", isBoolean, "a boolean");
    may(w, r, "body", isResponseBody, 'a response body, {"text"} or {"base64"}');
  },
  list_container: itemsShape,
  create: createdShape,
  create_container: createdShape,
  update: updateShape,
  patch: updateShape,
  read_linkset: (w, r) => {
    must(w, r, "url", isUrl, "an absolute URL");
    may(w, r, "etag", isString, "a string");
    must(w, r, "linkset", (v) => isObject(v) && Array.isArray(v.linkset), 'a {"linkset": [...]} document');
    must(w, r, "allow", isStrings, "a list of strings");
    must(w, r, "acceptPatch", isStrings, "a list of strings");
  },
  update_linkset: updateShape,
  patch_linkset: updateShape,
  move: (w, r) => {
    must(w, r, "status", (v) => isStatus(v, 200, 299), "a 2xx status");
    must(w, r, "location", isUrl, "an absolute URL");
    optionalMetadata(w, r);
  },
  request_access: (w, r) => must(w, r, "location", isUrl, "an absolute URL"),
  get_access_request: (w, r) => must(w, r, "document", isObject, "an object"),
  list_access_requests: itemsShape,
  grant_access: (w, r) => must(w, r, "location", isUrl, "an absolute URL"),
  get_access_grant: (w, r) => must(w, r, "document", isObject, "an object"),
  list_access_grants: itemsShape,
  subscribe: subscriptionShape,
  list_subscriptions: itemsShape,
  get_subscription: subscriptionShape,
  verify_notification: (w, r) => {
    must(w, r, "storage", isUrl, "an absolute URL");
    must(w, r, "keyid", isString, "a string");
    must(w, r, "activities", (v) => Array.isArray(v) && v.every(isActivity), "a list of activities");
  },
  list_types: (w, r) => {
    must(w, r, "types", Array.isArray, "a list");
    must(w, r, "truncated", isBoolean, "a boolean");
  },
  search: itemsShape,
};

/** A response line: a result, or an error of a kind the protocol defines (section 4.2). */
function checkResponse(m, op) {
  const where = `${op} response`;
  expect(isObject(m), `${where} is not an object`);
  const allowed = m.ok === true ? ["id", "ok", "result"] : ["id", "ok", "error"];
  const extra = Object.keys(m).filter((k) => !allowed.includes(k));
  expect(extra.length === 0, `${where} has members outside the protocol: ${extra.join(", ")}`);
  if (m.ok === true) {
    expect(isObject(m.result), `${where}: result is ${show(m.result)}, not an object`);
    return;
  }
  expect(m.ok === false, `${where}: ok is ${show(m.ok)}`);
  const e = m.error;
  expect(isObject(e), `${where}: error is ${show(e)}, not an object`);
  expect(ERROR_KINDS.includes(e.kind), `${where}: error kind ${show(e.kind)} is not one of ${ERROR_KINDS.join(", ")}`);
  expect(isString(e.message), `${where}: the error has no message`);
  if (e.status !== undefined) expect(isStatus(e.status), `${where}: error status ${show(e.status)} is not an HTTP status`);
  expect(e.kind !== "http" || e.status !== undefined, `${where}: an http error without a status: ${show(e)}`);
  if (e.problem !== undefined) expect(isObject(e.problem), `${where}: problem ${show(e.problem)} is not an object`);
}

// ---------------------------------------------------------------------------------------------
// The adapter

class Adapter {
  constructor(cmd, args) {
    // The mock server is plain http: the adapter allows insecure HTTP only when this variable is 1.
    this.child = spawn(cmd, args, { stdio: ["pipe", "pipe", "pipe"], env: { ...process.env, LWS_DRIVER_INSECURE_HTTP: "1" } });
    // Writing to an adapter that has exited fails; the exit itself is what the checks report.
    this.child.stdin.on("error", () => {});
    this.nextId = 1;
    this.pending = new Map();
    this.lines = createInterface({ input: this.child.stdout });
    this.stderr = [];
    this.child.stderr.on("data", (chunk) => {
      this.stderr.push(chunk.toString());
      if (verbose) process.stderr.write(chunk);
    });
    this.exited = new Promise((resolve) => this.child.on("exit", (code, signal) => resolve({ code, signal })));
    this.child.on("error", (e) => {
      this.helloReject(e);
      for (const { reject } of this.pending.values()) reject(e);
    });
    this.hello = new Promise((resolve, reject) => {
      this.helloResolve = resolve;
      this.helloReject = reject;
    });
    this.lines.on("line", (line) => this.onLine(line));
    this.exited.then(({ code, signal }) => {
      const e = new Error(`adapter exited (code ${code}, signal ${signal}); stderr:\n${this.stderr.join("").slice(-4000)}`);
      this.helloReject(e);
      for (const { reject } of this.pending.values()) reject(e);
      this.pending.clear();
    });
  }

  onLine(line) {
    if (verbose) console.log(`  <- ${line.length > 400 ? `${line.slice(0, 400)}…` : line}`);
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      failures++;
      console.log(`FAIL  stdout carries protocol messages only: ${JSON.stringify(line.slice(0, 200))}`);
      return;
    }
    if (isObject(message) && message.hello !== undefined) {
      this.helloResolve(message);
      return;
    }
    if (message?.id === null && this.nullWaiter) {
      const resolve = this.nullWaiter;
      this.nullWaiter = undefined;
      resolve(message);
      return;
    }
    const waiter = this.pending.get(message?.id);
    if (!waiter) {
      failures++;
      console.log(`FAIL  response to an unknown request id: ${line.slice(0, 200)}`);
      return;
    }
    this.pending.delete(message.id);
    waiter.resolve(message);
  }

  /** Sends a request and resolves with the whole response message, once it is a well-formed response. */
  send(op, args = {}, timeoutMs = 30000) {
    const id = this.nextId++;
    const line = JSON.stringify({ id, op, args });
    if (verbose) console.log(`  -> ${line.length > 400 ? `${line.slice(0, 400)}…` : line}`);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new CheckFailure(`no response to ${op} within ${timeoutMs} ms`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (m) => {
          clearTimeout(timer);
          try {
            checkResponse(m, op);
            resolve(m);
          } catch (e) {
            reject(e);
          }
        },
        reject: (e) => {
          clearTimeout(timer);
          reject(e);
        },
      });
      this.child.stdin.write(`${line}\n`);
    });
  }

  /** Writes a raw line, which the adapter must answer with `"id": null`. */
  sendRaw(line, timeoutMs = 30000) {
    if (verbose) console.log(`  -> ${line}`);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.nullWaiter = undefined;
        reject(new CheckFailure(`no response to ${JSON.stringify(line)} within ${timeoutMs} ms`));
      }, timeoutMs);
      this.nullWaiter = (m) => {
        clearTimeout(timer);
        try {
          checkResponse(m, JSON.stringify(line));
          resolve(m);
        } catch (e) {
          reject(e);
        }
      };
      this.child.stdin.write(`${line}\n`);
    });
  }

  /** Whether the adapter implements `op`: it listed it, or it is configure or shutdown. */
  implements(op) {
    return ALWAYS.has(op) || this.operations.has(op);
  }

  /** Skips the check when the adapter does not list `op`, or when it could not sign in. */
  gate(op) {
    if (!this.implements(op)) throw new Skip(`${op} is not listed`);
    if (this.notSignedIn && !ALWAYS.has(op)) throw new Skip(`not signed in: ${this.notSignedIn}`);
  }

  /** Sends a request the adapter implements, and resolves with the response, a result or an error. */
  async answer(op, args) {
    this.gate(op);
    return this.send(op, args);
  }

  /** Sends a request that must succeed, and resolves with its result, once it has the result's shape. */
  async call(op, args) {
    const m = await this.answer(op, args);
    if (!m.ok) throw new CheckFailure(`${op} failed: ${JSON.stringify(m.error).slice(0, 600)}`);
    RESULT_SHAPES[op]?.(`${op} result`, m.result);
    return m.result;
  }

  /** Sends a request that must fail with `kind`, and `status` when one is given, and resolves with the error. */
  async fails(op, args, kind, status) {
    const expected = status === undefined ? kind : `${kind} ${status}`;
    const m = await this.answer(op, args);
    if (m.ok) throw new CheckFailure(`${op} should fail with ${expected}, but succeeded: ${String(JSON.stringify(m.result)).slice(0, 300)}`);
    expect(m.error.kind === kind && (status === undefined || m.error.status === status),
      `${op} should fail with ${expected}, got ${JSON.stringify(m.error).slice(0, 600)}`);
    return m.error;
  }

  /** Configures the client; a kind of authentication the hello does not list must be unsupported (section 5.1). */
  async configure(args) {
    const kind = args.auth.type;
    if (!this.auth.has(kind)) {
      await this.fails("configure", args, "unsupported");
      throw new Skip(`the hello does not list ${kind} authentication, and configure answers unsupported`);
    }
    return this.call("configure", args);
  }
}

// ---------------------------------------------------------------------------------------------
// A local server: the inbox of the notification checks, and the agent's controlled identifier document

function startLocalServer() {
  const deliveries = [];
  const waiters = [];
  const documents = new Map();
  const server = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const path = new URL(req.url, "http://127.0.0.1").pathname;
      if (req.method === "GET" && documents.has(path)) {
        res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(documents.get(path)));
        return;
      }
      const headers = {};
      for (let i = 0; i < req.rawHeaders.length; i += 2) {
        const name = req.rawHeaders[i].toLowerCase();
        (headers[name] ??= []).push(req.rawHeaders[i + 1]);
      }
      const delivery = { method: req.method, headers, body: Buffer.concat(chunks) };
      deliveries.push(delivery);
      res.writeHead(202).end();
      for (const w of waiters.splice(0)) w();
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const origin = `http://127.0.0.1:${server.address().port}`;
      resolve({
        origin,
        url: `${origin}/inbox`,
        documents,
        deliveries,
        close: () =>
          new Promise((r) => {
            server.close(r);
            server.closeAllConnections?.();
          }),
        async next(predicate, timeoutMs = 5000) {
          const deadline = Date.now() + timeoutMs;
          for (;;) {
            const found = deliveries.find(predicate);
            if (found) return found;
            const left = deadline - Date.now();
            if (left <= 0) return undefined;
            await new Promise((r) => {
              const t = setTimeout(r, left);
              waiters.push(() => {
                clearTimeout(t);
                r();
              });
            });
          }
        },
      });
    });
  });
}

/** A fresh P-256 key, and the controlled identifier document of `agent` that lists it as `kid`. */
function cidCredentials(agent) {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const privateJwk = privateKey.export({ format: "jwk" });
  const { d, ...publicJwk } = privateJwk;
  const kid = `${agent}#key-1`;
  const document = {
    "@context": ["https://www.w3.org/ns/cid/v1"], id: agent,
    authentication: [{ id: kid, type: "JsonWebKey", controller: agent, publicKeyJwk: publicJwk }],
  };
  return { privateJwk, kid, document };
}

/**
 * A SAML 2.0 assertion for `nameId`, base64url-encoded. The mock server does not issue assertions, but it takes
 * one without checking its signature (test mode, lws10-authn-saml), so this unsigned one is exchanged for a token.
 */
function samlAssertion(nameId, audience, recipient) {
  const now = new Date();
  const later = new Date(now.getTime() + 5 * 60 * 1000).toISOString();
  const xml = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_${randomUUID()}" Version="2.0" IssueInstant="${now.toISOString()}">`
    + "<saml:Issuer>https://idp.example/</saml:Issuer>"
    + `<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">${nameId}</saml:NameID>`
    + `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${later}" Recipient="${recipient}"/></saml:SubjectConfirmation></saml:Subject>`
    + `<saml:Conditions NotBefore="${now.toISOString()}" NotOnOrAfter="${later}"><saml:AudienceRestriction><saml:Audience>${audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>`
    + "</saml:Assertion>";
  return Buffer.from(xml).toString("base64url");
}

// ---------------------------------------------------------------------------------------------
// The checks

// The server's request log shows how the client found its authorization server.
const requests = [];
const server = await startServer({ port: 0, pageSize: 5, auth: true, verbose: true, log: (line) => requests.push(line) });
const base = server.url;
const root = `${base}/root/`;
const storageId = `${base}/`;
const local = await startLocalServer();
const inbox = local;
// The agent the client signs in as: its controlled identifier document is served by the local server.
const agentUrl = `${local.origin}/agent`;
const signIn = cidCredentials(agentUrl);
local.documents.set("/agent", signIn.document);
const signInArgs = {
  auth: { type: "cid", agent: agentUrl, privateJwk: { ...signIn.privateJwk, kid: signIn.kid }, kid: signIn.kid },
  userAgent: `touchstone-driver-check/${Date.now()}`,
};
const adapter = new Adapter(command, commandArgs);
const run = `check-${Date.now()}`;
// Every resource created directly in the check's container, which list_container must return.
const state = { members: [], notes: [] };

try {
  await check(`hello announces ${PROTOCOL}, the client, its authentication and its operations`, async () => {
    const message = await Promise.race([
      adapter.hello,
      new Promise((_, reject) => setTimeout(() => reject(new CheckFailure("no hello within 60 s")), 60000)),
    ]);
    const hello = message.hello;
    expect(isObject(hello), `hello is ${show(hello)}, not an object`);
    adapter.clientName = isObject(hello.client) && isString(hello.client.name) ? hello.client.name : undefined;
    expect(hello.protocol === PROTOCOL, `protocol is ${show(hello.protocol)}, expected "${PROTOCOL}"`);
    expect(Array.isArray(hello.operations), `operations is ${show(hello.operations)}, not a list`);
    expect(Array.isArray(hello.auth), `auth is ${show(hello.auth)}, not a list`);
    adapter.operations = new Set(hello.operations);
    adapter.auth = new Set(hello.auth);
    const extraLine = Object.keys(message).filter((k) => k !== "hello");
    expect(extraLine.length === 0, `the hello line has members other than hello: ${extraLine.join(", ")}`);
    const extra = Object.keys(hello).filter((k) => !["protocol", "client", "language", "auth", "operations"].includes(k));
    expect(extra.length === 0, `hello members outside the protocol: ${extra.join(", ")}`);
    expect(isObject(hello.client), `client is ${show(hello.client)}, not an object`);
    expect(isString(hello.client.name) && hello.client.name.length > 0, `client.name is ${show(hello.client.name)}, not a name`);
    const clientExtra = Object.keys(hello.client).filter((k) => !["name", "version", "homepage"].includes(k));
    expect(clientExtra.length === 0, `client members outside the protocol: ${clientExtra.join(", ")}`);
    expect(hello.client.version === undefined || isString(hello.client.version), `client.version is ${show(hello.client.version)}, not a string`);
    expect(hello.client.homepage === undefined || isUrl(hello.client.homepage), `client.homepage is ${show(hello.client.homepage)}, not an absolute URL`);
    expect(hello.language === undefined || isString(hello.language), `language is ${show(hello.language)}, not a string`);
    const unknownAuth = hello.auth.filter((k) => !AUTH_KINDS.includes(k));
    expect(unknownAuth.length === 0, `auth kinds not in the protocol: ${unknownAuth.map(show).join(", ")}`);
    expect(adapter.auth.size === hello.auth.length, "auth lists a kind twice");
    const unknown = hello.operations.filter((op) => !OPERATIONS.includes(op));
    expect(unknown.length === 0, `operations not in ${PROTOCOL}: ${unknown.map(show).join(", ")}`);
    expect(adapter.operations.size === hello.operations.length, "operations lists an operation twice");
    const missing = OPERATIONS.filter((op) => !adapter.implements(op));
    const { name, version } = hello.client;
    console.log(`      ${name}${version ? ` ${version}` : ""}${hello.language ? ` (${hello.language})` : ""}; auth: ${hello.auth.join(", ") || "none listed"}; `
      + `${hello.operations.length} operations${missing.length ? `, not listed: ${missing.join(", ")}` : ""}`);
  });
  if (!adapter.operations) throw new Error(`the adapter did not say a ${PROTOCOL} hello`);

  await check("an unknown operation is unsupported, and the adapter keeps running", async () => {
    const m = await adapter.send("no_such_operation", {});
    expect(m.ok === false && m.error.kind === "unsupported", `got ${JSON.stringify(m)}`);
  });

  await check("the operations lws-driver/1 had and touchstone-driver/1 removed are unsupported", async () => {
    const args = {
      get_storage_description: { url: storageId },
      linkset_url: { url: root },
      read_container: { url: root },
      read_type_index: { url: `${base}/types/index` },
      search_types: { serviceUrl: `${base}/types/search`, query: { type: [PERSON] } },
      search_all: { serviceUrl: `${base}/types/search`, query: { type: [PERSON] } },
      accepted_query_formats: { serviceUrl: `${base}/types/search` },
    };
    for (const op of REMOVED) {
      const m = await adapter.send(op, args[op]);
      expect(m.ok === false && m.error.kind === "unsupported", `${op}: got ${JSON.stringify(m).slice(0, 300)}`);
    }
  });

  const unlisted = OPERATIONS.filter((op) => !adapter.implements(op));
  await check(`every operation the hello does not list is unsupported (${unlisted.length} of ${OPERATIONS.length})`, async () => {
    for (const op of unlisted) {
      const m = await adapter.send(op, {});
      expect(m.ok === false && m.error.kind === "unsupported", `${op} is not listed, so it must be unsupported: got ${JSON.stringify(m).slice(0, 300)}`);
    }
  });

  const asked = OPERATIONS.filter((op) => op !== "shutdown" && (op === "configure" || adapter.implements(op)));
  await check(`an argument the protocol does not define is unsupported (${asked.length} operations), and a null one absent`, async () => {
    for (const op of asked) {
      const m = await adapter.send(op, { noSuchArgument: true });
      expect(m.ok === false && m.error.kind === "unsupported", `${op}: got ${JSON.stringify(m).slice(0, 300)}`);
    }
    await adapter.fails("read", { noSuchArgument: null }, "invalidArguments");
  });

  await check("no argument of the protocol is unknown to the adapter", async () => {
    for (const op of asked) {
      // Of the wrong type, so that the operation goes no further.
      const args = Object.fromEntries(Object.keys(SCHEMA.$defs[`args-${op}`].properties).map((name) => [name, [[]]]));
      const m = await adapter.send(op, args);
      expect(m.ok || !/unknown argument/.test(m.error.message), `${op}: got ${JSON.stringify(m).slice(0, 300)}`);
    }
  });

  await check("anonymous: a read of the storage root is http 401", async () => {
    await adapter.configure({ auth: { type: "none" } });
    await adapter.fails("read", { url: root }, "http", 401);
  });

  await check("a read without a url is invalidArguments", async () => {
    await adapter.fails("read", {}, "invalidArguments");
  });

  await check("a line that is not a JSON object is invalidArguments, answered with id null", async () => {
    for (const line of ["this is not JSON", "[1, 2, 3]"]) {
      const m = await adapter.sendRaw(line);
      expect(m.id === null && m.ok === false && m.error.kind === "invalidArguments", `${JSON.stringify(line)}: got ${JSON.stringify(m)}`);
    }
  });

  await check("a relative request target is invalidArguments", async () => {
    await adapter.fails("read", { url: "/root/" }, "invalidArguments");
  });

  await check("configure with cid credentials returns the agent, when it reports one", async () => {
    const r = await adapter.configure(signInArgs);
    expect(absent(r.agent) || r.agent === agentUrl, `agent is ${show(r.agent)}, expected ${agentUrl}`);
    state.agent = agentUrl;
  });
  // Every later check needs a token: without one they would fail on 401s, so they are skipped instead.
  if (!state.agent) {
    adapter.notSignedIn = adapter.auth.has("cid") ? "configure with cid failed" : "the hello does not list cid authentication";
  }

  await check("discover_storage finds the storage root and the services", async () => {
    const s = await adapter.call("discover_storage", { url: root });
    expect(s.id === storageId, `id ${s.id}`);
    if (!absent(s.types)) expect(hasType(s.types, "Storage"), `types ${JSON.stringify(s.types)}`);
    expect(s.storageRoot === root, `storageRoot ${s.storageRoot}`);
    const service = (type) => s.services.find((svc) => hasType(svc.types, type));
    for (const type of ["NotificationService", "AccessRequestService", "AccessGrantService", "TypeIndexService", "TypeSearchService"]) {
      expect(service(type), `no ${type}`);
    }
    const notifications = service("NotificationService");
    if (!absent(notifications.subscriptionType)) {
      expect(Array.isArray(notifications.subscriptionType) && notifications.subscriptionType.includes("WebhookSubscription"),
        `subscriptionType ${JSON.stringify(notifications.subscriptionType)}`);
    }
    if (!absent(s.verificationMethods)) expect(Array.isArray(s.verificationMethods) && s.verificationMethods.length > 0, `verificationMethods ${JSON.stringify(s.verificationMethods)}`);
    if (!absent(s.raw)) expect(s.raw.id === storageId, "raw is not the document");
    const move = s.moveCapability;
    if (!absent(move)) {
      expect(hasType(move.appliesTo, "DataResource") && hasType(move.appliesTo, "Container") && move.preservesIdentifier === false,
        `moveCapability ${JSON.stringify(move)}`);
    }
    state.services = Object.fromEntries(
      ["NotificationService", "AccessRequestService", "AccessGrantService", "TypeIndexService", "TypeSearchService"].map((t) => [t, service(t).serviceEndpoint]),
    );
  });

  await check("the first token came through the protected resource metadata (RFC 9728)", async () => {
    adapter.gate("discover_storage");
    const metadata = requests.findIndex((l) => /\] GET \/\.well-known\/oauth-protected-resource\/root\/ -> 200/.test(l));
    const token = requests.findIndex((l) => /\] POST \/oauth\/token -> 200/.test(l));
    expect(metadata >= 0, "the client never read the protected resource metadata the 401 named");
    expect(token > metadata, "no token request after reading the protected resource metadata");
  });

  await check("create_container makes a container", async () => {
    const r = await adapter.call("create_container", { parent: root, slug: run });
    expect(r.location.startsWith(root), `location ${r.location}`);
    state.container = r.location;
  });

  await check("create a text resource", async () => {
    adapter.gate("create");
    need(state.container, "container");
    const r = await adapter.call("create", { container: state.container, body: { text: "Hello, LWS!" }, contentType: "text/plain", slug: "hello.txt" });
    expect(r.location.startsWith(state.container), `location ${r.location}`);
    state.hello = r.location;
    state.members.push(r.location);
  });

  // lws10-core of 9 November 2026 (w3c/lws-protocol #263): a create in a container that does not
  // exist is the Target Not Found outcome, 404, with optional (RFC 9457) details; one create makes
  // one resource in one existing container, so a client never expects the missing levels made.
  await check("create in a container that does not exist is http 404, and nothing is created", async () => {
    adapter.gate("create");
    adapter.gate("create_container");
    need(state.container, "container");
    const missing = new URL("missing-container/", state.container).href;
    const error = await adapter.fails("create", { container: missing, body: { text: "test" }, contentType: "text/plain" }, "http", 404);
    if (error.problem !== undefined && error.problem !== null) {
      expect(isObject(error.problem) && error.problem.status === 404, `problem ${JSON.stringify(error.problem)}`);
    }
    await adapter.fails("create_container", { parent: missing, slug: "deeper" }, "http", 404);
    await adapter.fails("read", { url: missing }, "http", 404);
  });

  await check("discover_storage finds the same storage from a data resource and from the description itself", async () => {
    adapter.gate("discover_storage");
    need(state.hello, "resource");
    for (const url of [state.hello, storageId]) {
      const s = await adapter.call("discover_storage", { url });
      expect(s.id === storageId && s.storageRoot === root, `from ${url}: id ${s.id}, storageRoot ${s.storageRoot}`);
    }
  });

  await check("read returns the body and the metadata", async () => {
    adapter.gate("read");
    need(state.hello, "resource");
    const r = await adapter.call("read", { url: state.hello });
    expect(r.body?.text === "Hello, LWS!", `body ${JSON.stringify(r.body)}`);
    expect(r.notModified === false, `notModified ${r.notModified}`);
    const m = r.metadata;
    expect(m.status === 200, `status ${m.status}`);
    expect(m.url === state.hello, `url ${m.url}`);
    expect(isString(m.etag) && m.etag.length > 0, "no etag");
    expect(isString(m.contentType) && m.contentType.startsWith("text/plain"), `contentType ${m.contentType}`);
    expect(hasType(m.types, "DataResource"), `types ${JSON.stringify(m.types)}`);
    if (!absent(m.parent)) expect(m.parent === state.container, `parent ${m.parent}`);
    if (!absent(m.storage)) expect(m.storage === storageId, `storage ${m.storage}`);
    expect(Array.isArray(m.links) && m.links.some((l) => l.rel === "linkset" && (absent(m.linkset) || l.href === m.linkset)),
      `links ${JSON.stringify(m.links)}, linkset ${m.linkset}`);
    expect(Array.isArray(m.allow) && m.allow.includes("GET"), `allow ${JSON.stringify(m.allow)}`);
    state.etag = m.etag;
  });

  await check("read with ifNoneMatch is notModified", async () => {
    adapter.gate("read");
    need(state.etag, "ETag");
    const r = await adapter.call("read", { url: state.hello, ifNoneMatch: state.etag });
    expect(r.notModified === true, `notModified ${r.notModified}, status ${r.metadata?.status}`);
  });

  await check("read with a range returns the bytes, and the Content-Range when it reports one", async () => {
    adapter.gate("read");
    need(state.hello, "resource");
    const r = await adapter.call("read", { url: state.hello, rangeStart: 0, rangeEnd: 4 });
    expect(r.metadata.status === 206, `status ${r.metadata.status}`);
    expect(r.body?.text === "Hello", `body ${JSON.stringify(r.body)}`);
    if (!absent(r.contentRange)) expect(isString(r.contentRange) && r.contentRange.startsWith("bytes 0-4/"), `contentRange ${r.contentRange}`);
  });

  await check("head returns the metadata", async () => {
    adapter.gate("head");
    need(state.etag, "ETag");
    const m = await adapter.call("head", { url: state.hello });
    expect(m.status === 200 && m.etag === state.etag, `status ${m.status}, etag ${m.etag}`);
  });

  await check("update with ifMatch replaces the resource", async () => {
    adapter.gate("update");
    need(state.etag, "ETag");
    await adapter.call("update", { url: state.hello, body: { text: "Hello again" }, contentType: "text/plain", ifMatch: state.etag });
    const again = await adapter.call("read", { url: state.hello });
    expect(again.body?.text === "Hello again", `body ${JSON.stringify(again.body)}`);
  });

  await check("update with a stale ETag is http 412", async () => {
    adapter.gate("update");
    need(state.etag, "ETag");
    await adapter.fails("update", { url: state.hello, body: { text: "stale" }, contentType: "text/plain", ifMatch: state.etag }, "http", 412);
  });

  await check("update with links changes the content and the metadata in one request, or is unsupported", async () => {
    adapter.gate("update");
    need(state.container, "container");
    const created = await adapter.call("create", { container: state.container, body: { text: "Described" }, contentType: "text/plain", slug: "described.txt" });
    state.members.push(created.location);
    const before = requests.length;
    const m = await adapter.answer("update", {
      url: created.location, body: { text: "Described again" }, contentType: "text/plain", links: [{ href: SHAPE, rel: SHAPE_REL }],
    });
    if (!m.ok) {
      expect(m.error.kind === "unsupported", `update with links must succeed or be unsupported, got ${JSON.stringify(m.error).slice(0, 600)}`);
      console.log("      update with links: unsupported");
      return;
    }
    RESULT_SHAPES.update("update result", m.result);
    const path = new URL(created.location).pathname;
    const seen = requests.slice(before);
    expect(seen.some((l) => l.includes(`] PUT ${path} -> 2`)), `the server saw no successful PUT of ${path}: ${seen.join(" | ")}`);
    expect(!seen.some((l) => l.includes(`] PUT ${path}.meta `) || l.includes(`] PATCH ${path}.meta `)),
      `the client changed the linkset in a request of its own: ${seen.join(" | ")}`);
    const after = await adapter.call("read", { url: created.location });
    expect(after.body?.text === "Described again", `body ${JSON.stringify(after.body)}`);
    if (adapter.implements("read_linkset")) {
      // The mock server takes the links of a PUT's Link header into the linkset only with Prefer: set-linkset,
      // so the link in the linkset shows that the PUT carried both.
      const linkset = await adapter.call("read_linkset", { url: created.location });
      const targets = linkset.linkset.linkset[0]?.[SHAPE_REL] ?? [];
      expect(targets.some((t) => t.href === SHAPE),
        `the linkset has no ${SHAPE_REL} ${SHAPE}, so the PUT carried no Link header with Prefer: set-linkset: ${JSON.stringify(linkset.linkset)}`);
    }
  });

  await check("create JSON with an extra type", async () => {
    adapter.gate("create");
    need(state.container, "container");
    const r = await adapter.call("create", { container: state.container, body: { json: { name: "Alice", age: 30 } }, slug: "profile.json", types: [PERSON] });
    state.profile = r.location;
    state.members.push(r.location);
    const m = await adapter.call("head", { url: state.profile });
    expect(Array.isArray(m.types) && m.types.includes(PERSON), `types ${JSON.stringify(m.types)}`);
    expect(m.contentType?.startsWith("application/json"), `contentType ${m.contentType}`);
    expect(Array.isArray(m.acceptPatch) && m.acceptPatch.includes("application/json-patch+json"), `acceptPatch ${JSON.stringify(m.acceptPatch)}`);
    state.profileLinkset = m.links?.find((l) => l.rel === "linkset")?.href;
  });

  await check("patch applies a JSON Patch", async () => {
    adapter.gate("patch");
    need(state.profile, "JSON resource");
    await adapter.call("patch", { url: state.profile, patch: [{ op: "replace", path: "/age", value: 31 }, { op: "add", path: "/city", value: "Boston" }] });
    const after = await adapter.call("read", { url: state.profile });
    const json = JSON.parse(after.body.text);
    expect(json.name === "Alice" && json.age === 31 && json.city === "Boston", `body ${after.body.text}`);
  });

  await check("a patch whose test fails is http 409", async () => {
    adapter.gate("patch");
    need(state.profile, "JSON resource");
    await adapter.fails("patch", { url: state.profile, patch: [{ op: "test", path: "/age", value: 99 }, { op: "remove", path: "/name" }] }, "http", 409);
  });

  await check("a binary body round-trips as base64", async () => {
    adapter.gate("create");
    need(state.container, "container");
    const bytes = Buffer.from([0, 1, 2, 250, 251, 252]);
    const r = await adapter.call("create", { container: state.container, body: { base64: bytes.toString("base64") }, contentType: "application/octet-stream", slug: "bytes.bin" });
    state.members.push(r.location);
    const back = await adapter.call("read", { url: r.location });
    expect(back.body?.base64 === bytes.toString("base64"), `body ${JSON.stringify(back.body)}`);
  });

  await check("read_linkset finds the linkset, and returns the document, the ETag and the advertised methods", async () => {
    adapter.gate("read_linkset");
    need(state.profile, "JSON resource");
    const r = await adapter.call("read_linkset", { url: state.profile });
    expect(r.url.startsWith(base), `url ${r.url}`);
    if (state.profileLinkset) expect(r.url === state.profileLinkset, `url ${r.url}, but the resource's linkset link is ${state.profileLinkset}`);
    expect(r.linkset.linkset[0]?.anchor === state.profile, `anchor ${r.linkset.linkset[0]?.anchor}`);
    expect(r.allow.includes("PUT") && r.acceptPatch.includes("application/json-patch+json"), `allow ${r.allow}, acceptPatch ${r.acceptPatch}`);
    state.linkset = r.url;
    state.linksetEtag = r.etag ?? undefined;
  });

  await check("patch_linkset adds a link", async () => {
    adapter.gate("patch_linkset");
    need(state.linkset, "linkset");
    await adapter.call("patch_linkset", {
      linksetUrl: state.linkset,
      patch: [{ op: "add", path: `/linkset/0/${SHAPE_REL.replaceAll("~", "~0").replaceAll("/", "~1")}`, value: [{ href: "https://example.org/shapes/person" }] }],
      ifMatch: state.linksetEtag,
    });
    const after = await adapter.call("read_linkset", { url: state.profile });
    const targets = after.linkset.linkset[0][SHAPE_REL] ?? [];
    expect(targets.some((t) => t.href === "https://example.org/shapes/person"), `linkset ${JSON.stringify(after.linkset)}`);
    state.linksetDoc = after.linkset;
  });

  await check("update_linkset replaces the linkset", async () => {
    adapter.gate("update_linkset");
    need(state.linksetDoc, "linkset document");
    const doc = structuredClone(state.linksetDoc);
    doc.linkset[0].license = [{ href: "https://creativecommons.org/licenses/by/4.0/" }];
    await adapter.call("update_linkset", { linksetUrl: state.linkset, linkset: doc });
    const after = await adapter.call("read_linkset", { url: state.profile });
    expect((after.linkset.linkset[0].license ?? []).some((t) => t.href === "https://creativecommons.org/licenses/by/4.0/"), `linkset ${JSON.stringify(after.linkset)}`);
  });

  await check("list_container follows every page of a container (5 to a page), up to limit", async () => {
    adapter.gate("list_container");
    need(state.container, "container");
    for (let i = 0; i < 7; i++) {
      const r = await adapter.call("create", { container: state.container, body: { text: `note ${i}` }, contentType: "text/plain", slug: `note-${i}.txt`, types: [NOTE] });
      state.members.push(r.location);
      state.notes.push(r.location);
    }
    const expected = new Set(state.members);
    const all = await adapter.call("list_container", { url: state.container });
    const ids = all.items.map((i) => i.id);
    expect(ids.length === expected.size && ids.every((id) => expected.has(id)) && all.truncated === false,
      `${ids.length} items, truncated ${all.truncated}: ${JSON.stringify(ids)}; expected the ${expected.size} members on ${Math.ceil(expected.size / 5)} pages: ${JSON.stringify([...expected])}`);
    const hello = all.items.find((i) => i.id === state.hello);
    if (hello && !absent(hello.types)) expect(hasType(hello.types, "DataResource"), `item ${JSON.stringify(hello)}`);
    if (hello && !absent(hello.format)) expect(isString(hello.format) && hello.format.startsWith("text/plain"), `item ${JSON.stringify(hello)}`);
    if (hello && !absent(hello.representations)) {
      expect(Array.isArray(hello.representations) && hello.representations.some((r) => isString(r?.format) && r.format.startsWith("text/plain")),
        `item ${JSON.stringify(hello)}: its representations should include the text/plain one`);
    }
    for (const limit of [3, 7].filter((n) => n < expected.size)) {
      const some = await adapter.call("list_container", { url: state.container, limit });
      expect(some.items.length === limit && some.truncated === true, `limit ${limit}: ${some.items.length} items, truncated ${some.truncated}`);
    }
  });

  await check("move puts a resource in another container, under the new identifier the storage gives it", async () => {
    adapter.gate("move");
    need(state.container, "container");
    const archive = (await adapter.call("create_container", { parent: state.container, slug: "archive" })).location;
    const resource = (await adapter.call("create", { container: state.container, body: { text: "Move me" }, contentType: "text/plain", slug: "move-me.txt" })).location;
    const r = await adapter.call("move", { url: resource, destination: archive });
    expect(r.status === 200, `status ${r.status}`);
    expect(r.location === `${archive}move-me.txt`, `location ${r.location}`);
    if (!absent(r.linkset)) expect(r.linkset === `${archive}move-me.txt.meta`, `linkset ${r.linkset}`);
    if (!absent(r.identifierPreserved)) expect(r.identifierPreserved === false, `identifierPreserved ${r.identifierPreserved}`);
    if (!absent(r.etag)) expect(isString(r.etag), `etag ${r.etag}`);
    if (!absent(r.metadata)) expect(r.metadata.status === 200, `metadata ${JSON.stringify(r.metadata)}`);
    const moved = await adapter.call("read", { url: r.location });
    expect(moved.body?.text === "Move me", `body ${JSON.stringify(moved.body)}`);
    const archived = (await adapter.call("list_container", { url: archive })).items.map((i) => i.id);
    expect(archived.includes(r.location), `archive holds ${archived}`);
    await adapter.fails("move", { url: state.container, destination: archive }, "http", 409);
  });

  await check("malformed arguments are invalidArguments", async () => {
    need(state.profile, "JSON resource");
    const cases = [
      ["create", { container: state.container, body: { base64: "not base64!" }, contentType: "application/octet-stream" }],
      ["list_container", { url: state.container, limit: -1 }],
      ["list_container", { url: state.container, limit: 1.5 }],
      ["update_linkset", { linksetUrl: state.linkset ?? `${state.profile}.meta`, linkset: { linkset: "not a list" } }],
      ["patch", { url: state.profile, patch: [{ op: "jump", path: "/a" }] }],
      ["search", { serviceUrl: state.services?.TypeSearchService ?? `${base}/types/search`, query: { type: [42] } }],
    ].filter(([op]) => adapter.implements(op));
    if (cases.length === 0) throw new Skip("none of create, list_container, update_linkset, patch and search is listed");
    for (const [op, args] of cases) await adapter.fails(op, args, "invalidArguments");
  });

  await check("list_types lists the types the storage holds", async () => {
    adapter.gate("list_types");
    need(state.services?.TypeIndexService, "type index service");
    need(state.profile, "typed resource");
    const r = await adapter.call("list_types", { serviceUrl: state.services.TypeIndexService });
    const types = r.types.map((t) => (isObject(t) ? t.id : t));
    expect(types.includes(PERSON) && r.truncated === false, `types ${JSON.stringify(r.types)}, truncated ${r.truncated}`);
  });

  await check("search finds resources by type, following every page of results", async () => {
    adapter.gate("search");
    need(state.services?.TypeSearchService, "type search service");
    need(state.profile, "typed resource");
    const serviceUrl = state.services.TypeSearchService;
    const found = await adapter.call("search", { serviceUrl, query: { type: [PERSON] } });
    expect(found.items.some((i) => i.id === state.profile) && found.truncated === false, `items ${JSON.stringify(found.items)}, truncated ${found.truncated}`);
    const either = await adapter.call("search", { serviceUrl, query: { type: [[PERSON, FOAF_PERSON]] } });
    expect(either.items.some((i) => i.id === state.profile), `items ${JSON.stringify(either.items)}`);
    if (state.notes.length > 5) {
      const notes = await adapter.call("search", { serviceUrl, query: { type: [NOTE] } });
      const ids = notes.items.map((i) => i.id);
      expect(ids.length === state.notes.length && state.notes.every((n) => ids.includes(n)) && notes.truncated === false,
        `${ids.length} items, truncated ${notes.truncated}: ${JSON.stringify(ids)}; expected the ${state.notes.length} notes on 2 pages`);
      const some = await adapter.call("search", { serviceUrl, query: { type: [NOTE] }, limit: 6 });
      expect(some.items.length === 6 && some.truncated === true, `limit 6: ${some.items.length} items, truncated ${some.truncated}`);
    }
  });

  await check("subscribe, receive a signed notification, and verify it", async () => {
    adapter.gate("subscribe");
    need(state.services?.NotificationService, "notification service");
    need(state.hello, "resource");
    const serviceUrl = state.services.NotificationService;
    const sub = await adapter.call("subscribe", { serviceUrl, topics: [state.container], inbox: inbox.url });
    state.subscription = sub.subscription;
    await adapter.call("update", { url: state.hello, body: { text: "Hello, notifications" }, contentType: "text/plain" });
    const delivery = await inbox.next((d) => d.body.toString().includes(state.hello));
    expect(delivery, "no notification arrived within 5 s");
    const args = { method: delivery.method, url: inbox.url, headers: delivery.headers, bodyBase64: delivery.body.toString("base64"), trustedStorages: [storageId] };
    const v = await adapter.call("verify_notification", args);
    expect(v.storage === storageId, `storage ${v.storage}`);
    expect(v.keyid.includes("#"), `keyid ${v.keyid}`);
    expect(v.activities.some((a) => hasType(a.types, "Update") && a.object === state.hello), `activities ${JSON.stringify(v.activities)}`);
    state.delivery = args;
  });

  await check("a notification altered after signing is verification", async () => {
    adapter.gate("verify_notification");
    need(state.delivery, "delivery");
    const body = Buffer.from(state.delivery.bodyBase64, "base64").toString().replace("Update", "Delete");
    await adapter.fails("verify_notification", { ...state.delivery, bodyBase64: Buffer.from(body).toString("base64") }, "verification");
  });

  await check("list_subscriptions, get_subscription and unsubscribe", async () => {
    adapter.gate("list_subscriptions");
    need(state.subscription, "subscription");
    const serviceUrl = state.services.NotificationService;
    const list = await adapter.call("list_subscriptions", { serviceUrl });
    expect(list.items.some((i) => i.id === state.subscription), `items ${JSON.stringify(list.items)}`);
    const got = await adapter.call("get_subscription", { url: state.subscription });
    expect(got.subscription === state.subscription, `subscription ${got.subscription}`);
    await adapter.call("unsubscribe", { url: state.subscription });
    await adapter.fails("get_subscription", { url: state.subscription }, "http", 404);
  });

  await check("access requests and grants", async () => {
    adapter.gate("request_access");
    need(state.services?.AccessRequestService, "access request service");
    need(state.container, "container");
    // An ODRL policy of the LWS ODRL Access Profile (lws10-odrl-profile since 15 December 2026): a Request in a
    // request, an Agreement whose permissions name their assigner in a grant.
    const policy = (grant) => ({
      type: [grant ? "Agreement" : "Request"],
      profile: "https://www.w3.org/TR/lws10-odrl-profile/",
      permission: [{
        action: ["read"], ...(grant ? { assigner: state.agent } : {}), assignee: state.agent,
        target: { type: "AssetCollection", source: state.container },
        constraint: [{ leftOperand: "purpose", operator: "eq", rightOperand: { id: "https://purpose.example/testing" } }],
      }],
    });
    const doc = (type) => ({
      "@context": ["https://www.w3.org/ns/lws/v1", "https://www.w3.org/ns/lws/odrl/v1"],
      type: [type],
      storage: storageId,
      access: [policy(type === "AccessGrant")],
    });
    const request = await adapter.call("request_access", { serviceUrl: state.services.AccessRequestService, request: doc("AccessRequest") });
    const gotRequest = await adapter.call("get_access_request", { url: request.location });
    expect(hasType([].concat(gotRequest.document.type), "AccessRequest"), `document ${JSON.stringify(gotRequest.document)}`);
    expect(gotRequest.document.access?.[0]?.permission?.[0]?.assignee === state.agent, "the policy did not round-trip");
    const requested = await adapter.call("list_access_requests", { serviceUrl: state.services.AccessRequestService });
    expect(requested.items.some((i) => i.id === request.location), `items ${JSON.stringify(requested.items)}`);
    const grant = await adapter.call("grant_access", { serviceUrl: state.services.AccessGrantService, grant: doc("AccessGrant") });
    const gotGrant = await adapter.call("get_access_grant", { url: grant.location });
    expect(hasType([].concat(gotGrant.document.type), "AccessGrant"), `document ${JSON.stringify(gotGrant.document)}`);
    const grants = await adapter.call("list_access_grants", { serviceUrl: state.services.AccessGrantService });
    expect(grants.items.some((i) => i.id === grant.location), `items ${JSON.stringify(grants.items)}`);
    await adapter.call("revoke_access_grant", { url: grant.location });
    await adapter.call("cancel_access_request", { url: request.location });
    await adapter.fails("get_access_request", { url: request.location }, "http", 404);
  });

  await check("configure with a SAML assertion signs in as its subject", async () => {
    const r = await adapter.configure({ auth: { type: "saml", assertion: samlAssertion(`https://idp.example/users/${run}`, storageId, `${base}/oauth/token`) } });
    expect(absent(r.agent) || isString(r.agent), `agent ${show(r.agent)}`);
    need(state.hello, "resource");
    const read = await adapter.call("read", { url: state.hello });
    expect(read.metadata.status === 200, `status ${read.metadata.status}`);
  });

  await check("cid credentials for an agent whose document is in the storage, with the key id in the JWK", async () => {
    adapter.gate("update");
    need(state.container, "container");
    need(state.hello, "resource");
    // The SAML check may have left the client signed in as another agent, or, if the adapter does not list saml,
    // without credentials: sign in as the first agent again to write the second agent's document.
    await adapter.configure(signInArgs);
    const created = await adapter.call("create", { container: state.container, body: { json: {} }, slug: "agent.json" });
    const agent = created.location;
    const { privateJwk, kid, document } = cidCredentials(agent);
    await adapter.call("update", { url: agent, body: { json: document }, contentType: "application/json" });
    await adapter.configure({ auth: { type: "cid", agent, privateJwk: { ...privateJwk, kid } } });
    const r = await adapter.call("read", { url: state.hello });
    expect(r.metadata.status === 200, `status ${r.metadata.status}`);
  });

  await check("delete: a non-empty container is http 409 with flat problem details, recursive deletes it", async () => {
    adapter.gate("delete");
    need(state.container, "container");
    const error = await adapter.fails("delete", { url: state.container }, "http", 409);
    expect(isObject(error.problem) && error.problem.status === 409 && isString(error.problem.title), `problem ${JSON.stringify(error.problem)}`);
    expect(!("extensions" in error.problem), `problem members must be flat: ${JSON.stringify(error.problem)}`);
    await adapter.call("delete", { url: state.container, recursive: true });
    if (state.hello) await adapter.fails("read", { url: state.hello }, "http", 404);
  });

  await check("shutdown answers, and the adapter exits with status 0", async () => {
    await adapter.call("shutdown", {});
    const { code } = await Promise.race([adapter.exited, new Promise((r) => setTimeout(() => r({ code: "timeout" }), 10000))]);
    expect(code === 0, `exit code ${code}`);
  });
} catch (e) {
  failures++;
  console.log(`FAIL  ${e.stack ?? e}`);
} finally {
  adapter.child.kill();
  await local.close();
  await server.close();
}

console.log(`\n${PROTOCOL} adapter ${adapter.clientName ?? command}: ${passes} passed, ${failures} failed, ${skips} skipped`);
process.exit(failures > 0 ? 1 : 0);
