// SPDX-License-Identifier: MIT
// A small Turtle (RDF 1.1) parser for description resources (lws10-core "Auxiliary description resource"):
// enough to find the triples a container listing exposes (lws10-core "Enriching contained resource
// descriptions"). It reads directives (@prefix, @base, PREFIX, BASE), IRIs, prefixed names, blank nodes,
// blank node property lists, collections, string literals with language tags or datatypes, numbers and
// booleans. Anything else is a syntax error.

export const XSD = "http://www.w3.org/2001/XMLSchema#";
const RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";

export class TurtleError extends Error {}

const named = (value) => ({ termType: "NamedNode", value });
const literal = (value, datatype, language) =>
  language ? { termType: "Literal", value, language: language.toLowerCase(), datatype: `${RDF}langString` } : { termType: "Literal", value, datatype };

/**
 * Parses a Turtle document into triples `{ s, p, o }`, whose terms are `{ termType: "NamedNode" | "BlankNode" |
 * "Literal", value, datatype?, language? }`. Relative IRIs are resolved against `base`.
 * @param {string} text
 * @param {string} base
 */
export function parseTurtle(text, base) {
  let i = 0;
  const n = text.length;
  const prefixes = new Map();
  const triples = [];
  let blankCount = 0;
  const fail = (msg) => {
    const line = text.slice(0, i).split("\n").length;
    throw new TurtleError(`Turtle syntax error on line ${line}: ${msg}`);
  };
  const resolve = (iri) => {
    try {
      return new URL(iri, base).href;
    } catch {
      return fail(`cannot resolve <${iri}>`);
    }
  };
  const freshBlank = () => ({ termType: "BlankNode", value: `b${blankCount++}` });

  function skip() {
    for (;;) {
      while (i < n && /\s/.test(text[i])) i++;
      if (text[i] === "#") {
        while (i < n && text[i] !== "\n") i++;
        continue;
      }
      return;
    }
  }
  function expect(ch) {
    skip();
    if (text[i] !== ch) fail(`expected "${ch}"`);
    i++;
  }
  function keyword(word) {
    // Case-insensitive SPARQL-style keyword followed by a non-name character.
    const s = text.slice(i, i + word.length);
    if (s.toLowerCase() !== word.toLowerCase()) return false;
    const next = text[i + word.length];
    if (next !== undefined && /[A-Za-z0-9_:-]/.test(next)) return false;
    i += word.length;
    return true;
  }
  function unescape(s) {
    return s.replace(/\\(?:u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|([tbnrf"'\\]))/g, (_, u4, u8, c) => {
      if (u4 || u8) return String.fromCodePoint(parseInt(u4 ?? u8, 16));
      return { t: "\t", b: "\b", n: "\n", r: "\r", f: "\f", '"': '"', "'": "'", "\\": "\\" }[c];
    });
  }
  function iriRef() {
    i++; // <
    const end = text.indexOf(">", i);
    if (end < 0) fail("unterminated IRI");
    const raw = text.slice(i, end);
    if (/[\s<"{}|^`]/.test(raw)) fail(`invalid IRI <${raw}>`);
    i = end + 1;
    return resolve(unescape(raw));
  }
  function pnameNs() {
    const m = /^([A-Za-z][A-Za-z0-9_.-]*)?:/.exec(text.slice(i));
    if (!m || (m[1] && m[1].endsWith("."))) fail("expected a prefix name");
    i += m[0].length;
    return m[1] ?? "";
  }
  function prefixedName() {
    const prefix = pnameNs();
    if (!prefixes.has(prefix)) fail(`undeclared prefix "${prefix}:"`);
    const m = /^(?:[A-Za-z0-9_:]|%[0-9A-Fa-f]{2}|\\[_~.!$&'()*+,;=/?#@%-])(?:(?:[A-Za-z0-9_.:-]|%[0-9A-Fa-f]{2}|\\[_~.!$&'()*+,;=/?#@%-])*(?:[A-Za-z0-9_:-]|%[0-9A-Fa-f]{2}|\\[_~.!$&'()*+,;=/?#@%-]))?/.exec(
      text.slice(i),
    );
    const local = m ? m[0] : "";
    i += local.length;
    return prefixes.get(prefix) + local.replace(/\\(.)/g, "$1");
  }
  function iri() {
    skip();
    if (text[i] === "<") return named(iriRef());
    return named(prefixedName());
  }
  function stringLiteral() {
    const q = text[i];
    const long = text.startsWith(q.repeat(3), i);
    i += long ? 3 : 1;
    let value = "";
    for (;;) {
      if (i >= n) fail("unterminated string");
      if (long ? text.startsWith(q.repeat(3), i) : text[i] === q) break;
      if (!long && (text[i] === "\n" || text[i] === "\r")) fail("line break in a short string");
      if (text[i] === "\\") {
        value += text.slice(i, i + 2);
        i += 2;
        continue;
      }
      value += text[i++];
    }
    i += long ? 3 : 1;
    value = unescape(value);
    if (text[i] === "@") {
      const m = /^@([A-Za-z]+(?:-[A-Za-z0-9]+)*)/.exec(text.slice(i));
      if (!m) fail("invalid language tag");
      i += m[0].length;
      return literal(value, null, m[1]);
    }
    if (text.startsWith("^^", i)) {
      i += 2;
      return literal(value, iri().value);
    }
    return literal(value, `${XSD}string`);
  }
  function blankNodePropertyList() {
    i++; // [
    const node = freshBlank();
    skip();
    if (text[i] !== "]") predicateObjectList(node);
    expect("]");
    return node;
  }
  function collection() {
    i++; // (
    const items = [];
    for (;;) {
      skip();
      if (text[i] === ")") break;
      if (i >= n) fail("unterminated collection");
      items.push(object());
    }
    i++;
    if (items.length === 0) return named(`${RDF}nil`);
    const head = freshBlank();
    let node = head;
    items.forEach((item, k) => {
      triples.push({ s: node, p: named(`${RDF}first`), o: item });
      const rest = k === items.length - 1 ? named(`${RDF}nil`) : freshBlank();
      triples.push({ s: node, p: named(`${RDF}rest`), o: rest });
      node = rest;
    });
    return head;
  }
  function object() {
    skip();
    const c = text[i];
    if (c === "<") return named(iriRef());
    if (c === '"' || c === "'") return stringLiteral();
    if (c === "[") return blankNodePropertyList();
    if (c === "(") return collection();
    if (text.startsWith("_:", i)) {
      const m = /^_:([A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_-])?)/.exec(text.slice(i));
      if (!m) fail("invalid blank node label");
      i += m[0].length;
      return { termType: "BlankNode", value: `l-${m[1]}` };
    }
    const num = /^[+-]?(?:\d+\.\d*[eE][+-]?\d+|\.?\d+[eE][+-]?\d+|\d*\.\d+|\d+)/.exec(text.slice(i));
    if (num) {
      i += num[0].length;
      const lex = num[0];
      return literal(lex, `${XSD}${/[eE]/.test(lex) ? "double" : lex.includes(".") ? "decimal" : "integer"}`);
    }
    for (const b of ["true", "false"]) if (keyword(b)) return literal(b, `${XSD}boolean`);
    return named(prefixedName());
  }
  function verb() {
    skip();
    if (text[i] === "a" && /[\s<"'[(]/.test(text[i + 1] ?? " ")) {
      i++;
      return named(`${RDF}type`);
    }
    return iri();
  }
  function predicateObjectList(subject) {
    for (;;) {
      const p = verb();
      for (;;) {
        triples.push({ s: subject, p, o: object() });
        skip();
        if (text[i] !== ",") break;
        i++;
      }
      skip();
      if (text[i] !== ";") return;
      while (text[i] === ";") {
        i++;
        skip();
      }
      if (text[i] === "." || text[i] === "]" || i >= n) return;
    }
  }

  for (;;) {
    skip();
    if (i >= n) break;
    if (text.startsWith("@prefix", i)) {
      i += 7;
      skip();
      const p = pnameNs();
      skip();
      if (text[i] !== "<") fail("expected an IRI");
      prefixes.set(p, iriRef());
      expect(".");
    } else if (text.startsWith("@base", i)) {
      i += 5;
      skip();
      if (text[i] !== "<") fail("expected an IRI");
      base = iriRef();
      expect(".");
    } else if (keyword("PREFIX")) {
      skip();
      const p = pnameNs();
      skip();
      if (text[i] !== "<") fail("expected an IRI");
      prefixes.set(p, iriRef());
    } else if (keyword("BASE")) {
      skip();
      if (text[i] !== "<") fail("expected an IRI");
      base = iriRef();
    } else {
      let subject;
      if (text[i] === "[") {
        subject = blankNodePropertyList();
        skip();
        if (text[i] === ".") {
          i++;
          continue;
        }
        predicateObjectList(subject);
      } else {
        const c = text[i];
        if (c === "(") subject = collection();
        else if (text.startsWith("_:", i)) subject = object();
        else subject = iri();
        predicateObjectList(subject);
      }
      expect(".");
    }
  }
  return triples;
}

/** An RDF term as the JSON-LD value that yields the same term (JSON-LD 1.1 API, "Object to RDF Conversion"). */
export function toJsonLd(term) {
  if (term.termType === "NamedNode") return { "@id": term.value };
  if (term.termType === "BlankNode") return { "@id": `_:${term.value}` };
  if (term.language) return { "@value": term.value, "@language": term.language };
  if (term.datatype === `${XSD}string`) return term.value;
  return { "@value": term.value, "@type": term.datatype };
}
