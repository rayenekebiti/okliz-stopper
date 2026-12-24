// Answers the referee's requests by calling TypeScript or JavaScript modules in /src. Node removes
// the types and does not check them. adapters/README.md describes the protocol.
import fs from "node:fs";
import { createRequire, registerHooks } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";
import { types } from "node:util";

const ENDINGS = [".ts", ".mts", ".js", ".mjs"];
class Unusable extends Error {}         // our problem or a broken promise, never an answer

const isFile = (path) => fs.statSync(path, { throwIfNoEntry: false })?.isFile() ?? false;

const common = new Set();               // files that Node runs as CommonJS

// `import "./util"` and `import "./util.js"` both mean util.ts to TypeScript, but not to Node.
registerHooks({
  resolve(name, context, next) {
    try {
      return next(name, context);
    } catch (e) {           // only now, or we would run other files than Node does
      if (!/^\.\.?\//.test(name) || !context.parentURL?.startsWith("file:///src/")) throw e;
      const path = fileURLToPath(new URL(name, context.parentURL));
      for (const file of [path.replace(/js$/, "ts"), ...ENDINGS.map((end) => path + end), ...ENDINGS.map((end) => `${path}/index${end}`)])
        if (isFile(file)) return next(context.conditions.includes("require") ? file : pathToFileURL(file).href, context);
      throw e;
    }
  },
  load(url, context, next) {
    const loaded = next(url, context);
    if (loaded.format?.startsWith("commonjs")) common.add(url);
    return loaded;
  },
});

const isPair = (a, b) => a >= 0xd800 && a < 0xdc00 && b >= 0xdc00 && b < 0xe000;

function encode(value) {
  const seen = new Map();
  function enc(v) {
    if (v === null || typeof v === "boolean") return String(v);
    if (typeof v === "string") return JSON.stringify(v);
    if (typeof v === "number") {        // NaN stays NaN, which the referee refuses
      if (Object.is(v, -0)) return "-0.0";
      // Past 2**53 the digits JavaScript prints are rounded, so send a float, not a whole number.
      return Number.isInteger(v) && !Number.isSafeInteger(v) && !String(v).includes("e") ? `${v}.0` : String(v);
    }
    if (v === undefined) return '["v"]';
    if (typeof v !== "object") throw new Unusable(`a ${typeof v} is not plain data`);
    if (seen.has(v)) return `["r",${seen.get(v)}]`;
    seen.set(v, seen.size);
    const proto = Object.getPrototypeOf(v), keys = Reflect.ownKeys(v), out = [];
    if (Array.isArray(v) && proto === Array.prototype) {
      if (keys.length !== v.length + 1 || !keys.every((k, i) => k === (i < v.length ? String(i) : "length"))) throw new Unusable("an array with holes or extra properties");
      out.push('"l"');
      for (let i = 0; i < v.length; i++) out.push(enc(v[i]));
    } else if (proto === Set.prototype && !keys.length) {
      out.push('"s"');
      for (const x of v) out.push(enc(x));
    } else if (proto === Map.prototype && !keys.length) {
      out.push('"m"');
      for (const [k, x] of v) out.push(`[${enc(k)},${enc(x)}]`);
    } else if (proto === Object.prototype || proto === null) {
      out.push('"d"');
      for (const k of keys) {
        const p = Object.getOwnPropertyDescriptor(v, k);
        if (typeof k !== "string" || !p.enumerable || !("value" in p)) throw new Unusable("an object with hidden or computed properties");
        out.push(`[${enc(k)},${enc(p.value)}]`);
      }
    } else throw new Unusable("an instance of a class is not plain data");
    return `[${out.join(",")}]`;
  }
  return enc(value);
}

// Python reuses equal tuples, which nobody can change there. Here they are arrays, which code may
// change, so each use gets its own.
const tuples = new WeakSet(), open = new Set();
function own(v) {
  if (!tuples.has(v)) return v;
  const copy = v.map(own);
  tuples.add(copy);
  return copy;
}

function decode(v, made = []) {
  if (!Array.isArray(v)) return v;
  const [tag, ...rest] = v;
  if (tag === "u") {
    if (rest.some((c, i) => i && isPair(rest[i - 1], c))) throw new Unusable("JavaScript would merge two halves of a character");
    return rest.map((c) => String.fromCodePoint(c)).join("");
  }
  if (tag === "v") return undefined;
  if (tag === "r") {
    if (open.has(made[rest[0]])) throw new Unusable("a tuple that contains itself");
    return own(made[rest[0]]);
  }
  const slot = made.push(undefined) - 1;
  if (tag === "l" || tag === "t") {
    const out = (made[slot] = []);
    if (tag === "t") tuples.add(out), open.add(out);
    for (const x of rest) out.push(decode(x, made));
    open.delete(out);
    return out;
  }
  if (tag === "s") {
    const out = (made[slot] = new Set());
    for (const x of rest) out.add(decode(x, made));
    return out;
  }
  // Text keys make an object, anything else needs a Map. Tests can ask for one with sut.Map.
  const isText = (k) => typeof k === "string" || (Array.isArray(k) && k[0] === "u");
  if (tag === "d" && rest.every(([k]) => isText(k))) {
    const out = (made[slot] = {});
    for (const [k, x] of rest)       // not out[k] = ..., which is special for "__proto__"
      Object.defineProperty(out, decode(k, made), { value: decode(x, made), enumerable: true, writable: true, configurable: true });
    return out;
  }
  const out = (made[slot] = new Map());
  for (const [k, x] of rest) out.set(decode(k, made), decode(x, made));
  return out;
}

function parse(line) {
  return JSON.parse(line, (key, v, { source }) => {
    if (typeof v === "number" && !Number.isSafeInteger(v) && /^-?\d+$/.test(source)) throw new Unusable(`${source} is too large for a JavaScript number`);
    return v;
  });
}

const REAL = new Map([Error, RangeError, TypeError, SyntaxError, ReferenceError, EvalError, URIError, AggregateError].map((c) => [c.prototype, c.name]));
const NO_ROOM = /^(Maximum call stack size exceeded|Maximum BigInt size exceeded|Invalid string length|(Set|Map) maximum size exceeded|Array buffer allocation failed)$/;
function describe(e) {
  if (e === null || typeof e !== "object") return [typeof e, String(e), []];
  const parents = [];
  for (let p = Object.getPrototypeOf(e); p; p = Object.getPrototypeOf(p)) if (REAL.has(p)) parents.push(REAL.get(p));
  const message = String(e.message ?? e);
  // Running out of room is a RangeError too, but never the one a test hopes for.
  if (parents[0] === "RangeError" && NO_ROOM.test(message)) return ["OutOfRoom", message, []];
  const real = REAL.get(Object.getPrototypeOf(e));
  return [real ?? `custom.${e.constructor?.name}`, message, parents];
}

const require = createRequire(import.meta.url);
async function find(target) {
  const [, name, path] = /^([^:]+):([^:]+)$/.exec(target) ?? [];
  const file = ENDINGS.map((end) => `/src/${name}${end}`).find((f) => fs.existsSync(f));
  if (!file) throw new Unusable(`there is no module ${name}`);
  const url = pathToFileURL(file).href;
  let owner, found = await import(url);
  if (common.has(url)) found = require(file);       // as m.f() after require
  for (const part of path.split(".")) [owner, found] = [types.isModuleNamespaceObject(found) ? undefined : found, found?.[part]];
  if (typeof found !== "function") throw new Unusable(`${name} exports no function ${path}`);
  return (args) => Reflect.apply(found, owner, args);
}

async function answer(line) {
  let [mode, target, given] = parse(line);
  const [args, named] = decode(given);
  if (Object.keys(named).length) throw new Unusable("JavaScript has no named arguments");
  const call = await find(target);      // outside the try: broken code is not an expected error
  let value;
  try {
    value = call(args);
    if (mode === "promise" && value instanceof Promise) {
      mode = "promised";
      value = await value;
    }
  } catch (e) {
    if (mode === "promise") throw new Unusable("this function threw at once, and returned no promise to reject");
    return `{"error":${encode(describe(e))}}`;
  }
  if (mode === "promise") throw new Unusable("this function did not return a promise");
  if (mode !== "promised" && value instanceof Promise) {
    value.catch(() => {});
    throw new Unusable("this function returned a promise; call it with sut.promised");
  }
  return `{"ok":${encode(mode === "args" ? args : value)}}`;
}

function send(text) {
  const data = Buffer.from(text + "\n");
  for (let at = 0; at < data.length; ) at += fs.writeSync(4, data, at);
}

// Whatever a call left running gets a turn before its answer counts, and goes on until the next
// request. If it fails, Node ends this process, as it would in production.
const later = setImmediate;
let parts = [];
for await (const chunk of fs.createReadStream(null, { fd: 3 })) {
  parts.push(chunk);
  if (chunk.at(-1) !== 10) continue;    // the referee waits for each answer, so lines never overlap
  const line = Buffer.concat(parts).toString();
  parts = [];
  let reply;
  try {
    reply = await answer(line);
  } catch (e) {                         // includes code that does not load, and results too deep to send
    reply = `{"bad":${JSON.stringify(String(e?.message ?? e).slice(0, 2000))}}`;
  }
  await new Promise((done) => later(done));
  send(reply);
}
process.exit(0);
