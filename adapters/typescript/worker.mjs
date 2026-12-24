// Answers the referee's requests by calling TypeScript or JavaScript modules in /src. Node removes
// the types and does not check them. adapters/README.md describes the protocol.
import fs from "node:fs";
import { registerHooks } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const ENDINGS = [".ts", ".mts", ".js", ".mjs"];
class Unusable extends Error {}         // our problem or a broken promise, never an answer

// `import "./util"` and `import "./util.js"` both mean util.ts to TypeScript, but not to Node.
registerHooks({
  resolve(name, context, next) {
    if (/^\.\.?\//.test(name) && context.parentURL?.startsWith("file:///src/")) {
      const path = fileURLToPath(new URL(name, context.parentURL));
      if (!fs.existsSync(path)) {
        const stem = path.replace(/\.(m?)js$/, "");
        for (const end of ENDINGS) if (fs.existsSync(stem + end)) return next(pathToFileURL(stem + end).href, context);
      }
    }
    return next(name, context);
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
    if (typeof v !== "object") throw new Unusable(`a ${typeof v} is not plain data`);
    if (seen.has(v)) return `["r",${seen.get(v)}]`;
    seen.set(v, seen.size);
    const proto = Object.getPrototypeOf(v), keys = Reflect.ownKeys(v), out = [];
    if (Array.isArray(v) && proto === Array.prototype) {
      if (keys.length !== v.length + 1) throw new Unusable("an array with holes or extra properties");
      out.push('"l"');
      for (let i = 0; i < v.length; i++) out.push(enc(v[i]));
    } else if (proto === Set.prototype && !keys.length) {
      out.push('"s"');
      for (const x of v) out.push(enc(x));
    } else if (proto === Map.prototype && !keys.length) {
      out.push('"d"');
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

function decode(v, made = []) {
  if (!Array.isArray(v)) return v;
  const [tag, ...rest] = v;
  if (tag === "u") {
    if (rest.some((c, i) => i && isPair(rest[i - 1], c))) throw new Unusable("JavaScript would merge two halves of a character");
    return rest.map((c) => String.fromCodePoint(c)).join("");
  }
  if (tag === "r") return made[rest[0]];
  const slot = made.push(undefined) - 1;
  if (tag === "l" || tag === "t") {
    const out = (made[slot] = []);
    for (const x of rest) out.push(decode(x, made));
    return out;
  }
  if (tag === "s") {
    const out = (made[slot] = new Set());
    for (const x of rest) out.add(decode(x, made));
    return out;
  }
  // Text keys make an object, anything else needs a Map.
  const isText = (k) => typeof k === "string" || (Array.isArray(k) && k[0] === "u");
  if (rest.every(([k]) => isText(k))) {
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
function describe(e) {
  if (e === null || typeof e !== "object") return [typeof e, String(e), []];
  const parents = [];
  for (let p = Object.getPrototypeOf(e); p; p = Object.getPrototypeOf(p)) if (REAL.has(p)) parents.push(REAL.get(p));
  const message = String(e.message ?? e);
  // Endless recursion is a RangeError too, but never the one a test hopes for.
  if (parents[0] === "RangeError" && message === "Maximum call stack size exceeded") return ["StackOverflow", message, []];
  const real = REAL.get(Object.getPrototypeOf(e));
  return [real ?? `custom.${e.constructor?.name}`, message, parents];
}

async function find(target) {
  const [, name, path] = /^([^:]+):([^:]+)$/.exec(target) ?? [];
  const file = ENDINGS.map((end) => `/src/${name}${end}`).find((f) => fs.existsSync(f));
  if (!file) throw new Unusable(`there is no module ${name}`);
  let owner, found = await import(pathToFileURL(file).href);
  for (const part of path.split(".")) [owner, found] = [found, found?.[part]];
  if (typeof found !== "function") throw new Unusable(`${name} exports no function ${path}`);
  return (args) => Reflect.apply(found, owner, args);
}

async function answer(line) {
  const [mode, target, given] = parse(line);
  const [args, named] = decode(given);
  if (Object.keys(named).length) throw new Unusable("JavaScript has no named arguments");
  const call = await find(target);      // outside the try: broken code is not an expected error
  let value;
  try {
    value = call(args);
    if (mode === "promise") {
      if (!(value instanceof Promise)) throw new Unusable("this function did not return a promise");
      value = await value;
    }
  } catch (e) {
    if (e instanceof Unusable) throw e;
    return `{"error":${encode(describe(e))}}`;
  }
  if (mode !== "promise" && value instanceof Promise) {
    value.catch(() => {});
    throw new Unusable("this function returned a promise; call it with sut.promised");
  }
  return `{"ok":${encode(mode === "args" ? args : value)}}`;
}

let waiting = Buffer.alloc(0);
const chunk = Buffer.alloc(1 << 16);
function nextLine() {
  const parts = [waiting];
  for (;;) {
    const last = parts[parts.length - 1], end = last.indexOf(10);
    if (end >= 0) {
      parts[parts.length - 1] = last.subarray(0, end);
      waiting = Buffer.from(last.subarray(end + 1));
      return Buffer.concat(parts).toString();
    }
    const n = fs.readSync(3, chunk);
    if (!n) process.exit(0);
    parts.push(Buffer.from(chunk.subarray(0, n)));
  }
}
function send(text) {
  const data = Buffer.from(text + "\n");
  for (let at = 0; at < data.length; ) at += fs.writeSync(4, data, at);
}

for (;;) {
  const line = nextLine();
  let reply;
  try {
    reply = await answer(line);
  } catch (e) {                         // includes code that does not load, and results too deep to send
    reply = `{"bad":${JSON.stringify(String(e?.message ?? e).slice(0, 2000))}}`;
  }
  send(reply);
}
