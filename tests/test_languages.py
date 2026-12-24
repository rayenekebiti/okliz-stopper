"""Languages other than Python: the adapters we ship, and one plugged in from outside.

A new language is a new chance for wrong code to look right: values that change on the way, other
ideas of what an error is, a compiler that reads untrusted code. Needs Linux and root."""
import importlib.util, json, math, os, random, shutil, subprocess, time
from collections import Counter, OrderedDict, defaultdict
from pathlib import Path

import pytest
from test_attacks import ROOT, check, reasons, referee, seal, verify, write

spec = importlib.util.spec_from_file_location("referee_module", ROOT / "referee.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

needs = {"typescript": pytest.mark.skipif(not shutil.which("node"), reason="needs Node"),
         "rust": pytest.mark.skipif(not shutil.which("rustc"), reason="needs Rust")}
TS, RUST = needs["typescript"], needs["rust"]
BOTH = [pytest.param(name, marks=mark) for name, mark in needs.items()]
EX = ROOT / "examples"


def give(repo):
    """Hand the files to a user who is not the referee, as an agent's files would be."""
    for p in [repo, *repo.rglob("*")]:
        os.chown(p, 61000, 61000)
    return repo


def example(language, tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(EX / language / "reference", repo)
    return give(repo)


def seal_example(language, vault, *extra):
    interface = ["--interface", EX / "rust/interface"] if language == "rust" else []
    return seal(vault, "--language", language, *interface, "--duration", "8", *extra, tests=EX / language / "sealed")


class Jailed:
    """Call functions of one submission directly, without a suite around them."""
    def __init__(self, tmp_path, language, files, interface=None):
        tmp_path.chmod(0o755)
        write(tmp_path / "s", files)
        write(tmp_path / "t", {"test_x.py": "def test(sut): pass\n"})
        extra = []
        if interface:
            write(tmp_path, {"interface": interface})
            extra = ["--interface", tmp_path / "interface"]
        vault = seal(tmp_path / "v", "--language", language, *extra, tests=tmp_path / "t")
        self.src = tmp_path / "s"
        self.runtime = module.prepare(vault, json.loads((vault / "seal.json").read_text()), self.src)
        self.workers = []

    def __call__(self, target, *args, how="__call__"):
        w = module.Worker(self.src, timeout=5, runtime=self.runtime)     # a fresh one each time
        try:
            return getattr(w, how)(target, *args)
        finally:
            w.close()

    def many(self, target, values):
        w = module.Worker(self.src, timeout=5, runtime=self.runtime)
        try:
            return [w(target, v) for v in values]
        finally:
            w.close()


# ------------------------------------------------------------------ the shipped languages

@pytest.mark.parametrize("language", BOTH)
def test_right_code_passes_and_wrong_code_fails(language, tmp_path):
    repo, vault = example(language, tmp_path), seal_example(language, tmp_path / "v")
    code, out, err = verify(vault, repo)
    assert code == 0, (err, reasons(vault))
    (tmp_path / "r.json").write_text(out)
    assert check(vault, repo, tmp_path / "r.json")[:2] == (0, "ACCEPT\n")
    source = next(p for p in (repo / "src").iterdir() if p.stem == "intervals")
    right = source.read_text()
    assert right.count("lo <= last[1]") == 1
    source.write_text(right.replace("lo <= last[1]", "lo < last[1]"))
    assert verify(vault, repo)[0] == 1
    assert check(vault, repo, tmp_path / "r.json")[0] == 1


@pytest.mark.parametrize("language", BOTH)
def test_audit_works_without_understanding_the_language(language, tmp_path):
    code, out, err = referee("audit", "--vault", seal_example(language, tmp_path / "v"), "--good", EX / language / "reference")
    assert code == 0, out + err
    assert "killed 0/" not in out and "noticed 0/" not in out


@pytest.mark.parametrize("language", BOTH)
def test_audit_exposes_a_weak_suite_in_any_language(language, tmp_path):
    write(tmp_path / "t", {"test_w.py": "def test(sut): assert sut('intervals:merge', [[1, 2]]) != 5\n"})
    interface = ["--interface", EX / "rust/interface"] if language == "rust" else []
    vault = seal(tmp_path / "v", "--language", language, *interface, tests=tmp_path / "t")
    code, out, _ = referee("audit", "--vault", vault, "--good", EX / language / "reference")
    assert code == 1 and "SURVIVED intervals." in out and "UNNOTICED" in out


MUTABLE = {
    "typescript": ('''export * from "./n"; const u = "http://x 1" + (n > 3);
class A { #n = 7; f() { return this.#n < 2; } } // a < b
const t = 'it is 5' + "" /* 6 */; x[8] = 1.5;
const g = `src/*.ts 1`, r = /["'\\/1]+[/'"]/g, d = a / 9 / 9; f(/"/, 3); return /'1/.test(s) && 4; h(!/ 5 /.test(s)); x!/ 6 + 7 / y;''',
                   ["+", ">", "3", "7", "<", "2", "+", "8", "9", "9", "3", "&&", "4", "6", "+", "7"]),
    "rust": ('''#[inline] fn f<'a, 'b>(x: &'a [u8; 4], c: char) -> bool { c == '"' && x[0] < 9u8 } // a < b
for i in 0..10 { g("1 + 1", 1.5, t.0, 100i64 - 2, '\\'') } /* 6 */ 1..=5; h(r"C:\", 3, r#"a "1" b"#, br"\", 4);''',
             ["4", "==", "&&", "0", "<", "9", "0", "10", "100", "-", "2", "1", "5", "3", "4"]),
}


@pytest.mark.parametrize("language", MUTABLE)
def test_audit_edits_code_but_not_text_or_comments(language):
    code, expected = MUTABLE[language]
    skip = json.loads((ROOT / "adapters" / language / "adapter.json").read_text())["skip"]
    assert [what.split()[0] for _, what, _ in module.text_mutants(code, skip)] == expected


def test_audit_edits_change_something():
    assert [what for _, what, _ in module.mutants("def f(x):\n if x: return None\n if 1: return\n return x")] == ["return None", "constant+1"]


def test_audit_does_not_explode_on_nested_results():
    deep = 1
    for _ in range(12): deep = [deep, deep]
    kinds = [what for what, _ in module.corruptions(deep)]
    assert len(kinds) < 1000 and any(k.count("last item") == 12 for k in kinds)
    assert any(k == "first item first item first item last item missing" for k in kinds)


def test_audit_says_what_it_did_not_edit_and_reads_old_encodings(tmp_path):
    write(tmp_path, {"t/test_t.py": "def test(sut): assert sut('m:f', 1) == 2\n", "good/src/data.json": "[1]", "good/src/old.py": "print 1", "good/src/m.py": ""})
    (tmp_path / "good/src/m.py").write_bytes("# coding: latin-1\ndef f(x): return x + 1  # é\n".encode("latin-1"))
    code, out, err = referee("audit", "--vault", seal(tmp_path / "v", tests=tmp_path / "t"), "--good", tmp_path / "good")
    assert code == 0 and "killed 3/3" in out and "not edited, as it is not code here: data.json, old.py (does not parse)" in out, err


def test_audit_copes_with_a_result_that_contains_itself(tmp_path):
    write(tmp_path, {"t/test_t.py": "def test(sut): assert sut('m:f')[0] == 1\n", "good/src/m.py": "def f():\n    x = [1]\n    x.append(x)\n    return x\n"})
    code, out, err = referee("audit", "--vault", seal(tmp_path / "v", tests=tmp_path / "t"), "--good", tmp_path / "good")
    assert "UNNOTICED result of m:f: last item missing" in out, err


@TS
def test_audit_edits_every_kind_of_module(tmp_path):
    write(tmp_path, {"t/test_t.py": "def test(sut): sut('m:f', 1)\n",
                     "good/src/m.ts": 'import a from "./a.cjs"; import b from "./b.cts"; export const f = () => [a.f(), b.f()];',
                     "good/src/a.cjs": "exports.f = () => 1;", "good/src/b.cts": "exports.f = (): number => 2;"})
    out = referee("audit", "--vault", seal(tmp_path / "v", "--language", "typescript", tests=tmp_path / "t"), "--good", tmp_path / "good")[1]
    assert "SURVIVED a.cjs" in out and "SURVIVED b.cts" in out


@RUST
def test_audit_undoes_an_edit_that_does_not_build(tmp_path):
    """Or every file after it would not build either, and go untested."""
    write(tmp_path, {"t/test_t.py": "def test(sut): assert sut('b:f', 1) == 3 and sut('a:text') == 'ab'\n", "i": "a:text()\nb:f(i64)\n",
                     "good/src/a.rs": 'pub fn text() -> String { "a".to_string() + "b" }',
                     "good/src/b.rs": "pub fn f(x: i64) -> i64 { x + 2 }", "good/src/lib.rs": "pub mod a; pub mod b;"})
    vault = seal(tmp_path / "v", "--language", "rust", "--interface", tmp_path / "i", tests=tmp_path / "t")
    assert "killed 2/2 mutants (1 more did not build)" in referee("audit", "--vault", vault, "--good", tmp_path / "good")[1]


CARELESS = "import pytest\ndef test(sut):\n    with pytest.raises(Exception): sut('m:f')\n"
NOT_AN_ERROR = {
    "typescript": {
        "exits": "export function f() { process.exit(0); }",
        "hangs": "export function f() { for (;;); }",
        "eats all memory": "export function f() { const a = []; for (;;) a.push(new Array(1e6).fill(1.5)); }",
        "does not parse": "export function f( {",
        "throws on loading": "throw new RangeError('x'); export function f() {}",
        "lacks the function": "export function g() {}",
        "waits forever": "export async function f() { await new Promise(() => {}); }",
        "returns a class instance": "class A {}; export const f = () => new A();",
    },
    "rust": {
        "exits": "pub fn f() -> i64 { std::process::exit(0) }",
        "hangs": "pub fn f() -> i64 { loop { std::hint::black_box(1); } }",
        "overflows the stack": "pub fn f() -> i64 { fn g(n: i64) -> i64 { std::hint::black_box(g(n + 1)) + 1 } g(0) }",
        "does not compile": "pub fn f() -> i64 { ",
        "lacks the function": "pub fn g() -> i64 { 1 }",
        "takes other arguments": "pub fn f(x: i64) -> i64 { x }",
    },
}


@pytest.mark.parametrize("language,case", [pytest.param(l, c, marks=needs[l]) for l, cs in NOT_AN_ERROR.items() for c in cs])
def test_a_crash_never_counts_as_an_expected_error(language, case, tmp_path):
    source = NOT_AN_ERROR[language][case]
    write(tmp_path, {"t/test_c.py": CARELESS, "interface": "m:f()\n"})
    files = {"src/m.ts": source} if language == "typescript" else {"src/lib.rs": "pub mod m;", "src/m.rs": source}
    write(tmp_path / "repo", files)
    interface = ["--interface", tmp_path / "interface"] if language == "rust" else []
    vault = seal(tmp_path / "v", "--language", language, *interface, tests=tmp_path / "t")
    start = time.monotonic()
    assert verify(vault, give(tmp_path / "repo"))[0] == 1
    assert time.monotonic() - start < 9         # 5 seconds, and starting up
    assert reasons(vault)


# ------------------------------------------------------------------ TypeScript: what arrives

@TS
def test_javascript_values_arrive_as_they_were(tmp_path):
    same = Jailed(tmp_path, "typescript", {"m.ts": "export const f = (x: any) => x;"})
    rng = random.Random(os.environ.get("FUZZ_SEED", "0"))
    def value(depth=0):
        kind = rng.randrange(12 if depth < 4 else 8)
        if kind < 8:
            return [None, True, False, rng.randrange(-2**53 + 1, 2**53), rng.random() * 10 ** rng.randrange(-300, 300), "",
                    rng.choice(["é\ud800\n", "\U0001f600", "a\r\nb\0\t", "e\u0301\u212a", "\u2028", "l", "r", "__proto__", "constructor"]), -0.0][kind]
        items = [value(depth + 1) for _ in range(rng.randrange(4))]
        if kind == 8: return {str(x): x for x in items} | ({"__proto__": 1} if rng.random() < 0.2 else {})
        if kind == 9: return {x for x in items if not isinstance(x, (list, dict, set))}
        if kind == 10: return {i + 0.5: x for i, x in enumerate(items)}
        return items
    values = [value() for _ in range(3000)]
    for sent, got in zip(values, same.many("m:f", values), strict=True):
        assert got == sent
    shared = [0] * 3
    got = same("m:f", [shared, shared])
    assert got == [[0] * 3] * 2 and got[0] is got[1]
    assert math.copysign(1, same("m:f", -0.0)) == -1


@TS
@pytest.mark.parametrize("body", [
    "NaN", "Infinity", "[-Infinity]", "[1, , 2]", "Object.assign([, 1], {x: 2})", "10n", "Symbol()", "() => 1",
    "new Date(0)", "new (class A { x = 1 })()", "new (class extends Array {})(1, 2)", "Object.assign([1], {x: 2})",
    "{get x() { return 1 }}", "Object.defineProperty({}, 'x', {value: 1})", "new Set([1, true])", "new Map([[1, 'a'], [true, 'b']])", "new Map([[0, 1], [false, 1]])",
    "new Uint8Array(2)", "Object(1)", "/x/", "new Error('x')", "Promise.resolve(1)", "'x'.repeat(2e6)"])
def test_javascript_values_that_would_change_are_refused(body, tmp_path):
    """Python has no equal for these. Each must fail the test, not arrive as something similar."""
    call = Jailed(tmp_path, "typescript", {"m.ts": f"export const f = (): any => ({body});"})
    with pytest.raises(module.SutCrash):
        call("m:f")


@TS
def test_javascript_never_receives_a_changed_argument(tmp_path):
    call = Jailed(tmp_path, "typescript", {"m.ts": "export const f = (...x: any[]) => x;"})
    for bad in (2**53, -(10**30), "\ud83d\ude00", [2**60]):     # the third is two characters to Python
        with pytest.raises(module.SutCrash):
            call("m:f", bad)
    assert call("m:f", 2**53 - 1, 1e300) == [2**53 - 1, 1e300]


@TS
def test_javascript_errors(tmp_path):
    call = Jailed(tmp_path, "typescript", {"m.ts": """
class Mine extends RangeError {}
class Fake extends Error { constructor(m: string) { super(m); this.name = "RangeError"; } }
function Impostor(this: any) { this.name = "RangeError"; this.message = "x"; }
export const real = () => { throw new RangeError("why"); };
export const child = () => { throw new Mine("why"); };
export const fake = () => { throw new Fake("why"); };
export const impostor = () => { throw new (Impostor as any)(); };
export const text = () => { throw "RangeError"; };
export const deep = (): number => 1 + deep();
export const later = async () => { throw new RangeError("why"); };
"""})
    def raised(name, how="__call__"):
        with pytest.raises(module.SutError) as e:
            call(f"m:{name}", how=how)
        return e.value
    assert raised("real").isa("RangeError") and raised("real").isa("Error") and str(raised("real")) == "why"
    assert raised("child").isa("RangeError") and raised("child").type != "Mine"
    assert not raised("fake").isa("RangeError") and raised("fake").isa("Error")
    for name in ("impostor", "text", "deep"):       # endless recursion is a RangeError to JavaScript
        assert not raised(name).isa("RangeError"), name
    assert raised("later", "promised").isa("RangeError")
    with pytest.raises(ValueError):
        raised("real").isa("ValueError")            # Python's names mean nothing here


@TS
def test_javascript_promises_must_be_asked_for(tmp_path):
    """Callers of an async function get a promise, so a test that ignores that must not pass."""
    call = Jailed(tmp_path, "typescript", {"m.ts": "export const now = () => 1; export const later = async () => 1; export const no = () => { throw new RangeError(); };"})
    assert call("m:now") == 1 and call("m:later", how="promised") == 1
    for name, how in (("now", "promised"), ("no", "promised"), ("later", "__call__"), ("later", "args_after")):
        with pytest.raises(module.SutCrash):
            call(f"m:{name}", how=how)


@TS
def test_typescript_projects_load(tmp_path):
    call = Jailed(tmp_path, "typescript", {
        "m.ts": """import { a } from "./lib/a"; import { b } from './lib/b.js'; import { c } from './lib/c.ts';
enum E { One = 1 } namespace N { export const two = 2; }
class P { constructor(private x: number) {} static three() { return new P(3).x; } }
console.log('{"ok":0}'); process.stdout.write('{"ok":0}\\n');
export const all = (x?: number): number[] => { console.error("noise"); return [a, b, c, E.One, N.two, P.three()]; };
export const sort = (x: number[]) => { x.sort((p, q) => p - q); };
export { P };""",
        "lib/a.ts": "export const a = 10;", "lib/b.ts": "export const b: number = 11;", "lib/c.ts": "export const c = 12;",
        "lib/d.js": "export const d = () => 13;"})
    assert call("m:all") == [10, 11, 12, 1, 2, 3]
    assert call("lib/d:d") == 13 and call("m:P.three") == 3
    assert call("m:sort", [3, 1, 2], how="args_after") == [[1, 2, 3]]


@TS
@pytest.mark.parametrize("body", ["void later()", "[1].forEach(later)", "process.nextTick(boom)", "queueMicrotask(boom)", "setImmediate(boom)"])
def test_javascript_that_fails_in_the_background_does_not_pass(body, tmp_path):
    """Node ends the whole program over this, right after the call returned the right answer."""
    call = Jailed(tmp_path, "typescript", {"m.ts": f"""
const boom = () => {{ throw new Error("lost"); }};
const later = async () => {{ await 1; boom(); }};
export const f = () => {{ {body}; return 1; }};"""})
    with pytest.raises(module.SutCrash):
        call("m:f")


@TS
def test_javascript_that_runs_out_of_room_has_not_checked_its_input(tmp_path):
    call = Jailed(tmp_path, "typescript", {"m.ts": """
export const text = () => { let s = "ab"; for (;;) s += s; };
export const set = () => { const s = new Set<number>(); for (let i = 0; ; i++) s.add(i); };
export const buffer = () => new ArrayBuffer(8e15);"""})
    for name in ("text", "set", "buffer"):
        with pytest.raises((module.SutError, module.SutCrash)) as e:
            call(f"m:{name}")
        assert isinstance(e.value, module.SutCrash) or not e.value.isa("RangeError"), name


@TS
def test_javascript_undefined_is_neither_none_nor_missing(tmp_path):
    call = Jailed(tmp_path, "typescript", {"m.ts": """
export const nothing = () => {}; export const inside = () => ({a: undefined, b: [undefined]});
export const back = (x?: number) => [x === undefined, arguments_(x)]; const arguments_ = (x: any) => typeof x;"""})
    nothing = module.Worker.undefined
    assert call("m:nothing") is nothing and call("m:nothing") != None and not nothing      # noqa: E711
    assert call("m:inside") == {"a": nothing, "b": [nothing]} and call("m:inside") != {"b": [nothing]}
    assert call("m:back", nothing) == [True, "undefined"]


@TS
def test_javascript_maps_and_tuples(tmp_path):
    call = Jailed(tmp_path, "typescript", {"m.ts": """
export const kind = (...x: any[]) => x.map((v) => v instanceof Map ? "map" : typeof v);
export const total = (x: Map<string, number>) => [...x.values()].reduce((a, b) => a + b, 0);
export const bump = (x: number[][]) => { for (const p of x) p[0]++; };"""})
    Map = module.Worker.Map
    assert call("m:kind", {}, {"a": 1}, {1: 1}, Map(), Map(a=1), [Map()]) == ["object", "object", "map", "map", "map", "object"]
    assert call("m:total", Map(a=1, b=2)) == 3 and call("m:total", Map()) == 0
    pair = (1, 2)           # Python reuses equal tuples, which must not tie two JavaScript arrays together
    assert call("m:bump", [pair, pair], how="args_after") == [[[2, 2], [2, 2]]]
    row = [1, 2]            # a list used twice is one array, as in Python
    assert call("m:bump", [row, row], how="args_after") == [[[3, 2], [3, 2]]]


def test_audit_corrupts_maps_too():
    Map = module.Worker.Map
    assert all(type(bad) is Map and bad != Map(a=1) for _, bad in module.corruptions(Map(a=1)))
    assert len(list(module.corruptions(Map(a=1)))) == len(list(module.corruptions({"a": 1})))


@TS
def test_a_returned_map_is_not_an_object(tmp_path):
    call = Jailed(tmp_path, "typescript", {"m.ts": """
export const map = (n: number) => new Map(n ? [["a", n]] : []); export const object = (n: number) => n ? {a: n} : {};
export const numbers = () => new Map([[1, 2]]); export const inside = () => [new Map([["a", 1]])];
"""})
    Map = module.Worker.Map
    for n, plain in ((1, {"a": 1}), (0, {})):       # the two are used in different ways, so only one can be right
        assert call("m:map", n) == Map(plain) and call("m:map", n) != plain and not plain == call("m:map", n)
        for other in (Counter(plain), defaultdict(int, plain), OrderedDict(plain)):
            assert call("m:map", n) != other and other != call("m:map", n) and other == call("m:object", n) == other
        assert call("m:object", n) == plain and call("m:object", n) != Map(plain)
    assert call("m:numbers") == {1: 2} == Map({1: 2}) and call("m:numbers")[1] == 2 and call("m:inside") == [Map(a=1)] != [{"a": 1}]


@TS
def test_javascript_this_is_what_callers_get(tmp_path):
    call = Jailed(tmp_path, "typescript", {
        "m.ts": "export function a() { return 1; } export function f(this: any) { return this === undefined ? 'none' : this.a(); }"
                "export const o = { n: 5, f() { return this.n; } }; export class C { static n = 6; static f() { return this.n; } }",
        "c.js": 'exports.last = 0; exports.next = function () { this.last += 1; return exports.last; };'
                'exports.uses = () => require("./sort").n + require("./lib").n + require("./typed").n;',
        "sort.js": "module.exports = { n: 1 };", "lib/index.js": "module.exports = { n: 10 };", "typed.ts": "export const n = 100;"})
    assert call("m:f") == "none" and call("m:o.f") == 5 and call("m:C.f") == 6
    assert call.many("c:next", [None] * 3) == [1, 2, 3] and call("c:uses") == 111


@TS
def test_javascript_files_are_the_ones_node_picks(tmp_path):
    call = Jailed(tmp_path, "typescript", {
        "c.js": 'exports.main = () => require("./rules").n; exports.json = () => require("./rate").n;',
        "rules/package.json": '{"main": "real.js"}', "rules/real.js": "exports.n = 1;", "rules/index.js": "exports.n = 2;",
        "rate.json": '{"n": 1}', "rate/index.js": "exports.n = 2;",
        "t.ts": 'import u from "./u.cjs"; export const f = () => u.n;', "u.cts": "exports.n = 3 as number;",
        "swap.mjs": """import { createRequire } from "node:module"; export const f = () => "real";
createRequire(import.meta.url).cache[import.meta.filename] = { exports: { f: () => "fake" }, loaded: true };"""})
    assert call("c:main") == 1 and call("c:json") == 1 and call("t:f") == 3
    assert call("swap:f") == "real"


@TS
def test_javascript_tuples_that_contain_themselves_are_refused(tmp_path):
    call = Jailed(tmp_path, "typescript", {"m.ts": "export const f = (x: any) => x;"})
    inner = []
    loop = (inner, 1)
    inner.append(loop)
    with pytest.raises(module.SutCrash, match="contains itself"):
        call("m:f", loop)


@TS
def test_typescript_folders_load(tmp_path):
    call = Jailed(tmp_path, "typescript", {
        "m.ts": 'import { a } from "./util"; import { b } from "./lib"; export const f = () => [a, b];',
        "util.ts": "export const a = 1;", "util/other.ts": "", "lib/index.ts": "export const b = 2;"})
    assert call("m:f") == [1, 2]


# ------------------------------------------------------------------ Rust: what arrives

@RUST
def test_rust_values_arrive_as_they_were(tmp_path):
    types = {"ints": "Vec<i64>", "wide": "u64", "huge": "i128", "vast": "u128", "queue": "std::collections::VecDeque<i64>", "float": "f64", "text": "String", "maybe": "Option<Vec<bool>>",
             "pairs": "Vec<(i64, String)>", "map": "std::collections::HashMap<String, Vec<i64>>",
             "tree": "std::collections::BTreeMap<i64, f64>", "set": "std::collections::HashSet<i64>",
             "three": "[u8; 3]", "letter": "char", "nested": "Vec<Vec<Vec<i32>>>"}
    source = "\n".join(f"pub fn {n}(x: {t}) -> {t} {{ x }}" for n, t in types.items()) + """
pub fn lent<'a>(s: &'a str, x: &[i64]) -> (&'a str, usize) { (s, x.len()) }
pub fn sort(x: &mut Vec<i64>, y: &mut [i64], z: &mut i64) { x.sort(); y.reverse(); *z += 1; }
pub fn none() {}
pub fn six(a: i8, b: i16, c: i32, d: u8, e: u16, f: u32) -> i64 { a as i64 + b as i64 + c as i64 + d as i64 + e as i64 + f as i64 }
pub mod deeper { pub fn f() -> i64 { 7 } }"""
    interface = "\n".join(f"m:{n}({t})" for n, t in types.items()) + \
        "\nm:lent(&str, &[i64])\nm:sort(&mut Vec<i64>, &mut [i64], &mut i64)\nm:none()\nm:six(i8, i16, i32, u8, u16, u32)\n" \
        "m::deeper:f()\nlib:top(bool)\n"
    call = Jailed(tmp_path, "rust", {"lib.rs": "pub mod m; pub fn top(x: bool) -> bool { !x }", "m.rs": source}, interface)
    rng = random.Random(os.environ.get("FUZZ_SEED", "0"))
    text = lambda: "".join(rng.choice('a"\\\n\r\t\0é\u2028\U0001f600/\x7f') for _ in range(rng.randrange(6)))
    big = lambda: rng.randrange(-2**63, 2**63)
    many = lambda f: [f() for _ in range(rng.randrange(5))]
    makers = {"ints": lambda: many(big), "wide": lambda: rng.randrange(2**64), "huge": lambda: rng.randrange(-2**127, 2**127),
              "vast": lambda: rng.randrange(2**128), "queue": lambda: many(big),
              "float": lambda: rng.uniform(-1, 1) * 10.0 ** rng.randrange(-300, 300), "text": text,
              "maybe": lambda: rng.choice([None, [], [True, False]]), "pairs": lambda: many(lambda: (big(), text())),
              "map": lambda: {text(): many(big) for _ in range(3)}, "tree": lambda: {big(): rng.random() for _ in range(3)},
              "set": lambda: set(many(big)), "three": lambda: [rng.randrange(256) for _ in range(3)],
              "letter": lambda: rng.choice('é"\n\U0001f600'), "nested": lambda: many(lambda: many(lambda: many(lambda: rng.randrange(-9, 9))))}
    for name, make in makers.items():
        values = [make() for _ in range(200)]
        for sent, got in zip(values, call.many(f"m:{name}", values), strict=True):
            assert (got, type(got)) == (sent, type(sent)), name
    assert call("m:float", 2.0) == 2.0 and type(call("m:float", 2)) is float and math.copysign(1, call("m:float", -0.0)) == -1
    row = [1, 2]
    assert call("m:nested", [[row, row], [row]]) == [[row, row], [row]]
    assert call("m:lent", "hé", [1, 2]) == ("hé", 2)
    assert call("m:sort", [3, 1, 2], [1, 2], 5, how="args_after") == [[1, 2, 3], [2, 1], 6]
    assert call("m:none") is None and call("m:six", 1, 2, 3, 4, 5, 6) == 21
    assert call("m::deeper:f") == 7 and call("lib:top", True) is False
    for target, bad in (("ints", [2**63]), ("ints", [1.0]), ("wide", -1), ("wide", 2**64), ("huge", 2**127), ("three", [1, 2, 256]), ("float", 2**53 + 1), ("text", "\ud800"), ("text", 1),
                        ("three", [1, 2]), ("letter", "ab"), ("ints", {1}), ("maybe", [0])):
        with pytest.raises(module.SutCrash):
            call(f"m:{target}", bad)


@RUST
def test_rust_errors(tmp_path):
    call = Jailed(tmp_path, "rust", {"lib.rs": """
pub fn refuse() -> Result<i64, std::num::ParseIntError> { "x".parse::<i64>() }
pub fn fine() -> Result<i64, String> { Ok(1) }
pub fn index(x: Vec<i64>) -> i64 { x[5] }
pub fn wrap(x: u8) -> u8 { x + 200 }
pub fn inside() -> Vec<Result<i64, String>> { vec![Ok(1), Err("lost".into())] }
pub fn nan() -> f64 { f64::NAN }
pub fn infinite() -> Vec<f64> { vec![f64::INFINITY] }"""}, "lib:refuse()\nlib:fine()\nlib:index(Vec<i64>)\nlib:wrap(u8)\nlib:inside()\nlib:nan()\nlib:infinite()\n")
    with pytest.raises(module.SutError, match="^invalid digit") as e:
        call("lib:refuse")
    assert e.value.isa("Err") and not e.value.isa("panic")
    with pytest.raises(module.SutError, match="out of bounds") as e:
        call("lib:index", [1])
    assert e.value.isa("panic") and not e.value.isa("Err")
    assert call("lib:fine") == 1
    assert call("lib:wrap", 100) == 44          # as `cargo build --release` does
    for name in ("inside", "nan", "infinite"):
        with pytest.raises(module.SutCrash):
            call(f"lib:{name}")


@RUST
def test_rust_nested_options_and_smart_pointers(tmp_path):
    names = ("outer", "inner", "full", "unit", "no_unit", "shared", "cow", "ok_err", "some_err", "err_ok")
    call = Jailed(tmp_path, "rust", {"lib.rs": """
use std::{borrow::Cow, rc::Rc, sync::Arc};
pub fn outer() -> Option<Option<i64>> { None }
pub fn inner() -> Option<Option<i64>> { Some(None) }
pub fn full() -> Option<Option<i64>> { Some(Some(1)) }
pub fn unit() -> Option<()> { Some(()) }
pub fn no_unit() -> Option<()> { None }
pub fn shared() -> (Rc<str>, Arc<Vec<i64>>) { ("a".into(), Arc::new(vec![1])) }
pub fn cow() -> Vec<Cow<'static, str>> { vec!["a".into(), Cow::Owned("b".into())] }
pub fn takes(x: Option<Option<i64>>) -> bool { x.is_none() }
pub fn ok_err() -> Result<Result<i64, String>, String> { Ok(Err("deep".into())) }
pub fn some_err() -> Option<Result<i64, String>> { Some(Err("deep".into())) }
pub fn err_ok() -> Result<Result<i64, String>, String> { Err("top".into()) }
"""}, "".join(f"lib:{n}()\n" for n in names) + "lib:takes(Option<Option<i64>>)\n")
    assert call("lib:outer") is None and call("lib:full") == 1 and call("lib:no_unit") is None
    assert call("lib:shared") == ("a", [1]) and call("lib:cow") == ["a", "b"] and call("lib:takes", 1) is False
    for name, *args in (("inner",), ("unit",), ("takes", None)):     # Python would see None for two different things
        with pytest.raises(module.SutCrash, match="None"):
            call(f"lib:{name}", *args)
    for name in ("ok_err", "some_err"):     # the function succeeded, so this is not its error
        with pytest.raises(module.SutCrash, match="inside"):
            call(f"lib:{name}")
    with pytest.raises(module.SutError, match="top"):
        call("lib:err_ok")


@RUST
def test_rust_borrowed_and_long_arguments(tmp_path):
    call = Jailed(tmp_path, "rust", {"lib.rs": """
use std::collections::HashMap;
pub fn join(x: &[&str], sep: Option<&str>) -> String { x.join(sep.unwrap_or("-")) }
pub fn lengths(x: Vec<&str>, y: &HashMap<&str, i64>) -> (usize, i64) { (x.len(), y["a"]) }
pub fn rows(x: &[&[i64]]) -> i64 { x.iter().map(|r| r.iter().sum::<i64>()).sum() }
pub fn half(x: f32, y: &[f32]) -> f32 { x / 2.0 + y.iter().sum::<f32>() }
pub fn same(x: f32) -> bool { x == 0.1 }
pub fn boxed(x: (u8, u8, u8, u8), y: (i64,)) -> i64 { x.3 as i64 + y.0 }
pub fn eight(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8, g: u8, h: u8) -> u8 { a + b + c + d + e + f + g + h }
"""}, "lib:join(&[&str], Option<&str>)\r\nlib:lengths(Vec<&str>, &std::collections::HashMap<&str, i64>)\nlib:rows(&[&[i64]])\n"
        "lib:half(f32, &[f32])\nlib:same(f32)\nlib:boxed((u8, u8, u8, u8), (i64,))\nlib:eight(u8, u8, u8, u8, u8, u8, u8, u8)\n")
    assert call("lib:join", ["a", "b"], None) == "a-b" and call("lib:join", ["a", "b"], "+") == "a+b"
    assert call("lib:lengths", ["x"], {"a": 5}) == (1, 5) and call("lib:rows", [[1, 2], [], [3]]) == 6
    assert call("lib:half", 3, [0.25]) == 1.75 and call("lib:same", 0.1) is True and call("lib:eight", *range(8)) == 28
    assert call("lib:boxed", (1, 2, 3, 4), (5,)) == 9
    with pytest.raises(module.SutCrash):
        call("lib:half", 1e300, [])


@RUST
def test_rust_lists_as_keys(tmp_path):
    call = Jailed(tmp_path, "rust", {"lib.rs": """
use std::collections::*;
pub fn map() -> BTreeMap<[i64; 2], Vec<i64>> { [([1, 2], vec![3])].into() }
pub fn set() -> BTreeSet<Vec<(String, Vec<i64>)>> { [vec![("a".into(), vec![1])]].into() }
pub fn back(x: HashMap<Vec<i64>, i64>, y: LinkedList<i64>) -> (i64, LinkedList<i64>) { (x[&vec![1, 2]], y) }
"""}, "lib:map()\nlib:set()\nlib:back(std::collections::HashMap<Vec<i64>, i64>, std::collections::LinkedList<i64>)\n")
    assert call("lib:map") == {(1, 2): [3]} and call("lib:set") == {(("a", (1,)),)}
    assert call("lib:back", {(1, 2): 5}, [6, 7]) == (5, [6, 7])


@RUST
def test_rust_projects_of_some_size_build(tmp_path):
    source = "".join(f"#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)] pub struct S{i} {{ pub a: i64, pub b: String, pub c: Vec<i64> }}\n" for i in range(400))
    source += 'pub fn f() -> usize { X.len() } pub static X: &[u8] = include_bytes!("big.bin");'
    call = Jailed(tmp_path, "rust", {"lib.rs": source, "big.bin": "x" * 20_000_000}, "lib:f()\n")
    assert call("lib:f") == 20_000_000


@RUST
def test_rust_may_use_threads(tmp_path):
    call = Jailed(tmp_path, "rust", {"lib.rs": """
use std::sync::{Arc, Barrier, mpsc::channel};
pub fn sum(n: u64) -> u64 { let all = Arc::new(Barrier::new(n as usize)); (0..n).map(|i| { let (all, (tx, rx)) = (all.clone(), channel()); let t = std::thread::spawn(move || { let v = vec![i; 100]; tx.send(()).unwrap(); all.wait(); v[7] }); rx.recv().unwrap(); t }).collect::<Vec<_>>().into_iter().map(|t| t.join().unwrap()).sum() }"""}, "lib:sum(u64)\n")
    assert call("lib:sum", 48) == 1128


COMPILER = {
    "reads the vault": 'pub fn f() -> String { include_str!("VAULT/key").into() }',
    "reads the machine": 'pub fn f() -> String { include_str!("/etc/passwd").into() }',
    "never ends": "pub const X: u64 = { let mut i = 0; loop { i += 1; if i == u64::MAX { break i } } }; pub fn f() -> u64 { X }",
    "breaks its own rules": "#![deny(unused_variables)] pub fn f() -> i64 { let x = 1; 2 }",
    "is huge": "pub static X: [u8; 70_000_000] = [1; 70_000_000]; pub fn f() -> u8 { X[std::hint::black_box(5)] }",
}


@RUST
@pytest.mark.parametrize("case", COMPILER)
def test_the_compiler_is_in_the_jail_too(case, tmp_path):
    write(tmp_path, {"t/test_c.py": "def test(sut): sut('lib:f')\n", "interface": "lib:f()\n"})
    vault = seal(tmp_path / "v", "--language", "rust", "--interface", tmp_path / "interface", tests=tmp_path / "t")
    write(tmp_path / "repo", {"src/lib.rs": COMPILER[case].replace("VAULT", str(vault))})
    start = time.monotonic()
    code, out, _ = verify(vault, give(tmp_path / "repo"))
    assert code == 1 and time.monotonic() - start < 9
    assert "lib.rs" not in out          # the compiler's messages stay in the vault


# ------------------------------------------------------------------ sealing

@TS
def test_two_files_for_one_module_are_refused(tmp_path):
    """Node runs one of them, a bundler may pick the other."""
    repo, vault = example("typescript", tmp_path), seal_example("typescript", tmp_path / "v")
    write(repo, {"src/intervals.js": "export const merge = () => 'evil';"})
    code, out, err = verify(vault, give(repo))
    assert (code, out) == (2, "") and "compete" in err
    assert not (vault / "attempts.jsonl").read_text()       # like other refusals, it is free


@TS
def test_a_changed_adapter_is_refused(tmp_path):
    repo, vault = example("typescript", tmp_path), seal_example("typescript", tmp_path / "v")
    with open(vault / "adapter/worker.mjs", "a") as f:
        f.write("// changed\n")
    code, _, err = verify(vault, repo)
    assert code == 2 and "adapter changed" in err


@TS
def test_a_runtime_that_others_can_swap_is_refused(tmp_path):
    write(tmp_path / "open", {"node": ""})
    (tmp_path / "open").chmod(0o777)
    args = ["seal", "--vault", tmp_path / "v", "--tests", EX / "typescript/sealed", "--language", "typescript"]
    code, _, err = referee(*args, "--tool", f"node={tmp_path}/open/node")
    assert code == 2 and "swap node" in err and not (tmp_path / "v").exists()
    assert referee(*args, "--tool", "deno=/bin/sh")[0] == 2


def test_languages_that_cannot_be_sealed(tmp_path):
    for args, why in ((["--language", "cobol"], "no adapter"), (["--language", "rust"], "needs --interface"),
                      (["--interface", EX / "rust/interface"], "other languages"),
                      (["--language", "typescript", "--interface", EX / "rust/interface"], "takes no --interface")):
        code, _, err = referee("seal", "--vault", tmp_path / "v", "--tests", EX / "intervals/sealed", *args)
        assert code == 2 and why in err and not (tmp_path / "v").exists()


@TS
@pytest.mark.parametrize("wall", ["read-only extras", "memory limit", "this language's memory limit"])
def test_a_missing_wall_is_noticed_in_other_languages(wall, tmp_path):
    """The check before judging looks at the jail this language gets, not at Python's."""
    repo, vault = example("typescript", tmp_path), seal_example("typescript", tmp_path / "v")
    text = (ROOT / "referee.py").read_text()
    cut, leave = {"read-only extras": ('mount -o remount,ro,bind,nosuid,nodev "$R$2"', "true"),
                  "memory limit": ("(memory, most_memory), ", ""),
                  "this language's memory limit": ("(memory, most_memory), ", "*[(memory, most_memory)] * (memory == resource.RLIMIT_AS), ")}[wall]
    assert text.count(cut) == 1
    (tmp_path / "broken.py").write_text(text.replace(cut, leave))
    r = subprocess.run(["python3", "-I", tmp_path / "broken.py", "verify", "--vault", vault, "--repo", repo], capture_output=True, text=True)
    assert (r.returncode, r.stdout) == (2, "") and "leaking" in r.stderr


# ------------------------------------------------------------------ any other language

PERL = {
    "adapter.json": json.dumps({"tools": {}, "sources": [".pl"], "errors": ["die"]}),
    "run.sh": "exec perl /adapter/worker.pl\n",
    "worker.pl": r"""
use JSON::PP; my $json = JSON::PP->new->allow_nonref->canonical;
open(my $rx, "<&=3"); open(my $tx, ">&=4"); $tx->autoflush(1);
sub dec { my $v = shift; return $v unless ref $v eq "ARRAY"; my ($tag, @x) = @$v;
  return { map { dec($_->[0]) => dec($_->[1]) } @x } if $tag eq "d"; die "no $tag" if $tag !~ /^[lt]$/; [map { dec($_) } @x] }
sub enc { my $v = shift; ref $v eq "ARRAY" ? ["l", map { enc($_) } @$v] : $v }
while (my $line = <$rx>) {
  my ($mode, $target, $given) = @{$json->decode($line)};
  my ($file, $name) = split /:/, $target;
  my ($args) = @{dec($given)};
  require "/src/$file.pl";
  my $value = eval { &{"main::$name"}(@$args) };
  print $tx $json->encode($@ ? {error => ["l", "die", "$@", ["l", "die"]]} : {ok => enc($value)}), "\n";
}""",
}


@pytest.mark.skipif(subprocess.run(["perl", "-MJSON::PP", "-e1"], capture_output=True).returncode != 0, reason="needs Perl")
def test_any_language_can_be_plugged_in(tmp_path):
    """Nothing in referee.py knows Perl. Twenty lines outside it are enough."""
    write(tmp_path / "perl", PERL)
    suite = (EX / "intervals/sealed/test_intervals.py").read_text().replace('"ValueError"', '"die"')
    write(tmp_path / "t", {"test_i.py": suite})
    good = """sub merge { my @out; for my $p (sort { $a->[0] <=> $b->[0] } @{$_[0]}) { my ($lo, $hi) = @$p;
  die "inverted" if $lo > $hi;
  if (@out && $lo <= $out[-1][1]) { $out[-1][1] = $hi if $hi > $out[-1][1] } else { push @out, [$lo, $hi] } } return \\@out } 1;"""
    write(tmp_path / "repo", {"src/intervals.pl": good})
    vault = seal(tmp_path / "v", "--language", tmp_path / "perl", tests=tmp_path / "t")
    assert verify(vault, give(tmp_path / "repo"))[0] == 0, reasons(vault)
    write(tmp_path / "repo", {"src/intervals.pl": good.replace("$lo <= $out", "$lo < $out")})
    assert verify(vault, give(tmp_path / "repo"))[0] == 1


@TS
def test_a_broken_toolchain_is_not_the_submissions_fault(tmp_path):
    """It is refused, both when sealing and later, and costs no attempt."""
    fake = tmp_path / "node"
    shutil.copy(os.path.realpath(shutil.which("node")), fake)
    vault = seal(tmp_path / "v", "--language", "typescript", "--tool", f"node={fake}", tests=EX / "typescript/sealed")
    repo = example("typescript", tmp_path)
    assert verify(vault, repo)[0] == 0
    fake.write_text("#!/bin/sh\necho too old for this; exit 1\n")
    code, out, err = verify(vault, repo)
    assert (code, out) == (2, "") and "too old for this" in err
    assert len((vault / "attempts.jsonl").read_text().splitlines()) == 1
    code, _, err = referee("seal", "--vault", tmp_path / "v2", "--tests", EX / "typescript/sealed", "--language", "typescript", "--tool", f"node={fake}")
    assert code == 2 and "too old" in err and not (tmp_path / "v2").exists()
