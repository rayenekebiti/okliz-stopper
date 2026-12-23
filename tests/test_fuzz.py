"""Random inputs by the thousand, for the two parts where one wrong case is a hole:
values crossing the wall, and hashing a source tree. Only the last test needs root.
On failure the seed is printed; rerun with FUZZ_SEED=<seed>."""
import builtins, copy, importlib.util, json, os, random, shutil
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("referee", Path(__file__).resolve().parent.parent / "referee.py")
referee = importlib.util.module_from_spec(spec)
spec.loader.exec_module(referee)
SEED = os.environ.get("FUZZ_SEED") or os.urandom(4).hex()


@pytest.fixture
def rnd(request):
    print("FUZZ_SEED =", SEED)
    return random.Random(f"{SEED}:{request.node.name}")


def scalar(r):
    if r.random() < 0.1:        # text from the ranges where encodings go wrong
        return "".join(chr(r.choice([r.randrange(0xD7F0, 0xE010), r.randrange(0x110000), r.randrange(128)]))
                       for _ in range(r.randrange(4)))
    return r.choice([None, True, False, 0, -1, r.randrange(-10**30, 10**30), r.random(), -0.0, 1e-300,
                     r.uniform(-1e18, 1e18), "", " x ", "é\ud800\n", "a\r\nb\0\t", "e\u0301\u212a", "l", "r", str(r.random())])


def value(r, depth, made):
    """Any allowed value, often reusing a container that is already in the structure."""
    if made and r.random() < 0.2:
        return r.choice(made)
    if depth == 0 or r.random() < 0.3:
        return scalar(r)
    kind = r.choice("ltsd")
    n = r.randrange(4)
    if kind == "s":
        out = {scalar(r) for _ in range(n)}
    elif kind == "d":
        out = {}
        made.append(out)
        out.update({r.choice([scalar(r), (scalar(r), 1)]): value(r, depth - 1, made) for _ in range(n)})
        return out
    elif kind == "l":
        out = []
        made.append(out)
        out.extend(value(r, depth - 1, made) for _ in range(n))
        return out
    else:
        out = tuple(value(r, depth - 1, made) for _ in range(n))
    if out:                 # Python itself shares the empty tuple, so its identity means nothing
        made.append(out)
    return out


def same(a, b, pairs):
    """Equal in type, value and shape: containers shared on one side are shared on the other."""
    if type(a) is not type(b):
        return False
    if type(a) not in (list, tuple, set, dict):
        return repr(a) == repr(b)
    if a == () == b:
        return True
    if id(a) in pairs or id(b) in pairs.values():
        return pairs.get(id(a)) == id(b)
    pairs[id(a)] = id(b)
    if type(a) is set:
        return sorted(map(repr, a)) == sorted(map(repr, b))
    if type(a) is dict:
        a, b = [x for kv in a.items() for x in kv], [x for kv in b.items() for x in kv]
    return len(a) == len(b) and all(same(x, y, pairs) for x, y in zip(a, b))


def has_tuple_inside_itself(v, path=(), done=None):
    """A tuple met again while still being read. It cannot be rebuilt, so the referee refuses it."""
    done = {} if done is None else done
    if type(v) not in (list, tuple, set, dict):
        return False
    if id(v) in done:
        return type(v) is tuple and any(v is x for x in path)
    done[id(v)] = v
    parts = [x for kv in v.items() for x in kv] if type(v) is dict else v
    return any(has_tuple_inside_itself(x, (*path, v), done) for x in parts)


def test_values_survive_the_crossing(rnd):
    for _ in range(20_000):
        v = value(rnd, 4, [])
        sent = json.loads(json.dumps(referee.enc(v)))
        if has_tuple_inside_itself(v):
            with pytest.raises(ValueError, match="bad reference"):
                referee.dec(sent)
        else:
            assert same(v, referee.dec(sent), {}), repr(v)


def test_garbage_replies_never_crash_the_judge(rnd):
    """A hostile reply must decode to plain data or raise one of the errors the judge expects."""
    def junk(depth):
        if depth == 0 or rnd.random() < 0.3:
            return rnd.choice(["l", "t", "s", "d", "r", "u", 0, 1, -1, 5, 10**9, 10**30, None, 1.5, True, "x", {}, []])
        return [rnd.choice(["l", "t", "s", "d", "r", "u", "x", 0, []]), *(junk(depth - 1) for _ in range(rnd.randrange(4)))]
    for _ in range(50_000):
        try:
            referee.dec(junk(4))
        except (ValueError, LookupError, TypeError, RecursionError):
            pass


def test_different_trees_never_share_a_hash(rnd, tmp_path):
    names = ["a", "A", "a.py", "b", "a b", "a\nb", "dir", ".x", "é", "e\u0301", "K", "\u212a"]
    seen = {}
    for i in range(1500):
        root = tmp_path / "t"
        root.mkdir()
        tree = {}
        for _ in range(rnd.randrange(1, 5)):
            path = Path(*(rnd.choice(names) for _ in range(rnd.randrange(1, 4))))
            try:
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                if rnd.random() < 0.25:
                    (root / path).mkdir(exist_ok=True)
                else:
                    (root / path).write_text(rnd.choice(["", "x", "y", "dir"]))
                    (root / path).chmod(rnd.choice([0o644, 0o755]))
            except (FileExistsError, IsADirectoryError, NotADirectoryError):
                pass
        for p in root.rglob("*"):
            tree[str(p.relative_to(root))] = "dir" if p.is_dir() else (p.read_text(), p.stat().st_mode & 0o111)
        tree = repr(sorted(tree.items()))
        try:
            digest = referee.snapshot(root, tmp_path / "out")
        except referee.Refused:
            digest = None                           # a tree with no files at all
        shutil.rmtree(root)
        shutil.rmtree(tmp_path / "out", ignore_errors=True)
        if digest:
            assert seen.setdefault(digest, tree) == tree
            assert seen.setdefault(tree, digest) == digest


STEPS = '''
def run(steps, *args, **kwargs):
    """A random little program: each step works on values made so far, given ones included."""
    pool = [*args, *kwargs.values(), [], {}]
    for op, i, j in steps:
        a, b = pool[i % len(pool)], pool[j % len(pool)]
        if op == "append": a.append(b)
        elif op == "extend": a.extend(b if type(b) is not set else [])      # set order is arbitrary
        elif op == "add": pool.append(a + b)
        elif op == "store": a[b] = b
        elif op == "get": pool.append(a[b])
        elif op == "pop" and type(a) is not set: pool.append(a.pop())
        elif op == "pair": pool.append((a, b))
        elif op == "list": pool.append([a, a, b])
        elif op == "text": pool.append(f"{a!s:.40}" if type(a) in (str, int, float) else "?")
        elif op == "clear": a.clear()
        elif op == "number": pool.append(float(a))
        elif op == "raise": raise ERRORS[i % len(ERRORS)](b * 300 if type(b) is str else b if type(b) is int else "x")
        elif op == "return": return a
    return pool[-1]

import builtins
class Mine(LookupError): pass
class Two(ValueError, KeyError): pass
class Liar(type):
    __mro__ = property(lambda c: (builtins.ValueError, builtins.OSError))
    __eq__ = lambda a, b: True
    __hash__ = lambda c: hash(builtins.ValueError)
class Lies(Exception, metaclass=Liar): pass
class Hides(KeyError, metaclass=Liar): pass
class TypeError(Exception): pass            # only looks like the real one
ERRORS = [ValueError, KeyError, OSError, StopIteration, SystemExit, Mine, Two, Lies, Hides, TypeError]
'''


def outcome(call, error):
    try:
        return "ok", call()
    except error as e:
        return "error", e


@pytest.mark.skipif(os.geteuid() != 0, reason="starts a sandbox")
def test_random_programs_act_the_same_inside_and_outside(rnd, tmp_path):
    """The real question behind every encoding test: can a caller tell the sandbox is there?"""
    tmp_path.chmod(0o755)
    (tmp_path / "steps.py").write_text(STEPS)
    exec(STEPS, module := {"__name__": "steps"})
    ops = ["append", "extend", "add", "store", "get", "pop", "pair", "list", "text", "clear", "number", "raise", "return"]
    worker = referee.Worker(tmp_path)
    seen = {"ok": 0, "error": 0}
    try:
        for _ in range(6000):
            made = []
            args = [value(rnd, 2, made) for _ in range(rnd.randrange(4))]
            kwargs = {k: value(rnd, 2, made) for k in "xy"[:rnd.randrange(3)]}
            if has_tuple_inside_itself([args, kwargs]):
                continue
            steps = [(rnd.choice(ops), rnd.randrange(20), rnd.randrange(20)) for _ in range(rnd.randrange(6))]
            context = f"{steps} {args} {kwargs}"
            for after in (False, True):
                mine, kw = copy.deepcopy((args, kwargs))
                given = (steps, *mine)
                kind, want = outcome(lambda: module["run"](*given, **kw), (Exception, SystemExit))
                if after and kind == "ok":
                    want = given
                call = worker.args_after if after else worker
                try:
                    got_kind, got = outcome(lambda: call("steps:run", steps, *args, **kwargs), referee.SutError)
                except referee.SutCrash:
                    assert kind == "ok" and has_tuple_inside_itself(want), context
                    worker.close()                      # one crash ends a worker
                    worker = referee.Worker(tmp_path)
                    continue
                assert got_kind == kind, context
                if kind == "ok":
                    assert same(want, got, {}), context
                else:
                    assert str(got) == str(want) and got.type.split(".")[-1] == type(want).__name__, context
                    assert all(got.isa(n) == isinstance(want, getattr(builtins, n)) for n in ("ValueError", "KeyError", "LookupError", "OSError",
                                                                     "TypeError", "AttributeError", "SystemExit")), context
                seen[kind] += 1
    finally:
        worker.close()
    assert min(seen.values()) > 1000, seen          # both kinds of outcome were really exercised
