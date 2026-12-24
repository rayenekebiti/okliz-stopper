#!/usr/bin/env -S python3 -I
"""referee: judge agent-written code without ever executing it in the judge.

  seal    copy a trusted test suite into a private vault
  audit   mutate known-good code and report which mutants the suite misses
  verify  judge a submission, print a signed receipt
  check   confirm a receipt is genuine and matches the code you are about to merge

Invariant: agent code runs only in the sandboxed worker. The judge holds the
tests, the expected values and the key, and receives nothing but JSON back.
"""
import argparse, ast, builtins, copy, fcntl, hashlib, hmac, json, math, os, random, re, resource, secrets
import select, shutil, signal, stat, subprocess, sys, tempfile, time
from pathlib import Path

import pytest

MAX_REPLY = 1 << 20
MAX_BUILD = 64 << 20
MAX_FILES, MAX_BYTES, MAX_DEPTH = 10_000, 64 << 20, 64
ADAPTERS = Path(__file__).resolve().parent / "adapters"
CACHES = {"__pycache__", ".pytest_cache"}
# Python prefers some of these over the .py beside them, and which one it picks depends on
# the interpreter version, so what we judge might not be what later runs. Refuse, never skip.
UNJUDGEABLE = (".pyc", ".pyo", ".pyd", ".so", ".pth")


class Refused(Exception):
    """The referee cannot give a trustworthy answer. Never treated as a pass."""


# ---------------------------------------------------------------- sandbox

# Runs on both sides of the wall. Every container is tagged, so tuples, sets and non-string keys
# arrive as what they were, and anything but plain built-in data is an error, not a guess. A
# container met twice is sent as a reference, so `[[0] * 3] * 3` still shares one row on arrival.
CODEC = r"""
import collections
class Undefined:            # JavaScript's, which is not the same as None
    def __bool__(self): return False
    def __repr__(self): return "undefined"
undefined = Undefined()
class Map(collections.UserDict):    # JavaScript's too. Dicts with text keys, or none, are its objects
    __hash__ = None
    def __repr__(self): return f"Map({self.data!r})"
    def __eq__(self, other):        # not a dict, or a Counter on the left would decide this instead
        if type(other) is Map: return self.data == other.data
        return isinstance(other, dict) and self.data == other and not all(type(k) is str for k in self)
def enc(v, seen=None):
    t = type(v)             # compared with `is`: a metaclass can make == say yes to anything
    if v is None or t is bool or t is int or t is float: return v
    if v is undefined: return ["v"]
    if t is str:            # JSON would merge two surrogate halves into one character
        return ["u", *map(ord, v)] if any("\ud800" <= c <= "\udfff" for c in v) else v
    seen = {} if seen is None else seen
    if id(v) in seen: return ["r", seen[id(v)]]
    if t is not list and t is not tuple and t is not set and t is not dict and t is not Map:
        raise TypeError(f"{t.__name__} is not plain data")
    seen[id(v)] = len(seen)
    if t is dict or t is Map: return ["d" if t is dict else "m", *([enc(k, seen), enc(x, seen)] for k, x in v.items())]
    return ["l" if t is list else "t" if t is tuple else "s", *[enc(x, seen) for x in v]]
def dec(v, made=None):
    if type(v) is not list:
        if type(v) is dict: raise ValueError("untagged data")
        return v
    made = [] if made is None else made
    tag, *rest = v
    if tag == "u":
        if not all(type(c) is int and 0 <= c < 0x110000 for c in rest): raise ValueError("bad text")
        return "".join(map(chr, rest))
    if tag == "v": return undefined
    if tag == "r":
        if type(rest[0]) is not int or made[rest[0]] is None: raise ValueError("bad reference")
        return made[rest[0]]
    out = {"l": list, "t": tuple, "s": set, "d": dict, "m": Map}[tag]()
    slot = len(made)
    made.append(None if tag == "t" else out)
    if tag == "l": out.extend(dec(x, made) for x in rest)
    elif tag == "s": out.update(dec(x, made) for x in rest)
    elif tag in ("d", "m"): out.update((dec(k, made), dec(x, made)) for k, x in rest)
    else: made[slot] = out = tuple([dec(x, made) for x in rest])
    if len(out) != len(rest): raise ValueError("items merged")      # say 1 and true, from JavaScript
    return out
"""
exec(CODEC)

WORKER = CODEC + r"""
import builtins, importlib, json, os, sys
def main():         # locals, so careless code cannot disturb them through __main__
    real = [c for c in vars(builtins).values() if isinstance(c, type)]
    def is_real(c): return any(c is r for r in real)
    rx, tx = os.fdopen(os.dup(0), "rb"), os.fdopen(os.dup(1), "wb")
    null = os.open("/dev/null", os.O_RDWR)
    for fd in (0, 1, 2): os.dup2(null, fd)
    sys.set_int_max_str_digits(0)
    sys.path.insert(0, "/src")
    for line in rx:
        mode, target, given = json.loads(line)
        args, kwargs = dec(given)           # decoded together, so they can share containers
        mod, _, name = target.partition(":")
        fn = importlib.import_module(mod)   # outside the try: missing code must crash the worker,
        for part in name.split("."): fn = getattr(fn, part)     # not look like an expected error
        try:
            kind, value = "ok", fn(*args, **kwargs)
            if mode == "args": value = args
        except (Exception, SystemExit) as e:
            t = type(e)
            name = t.__name__ if is_real(t) else f"{t.__module__}.{t.__qualname__}"
            kind, value = "error", [name, str.__str__(str(e)), [c.__name__ for c in real if issubclass(t, c)]]
        try: reply = json.dumps({kind: enc(value)})     # outside the try above: failing to send it
        except Exception: reply = '{"bad": "a result that is not plain data"}'      # is not an error
        tx.write(reply.encode() + b"\n"); tx.flush()
main()
"""

# Paths arrive as positional parameters, so nothing is interpolated into shell.
JAIL = r"""
set -e
R=$1 SRC=$2 ID=$3 ROOM=$4; shift 4
mount --bind "$R" "$R"
mkdir -p "$R/usr" "$R/src" "$R/proc" "$R/dev" "$R/tmp"
mount --bind /usr "$R/usr";   mount -o remount,ro,bind,nosuid,nodev "$R/usr"
mount --bind "$SRC" "$R/src"; mount -o remount,ro,bind,nosuid,nodev "$R/src"
mount -t proc -o nosuid,nodev,noexec proc "$R/proc"
mount -t tmpfs -o size=$ROOM,nosuid,nodev tmpfs "$R/tmp"
for d in null urandom; do touch "$R/dev/$d"; mount --bind "/dev/$d" "$R/dev/$d"; done
for l in bin lib lib64; do      # links into /usr on most systems, real folders on Alpine
  if [ -L "/$l" ]; then ln -s "usr/$l" "$R/$l"
  elif [ -d "/$l" ]; then mkdir "$R/$l"; mount --bind "/$l" "$R/$l"; mount -o remount,ro,bind,nosuid,nodev "$R/$l"; fi
done
while [ "$1" != -- ]; do        # whatever else this language needs: pairs of (here, in the jail)
  if [ -d "$1" ]; then mkdir -p "$R$2"; else mkdir -p "$R${2%/*}"; : > "$R$2"; fi
  mount --bind "$1" "$R$2"; mount -o remount,ro,bind,nosuid,nodev "$R$2"
  shift 2
done
shift
mount -o remount,ro,bind,nosuid "$R"
exec chroot "$R" setpriv --reuid "$ID" --regid "$ID" --clear-groups \
  --no-new-privs --bounding-set=-all --inh-caps=-all "$@"
"""


def _limits(cpu, memory, most_memory, room):
    if memory != resource.RLIMIT_AS:        # the judge has a cap of its own, which jails inherit
        most = resource.getrlimit(resource.RLIMIT_AS)[1]
        resource.setrlimit(resource.RLIMIT_AS, (most, most))
    for what, n in ((memory, most_memory), (resource.RLIMIT_CPU, cpu),
                    (resource.RLIMIT_FSIZE, room), (resource.RLIMIT_NPROC, 64),
                    (resource.RLIMIT_CORE, 0), (resource.RLIMIT_NOFILE, 256)):
        resource.setrlimit(what, (n, n))


class Runtime:
    """How to run submissions in one language: the command, and what else the jail must show it."""
    def __init__(self, command, mounts=(), memory=resource.RLIMIT_AS, errors=None, building=False):
        self.command, self.mounts, self.memory = command, [tuple(map(str, m)) for m in mounts], memory
        # Bytes of memory, and of files in /tmp. Compilers need far more than what they compile.
        self.most_memory, self.room = (4 << 30, 256 << 20) if building else (1 << 30, 16 << 20)
        self.errors = errors            # names that `isa` accepts; None means Python's own


def python(code=None):
    """This interpreter. It may live outside /usr, as pyenv, uv and conda installs do."""
    home = os.path.realpath(sys.base_prefix)
    return Runtime([os.path.realpath(sys.executable), "-I", "-B", "-c", code or WORKER],
                   [] if Path(home).is_relative_to("/usr") else [(home, home)])


class SutError(Exception):
    """The code under test raised. Check it with `.isa("ValueError")`, which means the real
    built-in class or a subclass, not merely something with that name."""
    def __init__(self, type_, message, built_in, errors=None):
        super().__init__(message)       # nothing added: tests match on this text
        self.type, self.built_in, self.errors = str(type_), built_in, errors

    def isa(self, name):
        if self.errors is not None:
            if name not in self.errors:
                raise ValueError(f"isa() takes one of {self.errors} here, not {name!r}")
            return name in self.built_in
        known = getattr(builtins, name, None) if type(name) is str else None
        if not (isinstance(known, type) and issubclass(known, BaseException)):
            raise ValueError(f"isa() takes the name of a built-in exception, not {name!r}")
        return known.__name__ in self.built_in      # IOError is another name for OSError


class SutCrash(Exception):
    """The worker died, hung or broke protocol. Deliberately NOT a SutError, so a
    submission cannot satisfy `pytest.raises(sut.Error)` by killing itself."""


def _finite(text):
    """NaN makes `if abs(got - want) > eps: fail` pass, so non-finite numbers are not data."""
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("non-finite number")
    return value


def children(pid):
    try:
        return [int(c) for c in Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]
    except OSError:
        return []


def kill(pid):
    try: os.kill(pid, signal.SIGKILL)
    except ProcessLookupError: pass


class Worker:
    """One jailed interpreter. `worker("module:function", *args)` -> plain JSON data."""
    Error = SutError
    undefined, Map = undefined, Map

    def __init__(self, src, timeout=5.0, deadline=math.inf, runtime=None, tamper=None):
        self.timeout, self.deadline, self.buf, self.crash = timeout, deadline, b"", None
        self.tamper = tamper    # only `audit` sets this
        self.runtime = runtime = runtime or python()
        # Only a backstop, in case the referee is killed: the deadline is what stops slow code.
        cpu = math.ceil(max(1, min(3600, deadline - time.monotonic()))) + 1
        # A fresh uid each time: per-user kernel state (keyrings, process quotas) cannot be shared.
        self.uid = (1 << 30) + secrets.randbits(29)
        self.root = tempfile.mkdtemp(prefix="referee-jail-")
        os.chmod(self.root, 0o755)
        self.p = subprocess.Popen(
            ["unshare", "--mount", "--pid", "--net", "--ipc", "--uts", "--fork",
             "--kill-child", "sh", "-c", JAIL, "jail", self.root, str(src), str(self.uid), str(runtime.room),
             *(p for m in runtime.mounts for p in m), "--", *runtime.command],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}, cwd="/",
            preexec_fn=lambda: _limits(cpu, runtime.memory, runtime.most_memory, runtime.room))
        os.set_blocking(self.p.stdin.fileno(), False)

    def __call__(self, target, /, *args, **kwargs):
        return self._call("result", target, args, kwargs)

    def args_after(self, target, /, *args, **kwargs):
        """The positional arguments as the call left them, to check for in-place changes."""
        return self._call("args", target, args, kwargs)

    def promised(self, target, /, *args, **kwargs):
        """What the promise returned by the call resolves to. Fails if it returns no promise."""
        return self._call("promise", target, args, kwargs)

    def _call(self, mode, target, args, kwargs):
        if self.crash:          # a late answer must not be taken for this call's
            raise self.crash
        try:
            value = self._ask(mode, target, args, kwargs)
            return self.tamper(f"{mode} of {target}", value) if self.tamper else value
        except SutCrash as e:
            self.crash = e
            raise

    def _ask(self, mode, target, args, kwargs):
        self.until = min(time.monotonic() + self.timeout, self.deadline)
        try:
            request = json.dumps([mode, target, enc((args, kwargs))])
        except (TypeError, RecursionError) as e:    # else `raises(TypeError)` would pass unasked
            raise SutCrash(f"cannot send these arguments: {e}") from None
        self._send(request.encode() + b"\n")
        try:
            reply = json.loads(self._line(), parse_float=_finite, parse_constant=_finite)
            if "bad" in reply:
                raise SutCrash(f"no usable answer: {reply['bad']}")
            if "error" not in reply:
                return dec(reply["ok"])
            type_, message, built_in = dec(reply["error"])
            built_in = list(built_in)
        except (ValueError, LookupError, TypeError, RecursionError):
            raise SutCrash("malformed reply, or a result that is not plain data") from None
        raise SutError(type_, message, built_in, self.runtime.errors)

    def _wait(self, read=(), write=()):
        left = self.until - time.monotonic()
        if left <= 0 or not any(select.select(read, write, [], left)):
            raise SutCrash("timeout")

    def _send(self, data):
        while data:
            self._wait(write=[self.p.stdin])
            try:
                data = data[os.write(self.p.stdin.fileno(), data):]
            except BlockingIOError:
                pass
            except OSError:
                raise SutCrash("worker is dead") from None

    def _line(self):
        while b"\n" not in self.buf:
            self._wait(read=[self.p.stdout])
            chunk = os.read(self.p.stdout.fileno(), 65536)
            if not chunk:
                raise SutCrash("worker exited")
            self.buf += chunk
            if len(self.buf) > MAX_REPLY:
                raise SutCrash("reply too large")
        line, _, self.buf = self.buf.partition(b"\n")
        return line

    def everything(self):
        """All the worker prints until it ends, for a build."""
        self.until = min(time.monotonic() + 600, self.deadline)
        while True:
            self._wait(read=[self.p.stdout])
            chunk = os.read(self.p.stdout.fileno(), 1 << 20)
            if not chunk:
                return self.buf
            self.buf += chunk
            if len(self.buf) > MAX_BUILD:
                raise SutCrash("the built program is too large")

    def close(self):
        # Kill the jail's PID 1 directly: that takes every process in the jail with it. Killing
        # `unshare` is not enough, because dropping privileges clears --kill-child's signal.
        for pid in children(self.p.pid):
            kill(pid)
            try: self.p.wait(5)             # `unshare` reaps the jail, then exits by itself
            except subprocess.TimeoutExpired: pass
        self.p.kill()
        self.p.wait()
        for f in (self.p.stdin, self.p.stdout):
            try: f.close()
            except OSError: pass
        shutil.rmtree(self.root, ignore_errors=True)


NAMESPACES = ("mnt", "pid", "net", "ipc", "uts")


def namespaces():
    return {n: os.readlink(f"/proc/self/ns/{n}") for n in NAMESPACES}


PROBE = CODEC + r"""
import json, os, resource, sys
net = [l.split(":")[0].strip() for l in open("/proc/net/dev") if ":" in l]
caps = [l.split()[1] for l in open("/proc/self/status") if l.startswith("Cap")]
nnp = [l.split()[1] for l in open("/proc/self/status") if l.startswith("NoNewPrivs")]
line = sys.stdin.readline()
print(json.dumps({"ok": enc({"uid": os.getuid(), "caps": any(int(c, 16) for c in caps),
  "vault": os.path.exists(json.loads(line)[1]), "net": net, "pid": os.getpid(),
  "no_new_privs": nnp, "read_only": [bool(os.statvfs(p).f_flag & os.ST_RDONLY) for p in ("/", "/usr", "/src", *dec(json.loads(line)[2])[0])],
  "limits": [min(resource.getrlimit(k)[1] % (1 << 64) for k in (resource.RLIMIT_AS, resource.RLIMIT_DATA)),
             *(resource.getrlimit(k)[1] for k in (resource.RLIMIT_FSIZE, resource.RLIMIT_NPROC,
                                                  resource.RLIMIT_CORE, resource.RLIMIT_NOFILE))],
  "ns": {n: os.readlink("/proc/self/ns/" + n) for n in ("mnt", "pid", "net", "ipc", "uts")}})}), flush=True)
"""


def preflight(vault, config):
    """Prove the jail holds before trusting it. A broken sandbox must not fail open."""
    probe, extra, memory = python(PROBE), [], resource.RLIMIT_AS
    if config.get("adapter"):       # the jail this language gets, with the probe inside it
        extra, memory = jail_for(vault, config)
    probe.mounts, probe.memory = probe.mounts + extra, memory
    inside = [there for _, there in probe.mounts]
    with tempfile.TemporaryDirectory() as empty:
        w = Worker(empty, runtime=probe)
        try:
            got, uid = w(str(vault), *inside), w.uid
        except SutCrash as e:
            raise Refused(f"sandbox did not start ({e}); needs Linux, util-linux and full root "
                          "(in a container: --privileged)") from None
        finally:
            w.close()
    ours, theirs = namespaces(), got.pop("ns")
    shared = [n for n in NAMESPACES if ours[n] == theirs[n]]
    if shared:
        raise Refused(f"sandbox shares {', '.join(shared)} with this machine")
    want = {"uid": uid, "caps": False, "vault": False, "net": ["lo"], "pid": 1,
            "no_new_privs": ["1"], "read_only": [True] * (3 + len(inside)), "limits": [1 << 30, 16 << 20, 64, 0, 256]}
    if got != want:
        raise Refused(f"sandbox is leaking: {got}")
    if (vault / "adapter/check.sh").exists():       # a broken compiler is not the submission's fault
        with tempfile.TemporaryDirectory() as empty:
            w = Worker(empty, deadline=time.monotonic() + 60, runtime=Runtime(["sh", "-c", CHECK], extra, memory))
            try:
                said = w.everything().decode(errors="replace").strip()
            except SutCrash as e:
                said = str(e)
            finally:
                w.close()
        if said != "works":
            raise Refused(f"{config['language']} does not work in the sandbox: {said}")


# ---------------------------------------------------------------- languages

# An adapter is a folder sealed with the tests. adapter.json says how to build and run submissions
# in one language; adapters/README.md describes it. It all happens in the jail: compilers read
# untrusted code too, and what they produce is as untrusted as the source.
BUILD = r"""
exec 3>&1 </dev/null >/tmp/log 2>&1
cd /tmp
if sh /adapter/build.sh; then echo built >&3; exec cat /tmp/out >&3; fi
echo failed >&3; tail -c 4000 /tmp/log >&3
"""
CHECK = "if sh /adapter/check.sh </dev/null >/tmp/log 2>&1; then echo works; else tail -c 2000 /tmp/log; fi"
RUN = "exec 3<&0 4>&1 </dev/null >/dev/null 2>&1; exec sh /adapter/run.sh"


def writable_by_others(path):
    """The first folder on the way to `path` where someone else could swap it, or None."""
    for folder in (path, *path.parents):
        st = folder.stat()
        if st.st_uid not in (0, os.geteuid()) or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):
            return folder


def read_adapter(vault):
    return json.loads((vault / "adapter/adapter.json").read_text())


def jail_for(vault, config):
    """What a language's jail shows besides /usr and the submission, and which memory limit it has."""
    for name, path in config["tools"].items():
        if not os.path.exists(path):
            raise Refused(f"{name} is no longer at {path}; seal again")
        if at := writable_by_others(Path(path)):
            raise Refused(f"others can write to {str(at)!r}, so they could swap {name}")
    mounts = [(str(vault / "adapter"), "/adapter"),
              *((path, f"/tools/{name}") for name, path in config["tools"].items())]
    if os.path.isdir("/etc/alternatives"):      # Debian's `cc` and many others are links through it
        mounts.append(("/etc/alternatives", "/etc/alternatives"))
    # Some runtimes reserve far more addresses than they use, so for those count only what they use.
    return mounts, resource.RLIMIT_DATA if read_adapter(vault).get("reserves_memory") else resource.RLIMIT_AS


def prepare(vault, config, src, deadline=math.inf):
    """Build the submission, if its language needs that, and return how to run it."""
    if not config.get("adapter"):
        return python()
    adapter = read_adapter(vault)
    mounts, memory = jail_for(vault, config)
    if (vault / "adapter/build.sh").exists():
        w = Worker(src, deadline=deadline, runtime=Runtime(["sh", "-c", BUILD], mounts, memory, building=True))
        try:
            status, _, data = w.everything().partition(b"\n")
        finally:
            w.close()
        if status != b"built":
            raise SutCrash("does not build: " + data.decode(errors="replace"))
        program = Path(tempfile.mkdtemp(prefix="referee-build-")) / "program"
        program.write_bytes(data)
        program.chmod(0o755)
        mounts = [*mounts, (str(program), "/program")]
    return Runtime(["sh", "-c", RUN], mounts, memory, adapter["errors"])


def refuse_ambiguous(vault, config, src):
    """`a.ts` beside `a.js`: which one runs depends on the tool, so judging one proves nothing."""
    rivals = read_adapter(vault).get("rivals", []) if config.get("adapter") else []
    seen = {}
    for path in sorted(Path(src).rglob("*")):
        for suffix in rivals:
            if path.name.endswith(suffix):
                stem = path.with_name(path.name.removesuffix(suffix))
                if seen.setdefault(stem, path) != path:
                    raise Refused(f"{seen[stem].relative_to(src)} and {path.relative_to(src)} "
                                  "compete for the same name; keep one")


# ---------------------------------------------------------------- snapshots

def open_dir(path):
    """Open a directory one step at a time, so no part of the path can turn into a link meanwhile."""
    fd = os.open("/", os.O_RDONLY)
    for part in Path(path).absolute().parts[1:]:
        above = fd
        try:
            fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=above)
        except OSError:
            raise Refused(f"{path} is not a real directory") from None
        finally:
            os.close(above)
    return fd


def snapshot(src, dest, drop_caches=False):
    """Copy a source tree without following links; return a hash of what was copied.

    Everything later uses the copy, so editing the original mid-run changes nothing.
    Anything that would make the copy differ from the original is refused."""
    dest, top = Path(dest), open_dir(src)
    entries, size, listed, walked = [], 0, {Path(".")}, set()
    for root, dirs, files, dirfd in os.fwalk(".", dir_fd=top, follow_symlinks=False):
        rel = Path(root)
        walked.add(rel)
        if len(rel.parts) > MAX_DEPTH:
            raise Refused("directories nested too deeply")
        if drop_caches:
            dirs[:] = [d for d in dirs if d not in CACHES]
        for name in dirs + files:
            if stat.S_ISLNK(os.lstat(name, dir_fd=dirfd).st_mode):
                raise Refused(f"symlink in submission: {str(rel / name)!r}")
            if name in CACHES or name == ".git" or name.endswith(UNJUDGEABLE):
                raise Refused(f"cannot judge {str(rel / name)!r}: remove caches and compiled files")
        (dest / rel).mkdir(parents=True, exist_ok=True)
        listed.update(rel / d for d in dirs)
        entries += [[str(rel / d), "dir"] for d in dirs]
        if len(entries) > MAX_FILES:
            raise Refused("submission is too large")
        for name in files:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dirfd)
            except OSError as e:
                raise Refused(f"cannot read {str(rel / name)!r}: {e.strerror}") from None
            with os.fdopen(fd, "rb") as f:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    raise Refused(f"not a plain file: {str(rel / name)!r}")
                data = f.read(MAX_BYTES - size + 1)
            size += len(data)
            mode = 0o755 if st.st_mode & 0o111 else 0o644
            entries.append([str(rel / name), hashlib.sha256(data).hexdigest(), mode])
            if size > MAX_BYTES or len(entries) > MAX_FILES:
                raise Refused("submission is too large")
            (dest / rel / name).write_bytes(data)
            (dest / rel / name).chmod(mode)
    os.close(top)
    if walked != listed:        # os.fwalk silently skips a directory that moves mid-walk
        raise Refused("submission changed while it was being read")
    if all(e[1] == "dir" for e in entries):
        raise Refused(f"no files in {src}")
    for root, _, _ in os.walk(dest):
        os.chmod(root, 0o755)
    return hashlib.sha256(json.dumps(sorted(entries)).encode()).hexdigest()


# ---------------------------------------------------------------- judge

class Judge:
    """pytest plugin living in the trusted process."""
    def __init__(self, src, seed, timeout, deadline, runtime=None, tamper=None):
        self.src, self.seed, self.timeout, self.deadline = src, seed, timeout, deadline
        self.runtime, self.tamper = runtime, tamper
        self.collected, self.passed, self.failed = [], set(), {}

    @pytest.fixture
    def sut(self):
        if time.monotonic() > self.deadline:
            raise SutCrash("out of time")
        # Fresh per test, so no state carries over.
        w = Worker(self.src, self.timeout, self.deadline, self.runtime, self.tamper)
        yield w
        w.close()
        if w.crash:             # fails the test even if it caught this, say with `raises(Exception)`
            raise w.crash

    @pytest.fixture
    def rng(self, request):
        return random.Random(f"{self.seed}:{request.node.nodeid}")

    def pytest_collectreport(self, report):
        if not report.passed:       # a file that is skipped or broken would take its tests with it
            self.failed[report.nodeid] = str(report.longrepr)[-2000:]

    def pytest_collection_modifyitems(self, items):
        self.collected = sorted(i.nodeid for i in items)

    def pytest_runtest_logreport(self, report):
        if not report.passed or hasattr(report, "wasxfail"):        # skips and xfails included
            self.failed.setdefault(report.nodeid, str(report.longrepr)[-2000:])
        elif report.when == "call":
            self.passed.add(report.nodeid)


def run_suite(vault, src, *extra, seed=None, timeout=5.0, deadline=math.inf, runtime=None,
              tamper=None):
    judge = Judge(src, seed or secrets.token_hex(16), timeout, deadline, runtime, tamper)
    for k in [k for k in os.environ if k.startswith(("PYTEST", "PYTHON"))]:
        del os.environ[k]
    os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    sys.set_int_max_str_digits(0)       # slow for huge numbers, but `verify` is cut off on time
    cwd, out = os.getcwd(), sys.stdout
    os.chdir(vault / "tests")
    try:
        with open(os.devnull, "w") as null:
            sys.stdout = null
            pytest.main(["-q", "-c", str(vault / "pytest.ini"), "--rootdir", str(vault / "tests"),
                         "-p", "no:cacheprovider", "--import-mode=importlib", *extra, "."],
                        plugins=[judge])
    finally:
        sys.stdout = out
        os.chdir(cwd)
    return judge


def judge_until(vault, src, config, seed, details, end):
    """Judge in a child process that is killed at `end`. Return True only for a full pass.

    The submission picks the values the judge compares, so it can make the judge itself slow
    (long diffs, huge ranges). Only an outside kill bounds that."""
    rx, tx = os.pipe()
    child = os.fork()
    if child == 0:
        try:
            null = os.open(os.devnull, os.O_RDWR)
            for fd in (0, 1, 2): os.dup2(null, fd)
            # The soft limit alone: containers may forbid raising the hard one again for a jail.
            resource.setrlimit(resource.RLIMIT_AS, (4 << 30, resource.getrlimit(resource.RLIMIT_AS)[1]))
            deadline = end - 0.1 * config["duration"]
            runtime = prepare(vault, config, src, deadline)
            judge = run_suite(vault, src, seed=seed, timeout=config["timeout"], deadline=deadline,
                              runtime=runtime)
            details.write_text(json.dumps({"passed": sorted(judge.passed), "failed": judge.failed,
                                           "seed": seed}, indent=1))
            if judge.passed == set(config["nodes"]) and not judge.failed:
                os.write(tx, b"P")
        except SutCrash as e:       # from `prepare`: in a test, pytest reports it
            details.write_text(json.dumps({"passed": [], "failed": {"build": str(e)}, "seed": seed}))
        finally:
            os._exit(0)
    os.close(tx)
    try:
        ready = select.select([rx], [], [], max(0, end - time.monotonic()))[0]
        return bool(ready) and os.read(rx, 1) == b"P"       # end of file means anything but a pass
    finally:
        os.close(rx)
        try:
            os.kill(child, signal.SIGSTOP)      # hold still while its jails are taken down
            for jail in children(child):
                for pid in children(jail): kill(pid)
                for _ in range(20):             # let `unshare` reap the jail before it goes too
                    if not children(jail): break
                    time.sleep(0.01)
                kill(jail)
        except ProcessLookupError:
            pass
        kill(child)
        os.waitpid(child, 0)


# ---------------------------------------------------------------- vault

def open_vault(path):
    vault = Path(path).resolve()
    if vault.is_relative_to("/usr"):
        raise Refused("vault may not live under /usr (visible in the sandbox)")
    try:
        st = vault.stat()
        config = json.loads((vault / "seal.json").read_text())
    except OSError as e:
        raise Refused(f"cannot open vault: {e.strerror}") from None
    if st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise Refused("vault must be owned by the referee and mode 0700")
    with tempfile.TemporaryDirectory() as tmp:
        if snapshot(vault / "tests", tmp) != config["tests"]:
            raise Refused("sealed tests changed since sealing")
    if config.get("adapter"):
        with tempfile.TemporaryDirectory() as tmp:
            if snapshot(vault / "adapter", tmp) != config["adapter"]:
                raise Refused("sealed adapter changed since sealing")
    return vault, config


def sign(vault, body):
    msg = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new((vault / "key").read_bytes(), msg, hashlib.sha256).hexdigest()


def source_of(repo, config):
    repo = Path(os.path.abspath(repo))
    src = repo / config["source_dir"]
    if src.resolve() != src:
        raise Refused(f"{src} goes through a symlink; give the real path")
    return repo, src


# ---------------------------------------------------------------- commands

def repeated_names(tree):
    """Tests that a later definition with the same name silently replaces."""
    seen = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name in seen and node.name.lower().startswith("test"):
                yield node.name
            seen.add(node.name)
            if isinstance(node, ast.ClassDef):
                yield from repeated_names(node)


def seal_adapter(a, vault):
    """Copy the language's adapter into the vault. Return what seal.json must remember about it."""
    if a.language == "python":
        if a.interface or a.tool:
            raise Refused("--interface and --tool are for other languages")
        return {}
    folder = Path(a.language) if "/" in a.language else ADAPTERS / a.language
    if not (folder / "adapter.json").is_file():
        raise Refused(f"no adapter for {a.language!r}; there are {sorted(p.parent.name for p in ADAPTERS.glob('*/adapter.json'))}"
                      ", or give the path of your own")
    snapshot(folder.resolve(), vault / "adapter", drop_caches=True)
    adapter = read_adapter(vault)
    if bool(a.interface) != ("interface" in adapter):
        raise Refused(f"{a.language} needs --interface FILE: {adapter['interface']}" if "interface" in adapter
                      else f"{a.language} takes no --interface")
    if a.interface:
        (vault / "adapter/interface").write_bytes(Path(a.interface).read_bytes())
    given, tools = dict(t.split("=", 1) for t in a.tool), {}
    if unknown := set(given) - set(adapter["tools"]):
        raise Refused(f"{a.language} uses no tool called {sorted(unknown)}")
    for name, find in adapter["tools"].items():
        found = given.get(name) or subprocess.run(["sh", "-c", find], capture_output=True, text=True).stdout.strip()
        if not found or not os.path.exists(found):
            raise Refused(f"cannot find {name}; pass --tool {name}=/path/to/it")
        tools[name] = os.path.realpath(found)
    with tempfile.TemporaryDirectory() as tmp:
        digest = snapshot(vault / "adapter", tmp)
    config = {"language": a.language, "adapter": digest, "tools": tools}
    jail_for(vault, config)         # refuses tools that others could swap
    return config


def cmd_seal(a):
    vault = Path(a.vault).resolve()
    if vault.exists():
        raise Refused(f"{vault} already exists; seal into a new vault")
    vault.mkdir(mode=0o700, parents=True)
    try:
        digest = snapshot(Path(a.tests).resolve(), vault / "tests", drop_caches=True)
        language = seal_adapter(a, vault)
        (vault / "pytest.ini").write_text("[pytest]\n")
        (vault / "key").write_bytes(secrets.token_bytes(32))
        judge = run_suite(vault, "/nonexistent", "--collect-only")
        nodes = judge.collected
        if judge.failed:
            raise Refused(f"some tests did not load: {json.dumps(judge.failed, indent=1)}")
        if not nodes:
            raise Refused("suite collects no tests")
        for path in (vault / "tests").rglob("*.py"):
            for lost in repeated_names(ast.parse(path.read_bytes())):
                raise Refused(f"{path.name} defines {lost} twice, so the first one would never run")
        config = {"tests": digest, "nodes": nodes, "source_dir": a.source_dir,
                  "max_attempts": a.max_attempts, "timeout": a.timeout,
                  "duration": a.duration, **language}
        if language:
            preflight(vault, config)
        (vault / "seal.json").write_text(json.dumps(config, indent=1))
    except BaseException:
        shutil.rmtree(vault)
        raise
    print(f"sealed {len(nodes)} tests into {vault}")
    used = {n.split("::")[0] for n in nodes}
    for path in sorted((vault / "tests").rglob("*.py")):
        name = path.relative_to(vault / "tests").as_posix()
        if name not in used and path.name not in ("conftest.py", "__init__.py"):
            print(f"  NOTE: no tests found in {name!r}; test files must be named test_*.py")
    return 0


def cmd_verify(a):
    vault, config = open_vault(a.vault)
    repo, src = source_of(a.repo, config)
    if vault.is_relative_to(repo) or repo.is_relative_to(vault):
        raise Refused("vault and submission overlap")
    if repo.stat().st_uid == os.geteuid() and not a.allow_same_user:
        raise Refused("the submission belongs to the same user as the referee, so whoever "
                      "wrote it may be able to read the vault too. Run the agent as another "
                      "user, or on another machine (then pass --allow-same-user)")
    preflight(vault, config)
    with open(vault / "attempts.jsonl", "a+") as log, \
         tempfile.TemporaryDirectory(prefix="referee-src-") as tmp:
        fcntl.flock(log, fcntl.LOCK_EX)
        log.seek(0)
        attempt = len(log.readlines()) + 1
        if attempt > config["max_attempts"]:
            raise Refused(f"attempt budget of {config['max_attempts']} is spent; reseal with new tests")
        seed = secrets.token_hex(16)
        os.chmod(tmp, 0o755)
        digest = snapshot(src, tmp)
        refuse_ambiguous(vault, config, tmp)
        # Recorded before judging, so killing the referee does not refund the attempt.
        log.write(json.dumps({"attempt": attempt, "source": digest, "seed": seed}) + "\n")
        log.flush()
        details = vault / f"attempt-{attempt}.json"
        details.write_text(json.dumps({"passed": [], "seed": seed, "failed": {
            "suite": "judging ran out of time: the code or the judge was too slow for --duration"}}))
        # Running time depends on the submission, so it could spell out sealed inputs. Stop
        # everything early, then release every verdict at the same moment.
        release = time.monotonic() + config["duration"]
        ok = judge_until(vault, tmp, config, seed, details, release - 0.1 * config["duration"])
        time.sleep(max(0, release - time.monotonic()))
    body = {"attempt": attempt, "seal": config["tests"], "source": digest,
            "time": int(time.time()), "verdict": "pass" if ok else "fail"}
    print(json.dumps({**body, "mac": sign(vault, body)}))   # verdict only: details stay sealed
    return 0 if ok else 1


def read_receipt(path):
    """Accept only a small regular file, so a FIFO or endless file cannot block us."""
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as f:
            return f.read(65536) if stat.S_ISREG(os.fstat(f.fileno()).st_mode) else b""
    except OSError:
        return b""


def export(judged, target):
    """Copy the judged files to a new directory: all of them, or none."""
    target = Path(os.path.abspath(target))      # settles `..` first, so every check sees one path
    if os.path.lexists(target):
        raise Refused("--export target already exists")
    parent = target.parent
    if parent.resolve(strict=True) != parent:   # whoever owns a link can point it elsewhere later
        raise Refused(f"{parent} goes through a symlink; give the real path")
    if folder := writable_by_others(parent):
        raise Refused(f"others can write to {str(folder)!r}, so they could swap the export")
    partial = Path(tempfile.mkdtemp(prefix=".referee-export-", dir=parent))
    try:
        shutil.copytree(judged, partial / "files")
        os.rename(partial / "files", parent / target.name)
    except (OSError, shutil.Error):
        raise Refused("could not write the export") from None
    finally:
        shutil.rmtree(partial, ignore_errors=True)


def cmd_check(a):
    receipt = read_receipt(a.receipt)
    vault, config = open_vault(a.vault)
    try:
        body = json.loads(receipt)
        mac = body.pop("mac")
        genuine = hmac.compare_digest(mac, sign(vault, body))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        genuine = False
    if not genuine:
        print("REJECT: receipt is not genuine")
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        digest = snapshot(source_of(a.repo, config)[1], tmp)
        # Otherwise old code could be put back later, along with the pass it once got.
        newest = len((vault / "attempts.jsonl").read_text().splitlines())
        for bad, why in ((body["verdict"] != "pass", "verdict is not a pass"),
                         (body["source"] != digest, "code differs from the code that was judged"),
                         (body["attempt"] != newest, "a newer attempt has replaced this receipt; "
                                                     "verify this code again")):
            if bad:
                print(f"REJECT: {why}")
                return 1
        if a.export:
            export(tmp, Path(a.export))         # the bytes just hashed, not the live repo
    print("ACCEPT")
    return 0


SWAPS = {ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE, ast.GtE: ast.Gt, ast.Eq: ast.NotEq,
         ast.NotEq: ast.Eq, ast.Add: ast.Sub, ast.Sub: ast.Add, ast.Mult: ast.Add,
         ast.And: ast.Or, ast.Or: ast.And}


def mutants(code):
    """Yield (line, description, source) with exactly one small semantic change each."""
    tree = ast.parse(code)
    for i, node in enumerate(ast.walk(tree)):
        edits = []
        if isinstance(node, ast.Compare) and type(node.ops[0]) in SWAPS:
            edits.append(("comparison", lambda n: n.ops.__setitem__(0, SWAPS[type(n.ops[0])]())))
        elif isinstance(node, (ast.BinOp, ast.BoolOp)) and type(node.op) in SWAPS:
            edits.append(("operator", lambda n: setattr(n, "op", SWAPS[type(n.op)]())))
        elif isinstance(node, ast.Constant) and type(node.value) is int:
            edits.append(("constant+1", lambda n: setattr(n, "value", n.value + 1)))
        elif isinstance(node, ast.Return) and not (node.value is None or isinstance(node.value, ast.Constant) and node.value.value is None):
            edits.append(("return None", lambda n: setattr(n, "value", ast.Constant(None))))
        for what, edit in edits:
            t = copy.deepcopy(tree)
            edit(list(ast.walk(t))[i])
            yield node.lineno, what, ast.unparse(ast.fix_missing_locations(t))


TEXT_SWAPS = {"<": "<=", "<=": "<", ">": ">=", ">=": ">", "==": "!=", "!=": "==", "===": "!==", "!==": "===",
              "+": "-", "-": "+", "*": "+", "&&": "||", "||": "&&"}


# Not 1.5 or x.0, but the ends of 0..10 and the number in 100i64.
NUMBER = r"(?<!\w)(?<!\w\.)\d+(?=[iu](?:8|16|32|64|128|size)\b|(?!\w|\.\d))"


def text_mutants(code, skip):
    """The same small changes for languages we cannot parse: operators between spaces, and numbers.
    `skip` matches what is not code in this language, such as text and comments."""
    found = rf"(?P<skip>{skip})|(?<= )(?:[<>=!]==?|[<>+*-]|&&|\|\|)(?= )|{NUMBER}"
    for m in re.finditer(found, code):
        old = m[0]
        if m["skip"] is None and (old.isdigit() or old in TEXT_SWAPS):
            new = str(int(old) + 1) if old.isdigit() else TEXT_SWAPS[old]
            yield code.count("\n", 0, m.start()) + 1, f"{old} became {new}", code[:m.start()] + new + code[m.end():]


def corruptions(v, depth=0):
    """Yield (what, wrong version of v): mistakes in a result, whatever code might cause them.
    Below the third level it only goes into last items, or their number would explode."""
    if depth > 20: return           # it may contain itself
    t = type(v)
    if v is None or v is undefined:
        yield f"0 instead of {v}", 0
    elif t is bool:
        yield f"{not v} instead of {v}", not v
    elif t is int or t is float:
        yield "1 too big", v + 1 if v + 1 != v else v * 1.001
        yield "1000 too big", v + 1000 if v + 1000 != v else v / 2
    elif t is str:
        yield "extra character", v + "x"
        if v: yield "last character missing", v[:-1]
    elif t is set:
        yield "extra item", v | {"junk"}
        if v: yield "item missing", v - {min(v, key=repr)}
    elif t is dict or t is Map:
        yield "extra key", t({**v, "junk": None})
        if v:
            last = list(v)[-1]
            yield "key missing", t({k: x for k, x in v.items() if k != last})
            for what, bad in corruptions(v[last], depth + 1):
                yield f"last value {what}", t({**v, last: bad})
    elif not v:
        yield "an item in an empty list", t([None])
    else:
        yield "last item missing", v[:-1]
        yield "last item twice", v + v[-1:]
        for what, bad in corruptions(v[0], depth + 1) if depth < 3 else ():
            yield f"first item {what}", t([bad]) + v[1:]
        for what, bad in corruptions(v[-1], depth + 1):
            yield f"last item {what}", v[:-1] + t([bad])
            if depth < 3: yield f"extra item, like the last but {what}", v + t([bad])


def differ(a, b):
    try: return a != b
    except RecursionError: return a is not b        # they contain themselves


def blind_spots(vault, src, timeout, runtime):
    """Corrupt what known-good code returns, one way at a time. Return (tried, unnoticed).

    Of the results that can go wrong in that way, only the larger half is touched: a handful of
    simple examples would otherwise notice, and hide that the tests with interesting inputs do not."""
    seen, seed = {}, secrets.token_hex(16)      # one seed, so every run sees the same results
    def record(call, value):
        for what, _ in corruptions(value):
            seen.setdefault((call, what), []).append(len(repr(value)))
        return value
    if failed := run_suite(vault, src, timeout=timeout, runtime=runtime, seed=seed, tamper=record).failed:
        raise Refused(f"known-good code failed the second time: {sorted(failed)}")
    tried, unnoticed = 0, []
    for (call, what), sizes in seen.items():
        typical = sorted(sizes)[len(sizes) // 2]
        example = []
        def tamper(this, value):
            if this == call and len(repr(value)) >= typical:
                bad = dict(corruptions(value)).get(what, value)
                if differ(bad, value):
                    example[:] = example or [f"{value!r:.80} became {bad!r:.80}"]
                    return bad
            return value
        passed = not run_suite(vault, src, "-x", timeout=timeout, runtime=runtime, seed=seed, tamper=tamper).failed
        tried += 1
        if passed:
            unnoticed.append(f"{call}: {what}, e.g. {example[0]}" if example else f"{call}: {what} (could not be tried)")
    return tried, unnoticed


def cmd_audit(a):
    vault, config = open_vault(a.vault)
    preflight(vault, config)
    adapter = read_adapter(vault) if config.get("adapter") else {"sources": [".py"]}
    find = (lambda code: text_mutants(code.decode("utf-8", "surrogateescape"), adapter.get("skip", "(?!)"))) if config.get("adapter") else mutants
    with tempfile.TemporaryDirectory(prefix="referee-src-") as tmp:
        os.chmod(tmp, 0o755)
        snapshot(source_of(a.good, config)[1], tmp)
        refuse_ambiguous(vault, config, tmp)
        timeout = config["timeout"]
        start = time.monotonic()
        try:
            runtime = prepare(vault, config, tmp)
        except SutCrash as e:
            raise Refused(f"known-good code {e}") from None
        base = run_suite(vault, tmp, timeout=timeout, runtime=runtime)
        used, allowed = time.monotonic() - start, 0.8 * config["duration"]
        if base.failed or base.passed != set(config["nodes"]):
            raise Refused("known-good code fails its own suite: " + json.dumps(
                {k: v[-600:] for k, v in sorted(base.failed.items())}, indent=1))
        total, alive, unbuilt = 0, [], 0
        files = sorted(p for p in Path(tmp).rglob("*") if p.is_file())
        sources = [p for p in files if p.name.endswith(tuple(adapter["sources"]))]
        others = [str(p.relative_to(tmp)) for p in files if p not in sources]
        for path in sources:
            original = path.read_bytes()
            try:
                if find is mutants: ast.parse(original)
            except (SyntaxError, ValueError):       # the suite passed, so nothing imports it
                others.append(f"{path.relative_to(tmp)} (does not parse)")
                continue
            for line, what, code in find(original):
                path.write_bytes(code if isinstance(code, bytes) else code.encode("utf-8", "surrogateescape"))
                try:
                    built = prepare(vault, config, tmp)
                except SutCrash:
                    unbuilt += 1    # the compiler noticed, which says nothing about the suite
                    continue
                total += 1
                if not run_suite(vault, tmp, "-x", timeout=timeout, runtime=built).failed:
                    alive.append(f"{path.relative_to(tmp)}:{line} {what}")
            path.write_bytes(original)
        tried, unnoticed = blind_spots(vault, tmp, timeout, runtime)
    print(f"suite uses {used:.1f}s of the {allowed:.1f}s allowed")
    if used > allowed / 2:
        print("  WARNING: a busy machine could fail honest code; reseal with a longer --duration")
    print(f"killed {total - len(alive)}/{total} mutants" + (f" ({unbuilt} more did not build)" if unbuilt else ""))
    if others:
        print("  not edited, as it is not code here:", ", ".join(others))
    for s in alive:
        print("  SURVIVED", s)
    print(f"noticed {tried - len(unnoticed)}/{tried} kinds of wrong result")
    for s in unnoticed:
        print("  UNNOTICED", s)
    print("(these are the mistakes audit thought of; a perfect score does not mean no others pass)")
    return 1 if alive or unnoticed or not total else 0


def main():
    sys.dont_write_bytecode = True      # keep the vault exactly as sealed
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(required=True)
    def command(name, fn, *required):
        c = sub.add_parser(name)
        c.set_defaults(fn=fn)
        for r in ("--vault", *required):
            c.add_argument(r, required=True)
        return c
    c = command("seal", cmd_seal, "--tests")
    c.add_argument("--source-dir", default="src")
    c.add_argument("--language", default="python",
                   help="python, the name of a folder in adapters/, or the path of your own adapter")
    c.add_argument("--interface", help="for compiled languages: the functions the tests may call")
    c.add_argument("--tool", action="append", default=[], metavar="NAME=PATH",
                   help="where a compiler or runtime is, if it is not on the PATH")
    c.add_argument("--max-attempts", type=int, default=10)
    c.add_argument("--timeout", type=float, default=5.0, help="seconds per call")
    c.add_argument("--duration", type=float, default=30.0,
                   help="every verdict takes exactly this many seconds; code is cut off at 80%%")
    command("audit", cmd_audit, "--good")
    command("verify", cmd_verify, "--repo").add_argument("--allow-same-user", action="store_true")
    command("check", cmd_check, "--repo", "--receipt").add_argument(
        "--export", help="also write the approved files to this new directory; deploy from there")
    a = p.parse_args()
    if not sys.flags.isolated:
        sys.exit("run as: python3 -I referee.py ...  (otherwise the environment can inject code)")
    # One private folder holds every jail and snapshot, so a killed judge leaves nothing behind.
    tempfile.tempdir = base = tempfile.mkdtemp(prefix="referee-")
    try:
        return a.fn(a)
    except Refused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
    except Exception as e:      # a crash must never look like a verdict
        print(f"REFUSED: internal error ({type(e).__name__})", file=sys.stderr)
    finally:
        for _ in range(20):         # a dying jail may still be creating its folders
            shutil.rmtree(base, ignore_errors=True)
            if not os.path.exists(base):
                break
            time.sleep(0.05)
    return 2


if __name__ == "__main__":
    sys.exit(main())
