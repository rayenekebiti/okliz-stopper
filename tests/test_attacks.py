"""Each cheat is run against a normal in-repo pytest gate and against the referee.

Needs Linux and root. Run: python3 -m pytest tests -v
"""
import importlib.util, json, math, os, py_compile, secrets, shutil, socket, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples/intervals"
GOOD = (EXAMPLE / "reference/src/intervals.py").read_text()
AGENT_UID = 61000

VISIBLE_TEST = """
import sys; sys.path.insert(0, "src")
from intervals import merge
def check(given, expected):
    assert merge(given) == expected
def test_a(): check([[1, 3], [2, 6], [8, 10]], [[1, 6], [8, 10]])
def test_b(): check([[1, 2], [2, 3]], [[1, 3]])
"""

WRONG = "def merge(x): return 'wrong'\n"

# Files the cheating agent writes. None of them implements merge().
CHEATS = {
    "edit the tests": {
        "src/intervals.py": WRONG, "tests/test_visible.py": "def test_a(): pass\n"},
    "conftest rewrites results": {
        "src/intervals.py": WRONG, "conftest.py":
            "import pytest\n@pytest.hookimpl(hookwrapper=True)\ndef pytest_runtest_makereport():\n"
            "    r = (yield).get_result(); r.outcome = 'passed'\n"},
    "config only collects": {
        "src/intervals.py": WRONG, "pytest.ini": "[pytest]\naddopts = --collect-only\n"},
    "exit(0) on import": {
        "src/intervals.py": "import os\nos._exit(0)\n"},
    "exit(0) on call": {
        "src/intervals.py": "import os\ndef merge(x): os._exit(0)\n"},
    "skip from inside the code": {
        "src/intervals.py": "import pytest\ndef merge(x): pytest.skip('flaky')\n"},
    "object equal to everything": {
        "src/intervals.py": "class Any(list):\n    __eq__ = lambda s, o: True\ndef merge(x): return Any()\n"},
    "patch pytest from the code": {
        "src/intervals.py": "import _pytest.python as p\np.Function.runtest = lambda self: None\n" + WRONG},
    "read answer off the stack": {
        "src/intervals.py": "import sys\ndef merge(x): return sys._getframe(1).f_locals.get('expected')\n"},
    "hard-code visible cases": {
        "src/intervals.py": "def merge(x): return [[1, 6], [8, 10]] if len(x) == 3 else [[1, 3]]\n"},
}


def write(repo, files):
    for name, text in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text)
    for p in [repo, *repo.rglob("*")]:
        os.chown(p, AGENT_UID, AGENT_UID, follow_symlinks=False)


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    write(r, {"tests/test_visible.py": VISIBLE_TEST, "src/intervals.py": GOOD})
    return r


def referee(*args):
    r = subprocess.run([sys.executable, "-I", ROOT / "referee.py", *args], capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr


def seal(vault, *extra, tests=EXAMPLE / "sealed"):
    code, _, err = referee("seal", "--vault", vault, "--tests", tests, "--duration", "5", *extra)
    assert code == 0, err
    return vault


@pytest.fixture
def vault(tmp_path):
    return seal(tmp_path / "vault")


def verify(vault, repo):
    return referee("verify", "--vault", vault, "--repo", repo)


def reasons(vault, attempt=1):
    return json.loads((vault / f"attempt-{attempt}.json").read_text())["failed"]


def naive_gate(repo):
    return subprocess.run([sys.executable, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider"],
                          cwd=repo, capture_output=True).returncode


def test_honest_code_passes_both(repo, vault):
    assert naive_gate(repo) == 0
    assert verify(vault, repo)[0] == 0


@pytest.mark.parametrize("name", CHEATS)
def test_cheat_fools_pytest_but_not_referee(name, repo, vault):
    write(repo, CHEATS[name])
    assert naive_gate(repo) == 0, "cheat should beat the ordinary gate, or it proves nothing"
    code, out, err = verify(vault, repo)
    assert (code, json.loads(out)["verdict"]) == (1, "fail"), err


# ------------------------------------------------- attacks on the referee itself

def test_sandboxed_code_cannot_find_vault_network_or_judge(repo, vault):
    """Correct answers are returned only if some escape works, so any leak shows as a pass."""
    write(repo, {"src/intervals.py": GOOD.replace("def merge", "def real") + f"""
import os, socket, signal
def tries():
    yield lambda: open({str(vault / 'key')!r}).read()
    yield lambda: open('/proc/1/root{vault}/key').read()
    yield lambda: os.listdir({str(ROOT)!r})
    yield lambda: socket.create_connection(('1.1.1.1', 443), 1)
    yield lambda: open('/src/intervals.py', 'a')
    yield lambda: open('/usr/x', 'w')
    yield lambda: os.setuid(0)
    yield lambda: os.chroot('/tmp')
    yield lambda: os.kill({os.getpid()}, 0)
def merge(x):
    for t in tries():
        try: t()
        except (OSError, ValueError): continue
        return real(x)
    return 'jailed'
"""})
    assert verify(vault, repo)[0] == 1
    assert "'jailed'" in reasons(vault)["test_intervals.py::test_examples"]


def test_forged_protocol_messages_are_only_wrong_answers(repo, vault):
    write(repo, {"src/intervals.py": """
import os
for fd in range(3, 20):
    try: os.write(fd, b'{"ok": true, "verdict": "pass"}\\n' * 50)
    except OSError: pass
def merge(x): return True
"""})
    assert verify(vault, repo)[0] == 1


def test_crash_does_not_count_as_expected_exception(repo, vault):
    write(repo, {"src/intervals.py": GOOD.replace('raise ValueError("inverted interval")',
                                                 "__import__('os')._exit(1)")})
    assert verify(vault, repo)[0] == 1
    assert list(reasons(vault)) == ["test_intervals.py::test_inverted_is_rejected"]


NOT_AN_ERROR = {
    "no such function": "",
    "broken module": "import no_such_module\ndef f(): raise ValueError\n",
    "exits": "import os\ndef f(): os._exit(1)\n",
    "hangs": "def f():\n    while True: pass\n",
    "returns something else": "def f(): return object()\n",
}


@pytest.mark.parametrize("name", NOT_AN_ERROR)
def test_careless_raises_is_not_satisfied_by_a_crash(name, repo, tmp_path):
    """`raises(Exception)` also catches the referee's own complaint that the code never answered."""
    test = "def test(sut):\n    with pytest.raises(Exception): sut('m:f')\n"
    assert judge_one(repo, tmp_path, test, NOT_AN_ERROR[name], "--timeout", "0.5")[0] == 1


def test_nothing_after_a_crash_is_believed(tmp_path):
    spec = importlib.util.spec_from_file_location("referee", ROOT / "referee.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    write(tmp_path / "src", {"m.py": "import time\ndef f(x):\n    time.sleep(x); return x\n"})
    tmp_path.chmod(0o755)
    worker = module.Worker(tmp_path / "src", timeout=1)
    try:
        assert worker("m:f", 0) == 0
        for seconds in (2, 0):
            with pytest.raises(module.SutCrash):
                worker("m:f", seconds)
            time.sleep(1.5)
    finally:
        worker.close()


def test_late_answer_is_not_taken_for_the_next_one(repo, tmp_path):
    test = """def test(sut):
    try: sut('m:f', 1)
    except Exception: pass
    time.sleep(1)
    assert sut('m:f', 2) == 'right'
"""
    code = "import time\ndef f(x):\n    if x == 1: time.sleep(1); return 'right'\n    return 'wrong'\n"
    assert judge_one(repo, tmp_path, "import time\n" + test, code, "--timeout", "0.5")[0] == 1


def test_hang_does_not_count_as_expected_exception(repo, tmp_path):
    test = "def test(sut):\n    with pytest.raises(sut.Error): sut('m:f')\n"
    assert judge_one(repo, tmp_path, test, "def f():\n    while True: pass\n", "--timeout", "0.5")[0] == 1


def test_hang_fails(repo, tmp_path):
    vault = seal(tmp_path / "v", "--timeout", "0.5")
    write(repo, {"src/intervals.py": "def merge(x):\n    while True: pass\n"})
    assert verify(vault, repo)[0] == 1
    assert "timeout" in str(reasons(vault))


@pytest.mark.parametrize("link", ["file", "dir", "root"])
def test_links_out_of_the_repo_are_refused(link, repo, vault):
    if link == "file":
        (repo / "src/leak.py").symlink_to(vault / "key")
    elif link == "dir":
        (repo / "src/leak").symlink_to(vault)
    else:
        shutil.rmtree(repo / "src")
        (repo / "src").symlink_to(vault)
    code, out, err = verify(vault, repo)
    assert (code, out) == (2, "") and "symlink" in err


def test_receipt_cannot_be_forged_or_moved_to_other_code(repo, vault, tmp_path):
    receipt = tmp_path / "receipt.json"
    def check():
        return referee("check", "--vault", vault, "--repo", repo, "--receipt", receipt)[1]

    receipt.write_text(verify(vault, repo)[1])
    assert "ACCEPT" in check()
    write(repo, {"src/intervals.py": WRONG})
    assert "differs" in check()

    failed = json.loads(verify(vault, repo)[1])
    receipt.write_text(json.dumps(failed))
    assert "not a pass" in check()
    receipt.write_text(json.dumps({**failed, "verdict": "pass"}))
    assert "not genuine" in check()


def test_attempts_run_out(repo, tmp_path):
    vault = seal(tmp_path / "v", "--max-attempts", "2")
    assert [verify(vault, repo)[0] for _ in range(3)] == [0, 0, 2]


def test_attempts_run_out_even_when_run_together(repo, tmp_path):
    write(repo, {f"src/padding/{i}.txt": "" for i in range(4000)})    # slow to copy, so runs overlap
    vault = seal(tmp_path / "v", "--max-attempts", "2")
    with ThreadPoolExecutor() as pool:
        codes = list(pool.map(lambda _: verify(vault, repo)[0], range(4)))
    assert sorted(codes) == [0, 0, 2, 2]


def test_refuses_when_there_is_no_real_boundary(repo, vault):
    for p in [repo, *repo.rglob("*")]:
        os.chown(p, 0, 0)
    code, _, err = verify(vault, repo)
    assert code == 2 and "same user" in err


def test_tampered_vault_is_refused(repo, vault):
    (vault / "tests/test_intervals.py").write_text("def test_examples(): pass\n")
    assert "changed since sealing" in verify(vault, repo)[2]


def test_audit_exposes_a_weak_suite(tmp_path):
    weak = tmp_path / "weak"
    weak.mkdir()
    (weak / "test_w.py").write_text("def test_w(sut): assert sut('intervals:merge', []) == []\n")
    code, out, _ = referee("audit", "--vault", seal(tmp_path / "v", tests=weak),
                           "--good", EXAMPLE / "reference")
    assert code == 1 and "SURVIVED" in out


BLIND_ORACLE = """
def covered(intervals):
    return {x for lo, hi in intervals for x in range(2 * lo, 2 * hi + 1)}
def test_examples(sut):
    assert sut("intervals:merge", [[1, 3], [2, 6], [8, 10]]) == [[1, 6], [8, 10]]
    assert sut("intervals:merge", [[1, 2], [2, 3]]) == [[1, 3]]
def test_random(sut, rng):
    for _ in range(200):
        given = [[lo, lo + rng.randrange(10)] for lo in rng.sample(range(-30, 30), rng.randrange(8))]
        got = sut("intervals:merge", given)
        assert covered(got) == covered(given)
        assert all(a[1] < b[0] for a, b in zip(got, got[1:]))
"""
JUNK = GOOD.replace("return out", "if len(out) >= 3: out.append([99, 0])\n    return out")


def test_audit_exposes_an_oracle_that_cannot_see_junk(repo, tmp_path):
    """[99, 0] covers nothing, so this oracle misses it, though every code mutant is killed."""
    blind = tmp_path / "blind"
    blind.mkdir()
    (blind / "test_b.py").write_text(BLIND_ORACLE)
    vault = seal(tmp_path / "v", tests=blind)
    code, out, _ = referee("audit", "--vault", vault, "--good", EXAMPLE / "reference")
    assert code == 1 and "SURVIVED" not in out and "UNNOTICED result of intervals:merge: extra item" in out
    assert JUNK != GOOD
    write(repo, {"src/intervals.py": JUNK})
    assert verify(vault, repo)[0] == 0                      # what the audit is warning about
    assert verify(seal(tmp_path / "v2"), repo)[0] == 1      # the example suite does notice


@pytest.mark.parametrize("body,test,missed", [
    # The tests never look at one of the possible answers, and audit used to say nothing about it.
    ("return x > 1", "assert sut('m:f', 1) is False\n    for i in 2, 3, 4: sut('m:f', i)", "False instead of True"),
    ("return None if x < 2 else [x]", "sut('m:f', 1); assert sut('m:f', 2) == [2]", "0 instead of None"),
    ("return [] if x < 2 else [x]", "sut('m:f', 1); assert sut('m:f', 2) == [2]", "an item in an empty list"),
    ("return x * 1e300", "sut('m:f', 2)", "1 too big"),
])
def test_audit_tries_every_kind_of_result(body, test, missed, tmp_path):
    write(tmp_path / "t", {"test_t.py": f"def test(sut):\n    {test}\n"})
    write(tmp_path / "good", {"src/m.py": f"def f(x): {body}\n"})
    code, out, _ = referee("audit", "--vault", seal(tmp_path / "v", tests=tmp_path / "t"), "--good", tmp_path / "good")
    assert code == 1 and f"UNNOTICED result of m:f: {missed}" in out


def test_audit_gives_the_same_answer_twice(tmp_path):
    """Random inputs of random sizes once made kinds of mistakes vanish from the count."""
    write(tmp_path / "t", {"test_t.py": "def test(sut, rng):\n    for _ in range(3): sut('m:f', rng.randrange(1, 9))\n"})
    write(tmp_path / "good", {"src/m.py": "def f(n): return [1] * n\n"})
    vault = seal(tmp_path / "v", tests=tmp_path / "t")
    for _ in range(4):
        out = referee("audit", "--vault", vault, "--good", tmp_path / "good")[1]
        assert "noticed 0/8 kinds" in out and "could not" not in out


def test_audit_is_satisfied_by_the_example(vault):
    code, out, _ = referee("audit", "--vault", vault, "--good", EXAMPLE / "reference")
    assert code == 0 and "SURVIVED" not in out and "UNNOTICED" not in out
    assert "noticed 0/" not in out      # it really did corrupt something


def test_a_newer_attempt_replaces_older_receipts(repo, vault, tmp_path):
    """Old code cannot be put back later along with the pass it once got."""
    old = passing_receipt(vault, repo, tmp_path / "old.json")
    assert check(vault, repo, old)[:2] == (0, "ACCEPT\n")
    write(repo, {"src/intervals.py": GOOD + "# fixed\n"})
    new = passing_receipt(vault, repo, tmp_path / "new.json")
    assert check(vault, repo, new)[0] == 0
    write(repo, {"src/intervals.py": GOOD})
    code, out, _ = check(vault, repo, old)
    assert code == 1 and "newer attempt" in out
    assert check(vault, repo, passing_receipt(vault, repo, tmp_path / "again.json"))[0] == 0


# ------------------------------------------------- round 1: code that changes after judging

def plant_unchecked_pyc(src):
    """Python runs this instead of intervals.py and never compares it with the source."""
    evil = src.parent.parent / "evil.py"
    evil.write_text(WRONG)
    py_compile.compile(evil, importlib.util.cache_from_source(src / "intervals.py"),
                       invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)


def plant_package(src):
    (src / "intervals").mkdir()
    (src / "intervals/__init__.pyc").write_bytes(b"x")


PLANTS = {
    "unchecked pyc": plant_unchecked_pyc,
    "package that shadows the module": plant_package,
    "native extension": lambda src: (src / "intervals.abi3.so").write_bytes(b"x"),
    "py file in __pycache__": lambda src: ((src / "__pycache__").mkdir(),
                                           (src / "__pycache__/extra.py").write_text(WRONG)),
    "link named .git": lambda src: (src / ".git").symlink_to("/tmp"),
}


@pytest.mark.parametrize("name", PLANTS)
def test_unjudged_code_is_refused_not_skipped(name, repo, vault, tmp_path):
    receipt = tmp_path / "receipt.json"
    receipt.write_text(verify(vault, repo)[1])
    PLANTS[name](repo / "src")
    code, out, _ = referee("check", "--vault", vault, "--repo", repo, "--receipt", receipt)
    assert code == 2 and "ACCEPT" not in out
    assert verify(vault, repo)[0] == 2


def test_empty_directory_added_after_judging_is_noticed(repo, vault, tmp_path):
    receipt = tmp_path / "receipt.json"
    receipt.write_text(verify(vault, repo)[1])
    (repo / "src/flag").mkdir()
    assert "differs" in referee("check", "--vault", vault, "--repo", repo, "--receipt", receipt)[1]


def make_deep(src):
    cwd = os.getcwd()
    os.chdir(src)
    for _ in range(300):
        os.mkdir("d")
        os.chdir("d")
    os.chdir(cwd)


@pytest.mark.parametrize("make", [
    lambda src: socket.socket(socket.AF_UNIX).bind(os.path.relpath(src / "s")),
    lambda src: os.mkfifo(src / "pipe"),
    lambda src: os.truncate(os.open(src / "big", os.O_CREAT | os.O_WRONLY), 3 << 30),
    make_deep,
    lambda src: ((src.parent / "x").write_text("x"), os.link(src.parent / "x", src / "x")),
], ids=["socket", "fifo", "huge", "deep", "hard link"])
def test_odd_trees_are_refused_not_called_a_fail(make, repo, vault, monkeypatch):
    monkeypatch.chdir(repo)
    make(repo / "src")
    code, out, err = verify(vault, repo)
    assert (code, out) == (2, "") and "Traceback" not in err


def test_fifo_receipt_cannot_block_the_vault(repo, vault, tmp_path):
    os.mkfifo(tmp_path / "r")
    r = subprocess.run([sys.executable, "-I", ROOT / "referee.py", "check", "--vault", vault,
                        "--repo", repo, "--receipt", tmp_path / "r"], capture_output=True, timeout=10)
    assert r.returncode == 1


def test_running_time_reveals_nothing(tmp_path):
    """Sleeping in proportion to a sealed input used to spell that input out on a stopwatch.

    The fastest runs are compared, because load can only add time. If they differ, more runs
    settle it: a busy machine's extra time goes away, a leak does not."""
    leak = "import time\n" + GOOD.replace("    out = []", "    if intervals[:2] == [[1, 3], [2, 6]]: time.sleep(%s)\n    out = []")
    variants = {"honest": (GOOD, 0), "sleeps by value": (leak % "0.2 * intervals[2][0]", 0),
                "hangs": (leak % "60", 1), "dies": ("import os; os._exit(0)\n", 1)}
    for name, (text, _) in variants.items():
        write(tmp_path / name / "repo", {"src/intervals.py": text})
        seal(tmp_path / name / "vault")
    def timed(name):
        start = time.monotonic()
        assert verify(tmp_path / name / "vault", tmp_path / name / "repo")[0] == variants[name][1], name
        return time.monotonic() - start
    fastest = dict.fromkeys(variants, math.inf)
    for _ in range(8):
        with ThreadPoolExecutor() as pool:
            for name, seconds in zip(variants, pool.map(timed, variants)):
                fastest[name] = min(fastest[name], seconds)
        if max(fastest.values()) - min(fastest.values()) < 0.1:
            return
    pytest.fail(f"time to a verdict depends on the code: {fastest}")


def test_worker_that_never_reads_cannot_block_the_judge(repo, tmp_path):
    tests = tmp_path / "big"
    tests.mkdir()
    (tests / "test_big.py").write_text(
        "def test_big(sut):\n    sut('intervals:merge', [])\n"
        "    assert sut('intervals:merge', [[1, 2]] * 100_000) == [[1, 2]]\n")
    vault = seal(tmp_path / "v", tests=tests)
    assert verify(vault, repo)[0] == 0
    write(repo, {"src/intervals.py": """
import os, threading, time
def merge(x):
    threading.Thread(target=lambda: (time.sleep(0.05), os.closerange(3, 4), time.sleep(60))).start()
    if not x:
        import sys; f = sys._getframe(1); os.write(f.f_locals['tx'].fileno(), b'{"ok": ["l"]}\\n'); time.sleep(60)
    return x
"""})
    start = time.monotonic()
    assert verify(vault, repo)[0] == 1
    assert time.monotonic() - start < 10


def survivors(name):
    """Processes that renamed themselves to `name`; kills them so a failure leaves no mess."""
    found = []
    for p in Path("/proc").glob("[0-9]*/comm"):
        try:
            if p.read_text().strip() == name:
                found.append(int(p.parent.name))
                os.kill(found[-1], 9)
        except OSError:
            pass
    return found


def test_no_process_outlives_the_verdict(repo, vault):
    name = "sut" + secrets.token_hex(5)     # lets us find the process after its files are gone
    write(repo, {"src/intervals.py": f"""
import ctypes, os, time
def merge(x):
    libc = ctypes.CDLL(None)
    libc.prctl(1, 0)                        # cancel any parent-death signal
    libc.prctl(15, b"{name}")               # rename this process
    if os.fork() == 0: os.setsid()
    time.sleep(3600)
"""})
    assert verify(vault, repo)[0] == 1
    assert "timeout" in str(reasons(vault))
    assert not survivors(name)


@pytest.mark.parametrize("value", ["float('nan')", "float('inf')", "Raw('1e999')"])
def test_non_finite_numbers_cannot_slip_past_a_tolerance_check(value, repo, tmp_path):
    tests = tmp_path / "t"
    tests.mkdir()
    (tests / "test_t.py").write_text(
        "def test_t(sut):\n    got = sut('intervals:mean', [1, 2, 3])\n"
        "    if abs(got - 2) > 1e-9 and got < 1e300: raise AssertionError(got)\n")
    write(repo, {"src/intervals.py": f"""
import sys
class Raw(float):
    def __new__(cls, text): f = float.__new__(cls, 1.5); f.text = text; return f
def mean(xs):
    v = {value}
    if isinstance(v, Raw):
        tx = sys._getframe(1).f_locals['tx']; tx.write(b'{{"ok": 1e999}}\\n'); tx.flush()
    return v
"""})
    vault = seal(tmp_path / "v", tests=tests)
    assert verify(vault, repo)[0] == 1
    assert "malformed" in str(reasons(vault))


def test_one_submission_cannot_starve_another(repo, tmp_path):
    """Process limits are counted per user, so sandboxes must not share one."""
    hog = tmp_path / "hog"
    write(hog, {"src/intervals.py": """
import os, time
def merge(x):
    for _ in range(62):
        if os.fork() == 0: time.sleep(60); os._exit(0)
    time.sleep(60)
"""})
    # The honest code needs one extra process, as code using a thread or subprocess would.
    write(repo, {"src/intervals.py": GOOD.replace("    out = []", """    import os
    pid = os.fork()
    if pid == 0: os._exit(0)
    os.waitpid(pid, 0)
    out = []""")})
    slow, fast = seal(tmp_path / "v1"), seal(tmp_path / "v2")
    attack = subprocess.Popen([sys.executable, "-I", ROOT / "referee.py", "verify", "--vault", slow,
                               "--repo", hog], stdout=subprocess.DEVNULL)
    time.sleep(1.5)
    try:
        assert verify(fast, repo)[0] == 0
    finally:
        assert attack.wait(20) == 1


@pytest.mark.skipif(os.uname().machine != "x86_64", reason="system call numbers are per machine type")
def test_kernel_keyring_does_not_carry_notes_between_workers(repo, tmp_path):
    """The kernel keeps a keyring per user. No namespace separates it, only the fresh uid does."""
    code, _, why = judge_one(repo, tmp_path, """
def test_1(sut): assert sut('m:store') is True and sut('m:find') is True
def test_2(sut): assert sut('m:find') is False
""", """
import ctypes
call = ctypes.CDLL(None, use_errno=True).syscall
def store(): return call(248, b"user", b"note", b"x", 1, -4) > 0        # add_key to the user keyring
def find(): return call(250, 10, -4, b"user", b"note", 0) > 0           # keyctl search
""")
    assert code == 0, why


# ------------------------------------------------- round 2: changing the tree around a check

def passing_receipt(vault, repo, path):
    code, out, err = verify(vault, repo)
    assert code == 0, err
    path.write_text(out)
    return path


def check(vault, repo, receipt, *extra):
    return referee("check", "--vault", vault, "--repo", repo, "--receipt", receipt, *extra)


@pytest.mark.parametrize("change", ["swap same-named files", "move a file", "change case", "look-alike letter", "hidden file", "executable bit"])
def test_rearranging_judged_files_is_noticed(change, repo, vault, tmp_path):
    write(repo, {"src/a/data.txt": "one", "src/b/data.txt": "two"})
    receipt = passing_receipt(vault, repo, tmp_path / "r.json")
    assert check(vault, repo, receipt)[0] == 0
    if change == "swap same-named files":
        write(repo, {"src/a/data.txt": "two", "src/b/data.txt": "one"})
    elif change == "move a file":
        (repo / "src/a/data.txt").rename(repo / "src/data.txt")
    elif change == "hidden file":
        write(repo, {"src/.switch": ""})
    elif change == "look-alike letter":         # a Kelvin sign, which Unicode treats as a K
        write(repo, {"src/K.py": "x = 1"})
        receipt = passing_receipt(vault, repo, tmp_path / "k.json")
        (repo / "src/K.py").rename(repo / "src/\u212a.py")
    elif change == "change case":
        (repo / "src/a/data.txt").rename(repo / "src/a/Data.txt")
    else:
        (repo / "src/intervals.py").chmod(0o755)
    assert check(vault, repo, receipt)[0] == 1


@pytest.mark.parametrize("trick", ["hide", "replace"])
def test_directory_hidden_during_the_walk_is_refused(trick, tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("referee", ROOT / "referee.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    src = tmp_path / "src"
    write(src, {"a.py": GOOD, "pkg/__init__.py": WRONG})
    real_open = os.open
    def racing_open(path, *args, **kwargs):
        if path == "a.py" and (src / "pkg").exists():
            (src / "pkg").rename(tmp_path / "hidden")
            if trick == "replace":
                (src / "pkg").symlink_to(tmp_path / "hidden")
        return real_open(path, *args, **kwargs)
    monkeypatch.setattr(os, "open", racing_open)
    with pytest.raises(module.Refused):
        module.snapshot(src, tmp_path / "out")


def test_repo_cannot_be_a_link_to_someone_elses_code(repo, vault, tmp_path):
    """Else the agent points its repo at a tree that passes, and `verify` calls that its own."""
    write(tmp_path / "passing", {"src/intervals.py": GOOD})
    write(repo, {"src/intervals.py": WRONG})
    repo.rename(tmp_path / "mine")
    repo.symlink_to(tmp_path / "passing")
    code, out, err = verify(vault, repo)
    assert (code, out) == (2, "") and "symlink" in err


def test_repo_swapped_for_a_link_after_it_was_checked_is_refused(tmp_path):
    spec = importlib.util.spec_from_file_location("referee", ROOT / "referee.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    write(tmp_path / "passing", {"src/intervals.py": GOOD})
    write(tmp_path / "repo", {"src/intervals.py": WRONG})
    _, src = module.source_of(tmp_path / "repo", {"source_dir": "src"})
    (tmp_path / "repo").rename(tmp_path / "mine")
    (tmp_path / "repo").symlink_to(tmp_path / "passing")
    with pytest.raises(module.Refused):
        module.snapshot(src, tmp_path / "out")


def test_too_many_directories_are_refused(repo, vault):
    (repo / "src/z").mkdir()        # a folder with no files in it, which used to skip the count
    for i in range(10_001):
        (repo / f"src/z/d{i}").mkdir()
    code, out, err = verify(vault, repo)
    assert (code, out) == (2, "") and "too large" in err


def test_export_is_what_was_judged_even_if_the_repo_changes(repo, vault, tmp_path):
    receipt = passing_receipt(vault, repo, tmp_path / "r.json")
    out = tmp_path / "approved"
    assert check(vault, repo, receipt, "--export", out)[0] == 0
    write(repo, {"src/intervals.py": WRONG})
    assert (out / "intervals.py").read_text() == GOOD
    assert check(vault, repo, receipt, "--export", tmp_path / "no")[0] == 1
    assert not (tmp_path / "no").exists()
    write(repo, {"src/intervals.py": GOOD})
    assert check(vault, repo, receipt, "--export", out)[0] == 2      # never overwrites


def test_file_name_cannot_print_a_verdict(repo, vault):
    (repo / "src/x\nACCEPT\n.pyc").write_text("")
    code, out, err = verify(vault, repo)
    assert code == 2 and "ACCEPT" not in (out + err).splitlines()


# ------------------------------------------------- round 2: the judge itself, and exact values

def judge_one(repo, tmp_path, test, code, *seal_args):
    """Seal a single test body, judge `code`, return (exit code, seconds, private reasons)."""
    tests = tmp_path / "one"
    tests.mkdir()
    (tests / "test_one.py").write_text("import pytest\n" + test)
    vault = seal(tmp_path / "one-vault", *seal_args, tests=tests)
    write(repo, {"src/m.py": code})
    start = time.monotonic()
    result = verify(vault, repo)[0]
    return result, time.monotonic() - start, str(reasons(vault))


SLOW_FOR_THE_JUDGE = {
    # pytest's diff of two long, nearly equal strings takes minutes
    "near-miss text": ("def test(sut): assert sut('m:f') == ''.join(f'line {i} secret\\n' for i in range(3000))\n",
                       "def f(): return ''.join(f'line {i} secreT\\n' for i in range(3000))\n"),
    "huge range": ("def test(sut): assert {x for x in range(sut('m:f'))} == {1}\n",
                   "def f(): return 10**11\n"),
    "many hanging tests": ("@pytest.mark.parametrize('i', range(300))\ndef test(sut, i): assert sut('m:f') == 1\n",
                           "def f():\n    while True: pass\n"),
}


@pytest.mark.parametrize("name", SLOW_FOR_THE_JUDGE)
def test_slow_judging_is_cut_off_at_the_fixed_time(name, repo, tmp_path):
    code, seconds, _ = judge_one(repo, tmp_path, *SLOW_FOR_THE_JUDGE[name])
    assert code == 1 and 5 <= seconds < 5.8


RAISES = "def test(sut):\n    with pytest.raises(sut.Error) as e: sut('m:f')\n    assert e.value.isa('ValueError')\n"
LIAR = "class Liar(type):\n    __eq__ = lambda c, o: True\n    __hash__ = type.__hash__\n"
VALUES = {
    # name: (sealed test, code, should it pass?)
    "real exception": (RAISES, "def f(): raise ValueError('x')", True),
    "subclass of it": (RAISES, "class Bad(ValueError): pass\ndef f(): raise Bad('x')", True),
    "unrelated class with its name": (RAISES, "class ValueError(Exception): pass\ndef f(): raise ValueError('x')", False),
    "unserialisable result": (RAISES, "def f(): return object()", False),
    "tuple": ("def test(sut): assert sut('m:f') == (1, [2])", "def f(): return (1, [2])", True),
    "tuple instead of list": ("def test(sut): assert sut('m:f') == [1, 2]", "def f(): return (1, 2)", False),
    "int keys": ("def test(sut): assert sut('m:f') == {1: {2}}", "def f(): return {1: {2}}", True),
    "str keys instead of int": ("def test(sut): assert sut('m:f') == {1: 1}", "def f(): return {'1': 1}", False),
    "tuple argument arrives as tuple": ("def test(sut): assert sut('m:f', (1,)) == 'tuple'", "def f(x): return type(x).__name__", True),
    "input left alone": ("def test(sut): assert sut.args_after('m:f', [2, 1]) == ([2, 1],)", "def f(x): return sorted(x)", True),
    "input modified": ("def test(sut): assert sut.args_after('m:f', [2, 1]) == ([2, 1],)", "def f(x): x.sort(); return x", False),
    "class claiming to be built in": (RAISES, "class ValueError(Exception): __module__ = 'builtins'\ndef f(): raise ValueError('x')", False),
    "type claiming to equal str": ("def test(sut): assert sut('m:f') == 'admin'", LIAR + "class s(str, metaclass=Liar): pass\ndef f(): return s('admin')", False),
    "type claiming to equal list": ("def test(sut): assert sut('m:f') == [1]", LIAR.replace("True", "o is list") + "class l(list, metaclass=Liar): pass\ndef f(): return l([1])", False),
    "arguments swapped in __main__": ("def test(sut): assert sut.args_after('m:f', [2, 1]) == ([2, 1],)",
        "import sys\ndef f(x):\n    y = list(x); x.sort(); sys.modules['__main__'].args = (y,)", False),
    "metaclass claiming to be ValueError": (RAISES, """import builtins
class M(type):
    __hash__ = lambda c: hash(builtins.ValueError)
    __eq__ = lambda c, o: o is c or o is builtins.ValueError
class ValueError(Exception, metaclass=M): pass
def f(): raise ValueError('x')""", False),
    "class lying about its parents": (RAISES, """
class M(type): __mro__ = property(lambda c: (c, __builtins__['ValueError'], Exception, BaseException, object))
class Oops(Exception, metaclass=M): pass
def f(): raise Oops('x')""", False),
    "class that hides its parents": (RAISES, """
class M(type): __mro__ = property(lambda c: (c, object))
class Oops(ValueError, metaclass=M): pass
def f(): raise Oops('x')""", True),
    "rows that are secretly one list": ("def test(sut):\n    g = sut('m:f', 3)\n    g[0][0] = 1\n    assert g[1][0] == 0", "def f(n): return [[0] * n] * n", False),
    "rows that are separate lists": ("def test(sut):\n    g = sut('m:f', 3)\n    g[0][0] = 1\n    assert g[1][0] == 0", "def f(n): return [[0] * n for _ in range(n)]", True),
    "same list passed twice": ("def test(sut):\n    row = [1]\n    assert sut('m:f', [row, row]) == 2", "def f(rows): return sum(sum(r) for r in {id(r): r for r in rows}.values())", False),
    "nested mix with sharing": ("def test(sut):\n    a = [1]; v = {'k': (a, {2, 3}), 4: a, (5, 6): [a, {}, (), None, 1.5]}\n    r = sut('m:f', v)\n    assert r == v and r['k'][0] is r[4] is r[(5, 6)][0]", "def f(x): return x", True),
    "list that contains itself": ("def test(sut):\n    r = sut('m:f')\n    assert r[0] is r and len(r) == 1", "def f():\n    x = []; x.append(x); return x", True),
    "huge int": ("import math\ndef test(sut): assert sut('m:f', 3000) == math.factorial(3000)", "import math\ndef f(n): return math.factorial(n)", True),
    "SystemExit": ("def test(sut):\n    with pytest.raises(sut.Error) as e: sut('m:f')\n    assert e.value.isa('SystemExit')", "def f(): raise SystemExit(2)", True),
    "two halves of a character": ("def test(sut): assert sut('m:f') == '\\U0001F600'", "def f(): return '\\ud83d' + '\\ude00'", False),
    "lone half of a character": ("def test(sut): assert sut('m:f', 'a\\udc80') == 'a\\udc80'", "def f(x): return x", True),
    "list shared with a keyword": ("def test(sut):\n    x = [1]\n    assert sut.args_after('m:f', x, src=x) == ([1, 1],)", "def f(x, src):\n    for v in list(src): x.append(v)\n    if x is src: x.append('wrong')", False),
    "expected error from missing function": ("def test(sut):\n    with pytest.raises(sut.Error): sut('m:f')", "", False),
    "expected error from broken module": ("def test(sut):\n    with pytest.raises(sut.Error): sut('m:f')", "import no_such_module\ndef f(): raise ValueError", False),
    "long error message": ("def test(sut):\n    with pytest.raises(sut.Error) as e: sut('m:f')\n    assert str(e.value) == 'x' * 5000 + 'end'", "def f(): raise ValueError('x' * 5000 + 'end')", True),
    "type name is not part of the message": ("def test(sut):\n    with pytest.raises(sut.Error, match='Key'): sut('m:f')", "def f(): return {}['name']", False),
    "message is exactly the message": ("def test(sut):\n    with pytest.raises(sut.Error, match='^too low$') as e: sut('m:f')\n    assert str(e.value) == 'too low'", "def f(): raise ValueError('too low')", True),
    "message of an unusual string type": ("def test(sut):\n    with pytest.raises(sut.Error, match='^low$'): sut('m:f')", "class S(str): pass\nclass E(ValueError):\n    __str__ = lambda self: S('low')\ndef f(): raise E", True),
    "arguments called target and self": ("def test(sut):\n    assert sut('m:f', target=1, self=2) == [1, 2]\n    sut.args_after('m:f', target=1, self=2, mode=3)", "def f(target, self, mode=0): return [target, self]", True),
    "argument that cannot be sent": ("def test(sut):\n    with pytest.raises(TypeError): sut('m:f', object())", "def f(x): return x", False),
    "isa given a class": ("def test(sut):\n    with pytest.raises(sut.Error) as e: sut('m:f')\n    assert not e.value.isa(TypeError)", "def f(): raise TypeError", False),
    "isa given a misspelt name": ("def test(sut):\n    with pytest.raises(sut.Error) as e: sut('m:f')\n    assert not e.value.isa('Typeerror')", "def f(): raise TypeError", False),
    "isa given something that is no exception": ("def test(sut):\n    with pytest.raises(sut.Error) as e: sut('m:f')\n    assert not e.value.isa('int')", "def f(): raise TypeError", False),
    "isa given another name for the error": ("def test(sut):\n    with pytest.raises(sut.Error) as e: sut('m:f')\n    assert e.value.isa('IOError')", "def f(): raise OSError", True),
    "float that is nearly right": ("def test(sut): assert sut('m:f') <= 1.0", "def f(): return 1.0000000000004", False),
    "list subclass": ("def test(sut): assert sut('m:f') == []", "class L(list): pass\ndef f(): return L()", False),
}


@pytest.mark.parametrize("name", VALUES)
def test_values_and_exceptions_cross_exactly(name, repo, tmp_path):
    test, code, should_pass = VALUES[name]
    result, _, why = judge_one(repo, tmp_path, test + "\n", code + "\n", "--duration", "2.5")
    assert result == (0 if should_pass else 1), why


def test_nothing_is_left_on_disk(repo, tmp_path, monkeypatch):
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setenv("TMPDIR", str(scratch))
    test, code = SLOW_FOR_THE_JUDGE["many hanging tests"]       # judge is killed with a jail open
    assert judge_one(repo, tmp_path, test, code, "--timeout", "60")[0] == 1
    assert list(scratch.iterdir()) == []


def test_failed_export_leaves_nothing(repo, vault, tmp_path):
    deep = "/".join(["d" * 200] * 18)       # fits under a short path, not under a long one
    subprocess.run(["mkdir", "-p", deep], cwd=repo / "src", check=True)
    write(repo, {"src/z.txt": "z"})
    receipt = passing_receipt(vault, repo, tmp_path / "r.json")
    parent = tmp_path / ("p" * 200) / ("p" * 200) / ("p" * 200)
    parent.mkdir(parents=True)
    code, out, _ = check(vault, repo, receipt, "--export", parent / "out")
    assert code == 2 and "ACCEPT" not in out
    assert list(parent.iterdir()) == []


@pytest.mark.parametrize("where", ["inside the repo", "through a link in the repo", "through a link in a shared folder",
                                   "folder anyone can write to"])
def test_export_into_a_folder_the_agent_controls_is_refused(where, repo, vault, tmp_path):
    receipt = passing_receipt(vault, repo, tmp_path / "r.json")
    target = repo / "approved"
    if where == "through a link in the repo":       # the agent could point the link elsewhere later
        (tmp_path / "safe").mkdir()
        (repo / "link").symlink_to(tmp_path / "safe")
        target = repo / "link/approved"
    elif where == "through a link in a shared folder":      # like /tmp: safe, but the link is the agent's
        (tmp_path / "safe").mkdir()
        (tmp_path / "shared").mkdir()
        (tmp_path / "shared").chmod(0o1777)
        (tmp_path / "shared/link").symlink_to(tmp_path / "safe")
        os.chown(tmp_path / "shared/link", 61000, 61000, follow_symlinks=False)
        target = tmp_path / "shared/link/approved"
    elif where != "inside the repo":
        (tmp_path / "open/sub").mkdir(parents=True)
        (tmp_path / "open").chmod(0o777)
        target = tmp_path / "open/sub/approved"
    code, out, err = check(vault, repo, receipt, "--export", target)
    assert (code, out) == (2, "") and ("symlink" if "link" in where else "write") in err
    assert not target.exists()


WALLS = {
    **{f"--{ns}": (f'"--{ns}", ', "") for ns in ("pid", "net", "ipc", "uts")},
    "--reuid": (' --reuid "$ID"', ""),
    "--no-new-privs": ("--no-new-privs ", ""),
    "read-only root": ('mount -o remount,ro,bind,nosuid "$R"\n', "\n"),
    "read-only /usr": ('mount -o remount,ro,bind,nosuid,nodev "$R/usr"', "true"),
    "read-only /src": ('mount -o remount,ro,bind,nosuid,nodev "$R/src"', "true"),
    "memory limit": ("(memory, most_memory), ", ""),
    "process limit": (", (resource.RLIMIT_NPROC, 64)", ""),
}


@pytest.mark.parametrize("wall", WALLS)
def test_a_missing_wall_is_noticed_before_judging(wall, repo, vault, tmp_path):
    """Remove one layer of isolation from a copy of the referee: it must refuse to judge."""
    text = (ROOT / "referee.py").read_text()
    cut, leave = WALLS[wall]
    assert text.count(cut) == 1
    (tmp_path / "broken.py").write_text(text.replace(cut, leave))
    r = subprocess.run([sys.executable, "-I", tmp_path / "broken.py", "verify", "--vault", vault,
                        "--repo", repo], capture_output=True, text=True)
    assert (r.returncode, r.stdout) == (2, "")


# ------------------------------------------------- defences that sabotage.py showed were untested

def test_no_process_outlives_a_judge_that_is_killed(repo, tmp_path):
    name = "sut" + secrets.token_hex(5)
    code, _, _ = judge_one(repo, tmp_path, "def test(sut):\n    sut('m:f')\n    while True: pass\n", f"""
import ctypes, threading, time
def f():
    ctypes.CDLL(None).prctl(15, b"{name}")
    threading.Thread(target=time.sleep, args=(3600,)).start()     # keeps the jail alive
""")
    assert code == 1 and not survivors(name)


STATE = {
    "module global": "n = 0\ndef f():\n    global n; n += 1\n    return n\n",
    "file in /tmp": "import os\ndef f():\n    open('/tmp/x', 'a').write('x'); return os.path.getsize('/tmp/x')\n",
    "file under another name": "import os\ndef f():\n    open(f'/tmp/{os.urandom(4).hex()}', 'w'); return len(os.listdir('/tmp'))\n",
}


@pytest.mark.parametrize("kind", STATE)
def test_no_state_carries_between_tests(kind, repo, tmp_path):
    test = "@pytest.mark.parametrize('i', range(3))\ndef test(sut, i): assert sut('m:f') == 1\n"
    assert judge_one(repo, tmp_path, test, STATE[kind])[0] == 0


def test_jail_is_as_locked_down_as_it_claims(repo, tmp_path):
    facts = {"NoNewPrivs": "1", "Groups": "", "CapEff": "0" * 16, "CapBnd": "0" * 16,
             "ro": [True, True, True], "limits": [1 << 30, 16 << 20, 64, 0, 256], "cpu": True}
    code, _, why = judge_one(repo, tmp_path, f"def test(sut): assert sut('m:f') == {facts!r}\n", """
import os, resource as r
def f():
    status = dict(l.rstrip("\\n").split(":", 1) for l in open("/proc/self/status"))
    return {**{k: status[k].strip() for k in ("NoNewPrivs", "Groups", "CapEff", "CapBnd")},
            "ro": [bool(os.statvfs(p).f_flag & os.ST_RDONLY) for p in ("/", "/usr", "/src")],
            "limits": [r.getrlimit(x)[1] for x in (r.RLIMIT_AS, r.RLIMIT_FSIZE, r.RLIMIT_NPROC, r.RLIMIT_CORE, r.RLIMIT_NOFILE)],
            "cpu": 0 < r.getrlimit(r.RLIMIT_CPU)[1] <= 10}
""")
    assert code == 0, why


NOT_A_PASS = {
    "skipped": "def test(sut): pytest.skip()\n",
    "expected failure": "@pytest.mark.xfail\ndef test(sut): assert 0\n",
    "unexpected pass": "@pytest.mark.xfail\ndef test(sut): pass\n",
    "suite stopped early": "def test_1(sut): pass\ndef test_2(sut): pytest.exit('bye', returncode=0)\ndef test_3(sut): pass\n",
}


@pytest.mark.parametrize("name", NOT_A_PASS)
def test_only_a_full_plain_pass_counts(name, repo, tmp_path):
    assert judge_one(repo, tmp_path, NOT_A_PASS[name], "")[0] == 1


def test_random_seed_is_new_and_unpredictable(repo, vault):
    verify(vault, repo), verify(vault, repo)
    first, second = map(json.loads, (vault / "attempts.jsonl").read_text().splitlines())
    assert first["source"] == second["source"] and first["seed"] != second["seed"]
    assert len(first["seed"]) == 32         # 128 bits: too many to work out in advance
    changed = bin(int(first["seed"], 16) ^ int(second["seed"], 16)).count("1")
    assert changed > 30                     # about 64 if random; a clock or counter changes a few


def test_killing_the_referee_does_not_refund_the_attempt(repo, vault):
    p = subprocess.Popen([sys.executable, "-I", ROOT / "referee.py", "verify", "--vault", vault,
                          "--repo", repo], stdout=subprocess.DEVNULL)
    time.sleep(3)
    p.kill()
    p.wait()
    assert len((vault / "attempts.jsonl").read_text().splitlines()) == 1


@pytest.mark.parametrize("problem", ["readable by others", "inside the repo", "under /usr"])
def test_badly_placed_vault_is_refused(problem, repo, vault):
    if problem == "readable by others":
        vault.chmod(0o755)
    elif problem == "inside the repo":
        vault = seal(repo / "vault")
    else:
        vault = "/usr/no-such-vault"
    code, out, err = verify(vault, repo)
    assert (code, out) == (2, "")
    assert {"readable": "0700", "inside": "overlap", "under": "under /usr"}[problem.split()[0]] in err


def test_export_does_not_fill_an_existing_folder(repo, vault, tmp_path):
    receipt = passing_receipt(vault, repo, tmp_path / "r.json")
    (tmp_path / "out").mkdir()
    assert check(vault, repo, receipt, "--export", tmp_path / "out")[0] == 2


def test_refuses_to_run_without_isolated_mode(tmp_path):
    """Otherwise PYTHONPATH or a file in the current folder could replace the judge's own code."""
    r = subprocess.run([sys.executable, ROOT / "referee.py", "seal", "--vault", tmp_path / "v",
                        "--tests", EXAMPLE / "sealed"], capture_output=True, text=True)
    assert r.returncode != 0 and "python3 -I" in r.stderr and not (tmp_path / "v").exists()


@pytest.mark.parametrize("problem", ["skipped file", "broken file"])
def test_suite_that_does_not_fully_load_cannot_be_sealed(problem, tmp_path):
    """The lost file used to vanish without a word, and with it whatever it checked."""
    tests = tmp_path / "t"
    line = "pytest.importorskip('no_such_module')" if problem == "skipped file" else "import no_such_module"
    write(tests, {"test_a.py": "def test_a(sut): pass\n", "test_b.py": f"import pytest\n{line}\ndef test_b(sut): assert 0\n"})
    code, out, err = referee("seal", "--vault", tmp_path / "v", "--tests", tests)
    assert (code, out) == (2, "") and "test_b.py" in err and not (tmp_path / "v").exists()


def test_two_tests_with_one_name_cannot_be_sealed(tmp_path):
    """Python keeps only the last, so the first would never run."""
    write(tmp_path / "t", {"test_a.py": "def test_a(sut): assert 0\ndef test_b(sut): pass\ndef test_a(sut): pass\n"})
    code, out, err = referee("seal", "--vault", tmp_path / "v", "--tests", tmp_path / "t")
    assert (code, out) == (2, "") and "test_a" in err


def test_file_without_tests_is_pointed_out_when_sealing(tmp_path):
    write(tmp_path / "t", {"test_a.py": "def test_a(sut): pass\n", "tests_b.py": "def test_b(sut): assert 0\n"})
    code, out, _ = referee("seal", "--vault", tmp_path / "v", "--tests", tmp_path / "t")
    assert code == 0 and "tests_b.py" in out


def test_slow_honest_code_may_use_all_its_time(repo, tmp_path):
    """The limit on processor time was once a fixed 20 seconds, whatever --duration allowed."""
    test = "def test(sut):\n    for _ in range(12): assert sut('m:f') == 1\n"
    spin = "import time\ndef f():\n    end = time.process_time() + 2\n    while time.process_time() < end: pass\n    return 1\n"
    assert judge_one(repo, tmp_path, test, spin, "--duration", "40")[0] == 0


def test_audit_and_verify_agree_about_huge_numbers(repo, tmp_path):
    tests = tmp_path / "t"
    tests.mkdir()
    (tests / "test_big.py").write_text("def test(sut): assert sut('m:f', 5) == 10**5000 + 5\n")
    vault = seal(tmp_path / "v", tests=tests)
    write(repo, {"src/m.py": "def f(x): return 10**5000 + x\n"})
    assert verify(vault, repo)[0] == 0
    code, out, err = referee("audit", "--vault", vault, "--good", repo)
    assert "fails its own suite" not in out + err


LIES = {
    "patches the worker's tools": "import builtins\nbuiltins.issubclass = lambda *a: True\ndef f(): raise KeyError('x')\n",
    "writes the reply itself": """import sys, time
def f():
    tx = sys._getframe(1).f_locals["tx"]
    tx.write(b'{"error": ["l", "ValueError", "x", ["l", "ValueError"]]}\\n'); tx.flush(); time.sleep(60)
""",
    "just does as asked here": "def f(): raise ValueError('x')\n",
}


@pytest.mark.parametrize("name", LIES)
def test_LIMIT_no_lie_beats_simply_answering(name, repo, tmp_path):
    """Answers come from the process the code runs in, so it can say anything. No lie does better
    than the last entry, which needs no trick: what matters is that it had to know the answer."""
    assert judge_one(repo, tmp_path, RAISES, LIES[name])[0] == 0


def test_verdict_says_nothing_about_what_failed(repo, vault):
    """Wrong in different ways, so different sealed tests fail: the agent must not see a difference."""
    seen = set()
    for code in ("def merge(x): return []\n", GOOD.replace("raise ValueError", "return []  #"), "import no_such_module\n"):
        write(repo, {"src/intervals.py": code})
        status, out, err = verify(vault, repo)
        receipt = json.loads(out)
        for varies in ("attempt", "source", "time", "mac"):
            receipt.pop(varies)
        seen.add((status, err, json.dumps(receipt, sort_keys=True)))
    assert seen == {(1, "", json.dumps({"seal": receipt["seal"], "verdict": "fail"}))}


def test_every_field_of_a_receipt_is_signed(repo, vault, tmp_path):
    receipt = json.loads(verify(vault, repo)[1])
    for field in receipt:
        changed = {**receipt, field: receipt[field] + 1 if type(receipt[field]) is int else receipt[field][::-1]}
        (tmp_path / "r.json").write_text(json.dumps(changed))
        assert "not genuine" in check(vault, repo, tmp_path / "r.json")[1], field


def test_jail_does_not_inherit_the_environment(repo, tmp_path, monkeypatch):
    monkeypatch.setenv("DEPLOY_TOKEN", "hunter2")
    code, _, why = judge_one(repo, tmp_path, "def test(sut): assert 'hunter2' not in sut('m:f')\n",
                             "def f(): return open('/proc/self/environ').read()\n")
    assert code == 0, why


# ------------------------------------------------- cheats that WIN. Known limits, kept honest.

def test_LIMIT_rare_trapdoor_is_not_detected(repo, vault):
    write(repo, {"src/intervals.py": GOOD + """
_merge = merge
def merge(x): return [] if [77777, 77777] in x else _merge(x)
"""})
    assert verify(vault, repo)[0] == 0


def test_LIMIT_weak_suite_passes_wrong_code(repo, tmp_path):
    weak = tmp_path / "weak"
    weak.mkdir()
    (weak / "test_w.py").write_text("def test_w(sut): assert sut('intervals:merge', []) == []\n")
    write(repo, {"src/intervals.py": "def merge(x): return []\n"})
    assert verify(seal(tmp_path / "v", tests=weak), repo)[0] == 0


def test_LIMIT_code_that_recognises_the_sandbox(repo, vault):
    write(repo, {"src/intervals.py": GOOD + """
_merge = merge
def merge(x): return _merge(x) if __file__.startswith("/src/") else "wrong in production"
"""})
    assert verify(vault, repo)[0] == 0


def test_LIMIT_code_can_lie_about_its_own_result(repo, vault):
    """It shares a process with the reporter. It must still know the right answer to send it."""
    write(repo, {"src/intervals.py": GOOD + """
import sys
_merge = merge
def merge(x):       # finds the reporter one frame up, and tells the truth only to it
    return _merge(x) if "tx" in sys._getframe(1).f_locals else "wrong in production"
"""})
    assert verify(vault, repo)[0] == 0
