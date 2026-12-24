"""Remove each defence of the referee in turn and check that some test notices.

A defence whose removal goes unnoticed is one we only believe in. Needs Linux and root.
Run: python3 tests/sabotage.py [words to select entries]     Exit code 1 if anything survives."""
import os, re, shutil, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = ["referee.py", *(str(p.relative_to(ROOT)) for p in sorted(ROOT.glob("adapters/*/*")) if p.is_file())]
# name: (code to remove, what is left, pytest -k filter for the tests that ought to notice)
DEFENCES = {
    "merged items refused": ("if len(out) != len(rest):", "if False:", "values_that_would_change"),
    "extra mounts read-only": ('mount -o remount,ro,bind,nosuid,nodev "$R$2"', "true", "right_code_passes and typescript"),
    "preflight sees extra mounts": ("probe.mounts, probe.memory = probe.mounts + extra, memory", "probe.memory = memory", "missing_wall_is_noticed_in_other"),
    "preflight sees memory limit": ("probe.mounts, probe.memory = probe.mounts + extra, memory", "probe.mounts = probe.mounts + extra", "missing_wall_is_noticed_in_other"),
    "rival files refused": ("if seen.setdefault(stem, path) != path:", "if False:", "two_files"),
    "sealed adapter is checked": ('if snapshot(vault / "adapter", tmp) != config["adapter"]:', "if False:", "changed_adapter"),
    "tools others can swap refused": ("if at := writable_by_others(Path(path)):", "if at := None:", "others_can_swap"),
    "broken toolchain refused": ('if said != "works":', "if False:", "broken_toolchain"),
    "isa knows the language": ("if self.errors is not None:", "if False:", "javascript_errors"),
    "js: big arguments refused": ("if (typeof v === \"number\" && !Number.isSafeInteger(v)", "if (false", "never_receives"),
    "js: halves of a character": ("if (rest.some((c, i) => i && isPair(rest[i - 1], c)))", "if (false)", "never_receives"),
    "js: class instances refused": ('} else throw new Unusable("an instance of a class is not plain data");', '} else out.push(\'"d"\');', "values_that_would_change"),
    "js: background errors seen": ("await new Promise((done) => later(done));", "", "in_the_background"),
    "js: a Map is not an object": ("out.push('\"m\"')", "out.push('\"d\"')", "returned_map"),
    "js: a throw is not a rejection": ('if (mode === "promise") throw new Unusable("this function threw', 'if (false) throw new Unusable("this function threw', "asked_for"),
    "js: no this for exports": ("types.isModuleNamespaceObject(found) ? undefined : found,", "found,", "this_is_what"),
    "js: Node picks the file": ("    try {\n      return next(name, context);", "    try {\n      throw new Error();", "ones_node_picks"),
    "js: only real CommonJS": ("if (common.has(url)) found = require(file);", "found = require(file);", "ones_node_picks"),
    "js: undefined is not null": ("if (v === undefined) return '[\"v\"]';", "if (v === undefined) return 'null';", "undefined_is"),
    "js: tuples are not tied": ("return own(made[rest[0]]);", "return made[rest[0]];", "maps_and_tuples"),
    "rust: Some(None) is not None": ("Some(V::Null) => V::Bad(TWO_NONES)", "Some(V::Null) => V::Null", "nested_options"),
    "rust: Ok(Err) is not Err": ("if let V::Err(_) = v { V::Bad(NOT_DATA) } else { v }", "v", "nested_options"),
    "rust: lints count": ("rlib --crate-name sut", "rlib --cap-lints allow --crate-name sut", "breaks"),
    "builds get more room": ("(4 << 30, 256 << 20) if building", "(1 << 30, 16 << 20) if building", "some_size"),
    "rust: numbers must fit": ("n.parse().map_err(|_| format!(\"{n} does not fit {}\", stringify!($t)))", "Ok(n.parse::<i128>().unwrap_or(0) as $t)", "rust_values"),
    "rust: threads fit in memory": ('[".rs"],\n  "reserves_memory": true,', '[".rs"],', "rust_may_use_threads"),
    "js: holes refused": ("if (keys.length !== v.length + 1 || !keys.every(", "if (false && (", "values_that_would_change"),
    "js: getters refused": ('if (typeof k !== "string" || !p.enumerable || !("value" in p))', "if (false)", "values_that_would_change"),
    "js: promises must be asked for": ('if (mode !== "promised" && value instanceof Promise)', "if (value instanceof Promise && !(value = await value)) {} else if (false)", "promises_must"),
    "js: endless recursion told apart": ('if (parents[0] === "RangeError" && NO_ROOM', "if (false && NO_ROOM", "javascript_errors"),
    "js: names are not trusted": ("for (let p = Object.getPrototypeOf(e); p; p = Object.getPrototypeOf(p))", "parents.push(e.name); for (let p = Object.getPrototypeOf(e); p; p = Object.getPrototypeOf(p))", "javascript_errors"),
    "js: big floats stay exact": ('!String(v).includes("e") ? `${v}.0` : String(v)', 'false ? "" : String(v)', "javascript_values_arrive"),
    "js: __proto__ is only a key": ("Object.defineProperty(out, decode(k, made), { value: decode(x, made), enumerable: true, writable: true, configurable: true });", "out[decode(k, made)] = decode(x, made);", "javascript_values_arrive"),
    "rust: nested Err refused": ('V::Err(_) => return Err(NOT_DATA.into())', 'V::Err(_) => out.push_str("null")', "rust_errors"),
    "rust: NaN refused": ('V::Float(_) => out.push_str("NaN"),', 'V::Float(_) => out.push_str("0.0"),', "rust_errors"),
    "rust: inexact floats refused": (".is_ok_and(|n: i64| n.unsigned_abs() <= 1 << 53)", ".is_ok_and(|_: i64| true)", "rust_values"),
    "old receipts replaced": ('(body["attempt"] != newest, ', "(False, ", "newer_attempt"),
    "audit corrupts results": ("tamper=tamper).failed", ").failed", "satisfied_by"),
    "audit reports blind spots": ("return 1 if alive or unnoticed or not total", "return 1 if alive or not total", "cannot_see_junk"),
    "audit undoes every edit": ("{line} {what}\")\n            path.write_bytes(original)\n", "{line} {what}\")\n                path.write_bytes(original)\n", "undoes_an_edit"),
    "audit names what it skips": ("    if others:\n", "    if False:\n", "did_not_edit"),
    "audit repeats its inputs": ("timeout=timeout, runtime=runtime, seed=seed, tamper=tamper)", "timeout=timeout, runtime=runtime, tamper=tamper)", "same_answer"),
    "audit spares simple results": ("typical = sorted(sizes)[len(sizes) // 2]", "typical = 0", "cannot_see_junk"),
    "links refused": ("if stat.S_ISLNK(os.lstat(name, dir_fd=dirfd).st_mode):", "if False:", "links or unjudged"),
    "compiled files refused": ("or name.endswith(UNJUDGEABLE)", "", "unjudged"),
    "caches refused": ("name in CACHES or ", "", "unjudged"),
    "hard links refused": (" or st.st_nlink != 1", "", "odd_trees"),
    "special files refused": ("not stat.S_ISREG(st.st_mode) or ", "", "odd_trees"),
    "moving folders noticed": ("if walked != listed:", "if False:", "hidden_during"),
    "executable bit hashed": (".hexdigest(), mode])", ".hexdigest()])", "rearranging"),
    "folder path hashed": ("entries.append([str(rel / name), hashlib", "entries.append([name, hashlib", "rearranging"),
    "name case hashed": ("entries.append([str(rel / name), hashlib", "entries.append([str(rel / name).casefold(), hashlib", "rearranging"),
    "hidden files count": ("        for name in dirs + files:\n", "        files[:] = [f for f in files if f[0] != '.']\n        for name in dirs + files:\n", "rearranging or fuzz"),
    "look-alike names differ": ("entries.append([str(rel / name), hashlib", "entries.append([__import__('unicodedata').normalize('NFC', str(rel / name)), hashlib", "rearranging or fuzz"),
    "line endings kept": ('for c in v) else v\n', 'for c in v) else v.replace("\\r\\n", "\\n")\n', "fuzz"),
    "size capped": ("if size > MAX_BYTES or ", "if ", "odd_trees"),
    "depth capped": ("if len(rel.parts) > MAX_DEPTH:", "if False:", "odd_trees"),
    "source folder not a link": ("if src.resolve() != src:", "if False:", "links"),
    "no link appears in the path": ("os.O_DIRECTORY | os.O_NOFOLLOW", "os.O_DIRECTORY", "swapped"),
    "export path has no agent link": ("if parent.resolve(strict=True) != parent:", "if False:", "export_into"),
    "same user refused": ("if repo.stat().st_uid == os.geteuid() and not a.allow_same_user:", "if False:", "boundary"),
    "vault not inside repo": ("if vault.is_relative_to(repo) or repo.is_relative_to(vault):", "if False:", "badly_placed"),
    "vault must be private": (" or st.st_mode & 0o077", "", "badly_placed"),
    "vault not in /usr": ('if vault.is_relative_to("/usr"):', "if False:", "badly_placed"),
    "sealed tests rechecked": ('if snapshot(vault / "tests", tmp) != config["tests"]:', "if False:", "vault"),
    "every sealed test must pass": ('judge.passed == set(config["nodes"]) and ', "", "full_plain"),
    "attempts limited": ('if attempt > config["max_attempts"]:', "if False:", "attempts"),
    "attempts counted one at a time": ('fcntl.flock(log, fcntl.LOCK_EX)', "pass", "attempts"),
    "attempt recorded before judging": ('        log.flush()\n', "", "refund"),
    "random seed is secret": ("        # Recorded before", "        seed = digest\n        # Recorded before", "random_seed"),
    "random seed is not a clock": ("        seed = secrets.token_hex(16)\n", "        seed = f'{int(time.time()):032x}'\n", "random_seed"),
    "hang is not an exception": ('raise SutCrash("timeout")', 'raise SutError("TimeoutError", "timeout", [])', "hang"),
    "random seed is long": ("        seed = secrets.token_hex(16)\n", "        seed = secrets.token_hex(1)\n", "random_seed"),
    "receipt says pass or fail only": ('"verdict": "pass" if ok else "fail"}', '"verdict": "pass" if ok else "fail", "failed": len(json.loads(details.read_text())["failed"])}', "says_nothing"),
    "code hash is signed": ("msg = json.dumps(body,", "msg = json.dumps({k: v for k, v in body.items() if k != 'source'},", "field"),
    "environment stays outside": ('env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}, ', "", "inherit"),
    "shared containers kept": ('if id(v) in seen: return', "if False: return", "fuzz or survive"),
    "string sent exactly": ('for c in v) else v\n', 'for c in v) else v.rstrip()\n', "fuzz or survive"),
    "arguments sent together": ("enc((args, kwargs))", "enc((args, dec(enc(kwargs))))", "programs or keyword"),
    "real parents of an error": ("for c in real if issubclass(t, c)]", "for c in t.__mro__ if is_real(c)]", "cross and parents"),
    "error text sent whole": ("str.__str__(str(e)), [", "str.__str__(str(e))[:500], [", "programs or long_error or (cross and long)"),
    "half characters kept": ('if any("\\ud800" <= c <= "\\udfff" for c in v) else v', "if False else v", "fuzz or survive"),
    "missing code is not an error": (
        '        fn = importlib.import_module(mod)   # outside the try: missing code must crash the worker,\n'
        '        for part in name.split("."): fn = getattr(fn, part)     # not look like an expected error\n        try:\n',
        '        try:\n            fn = importlib.import_module(mod)\n            for part in name.split("."): fn = getattr(fn, part)\n',
        "cross and expected"),
    "fixed release time": ("time.sleep(max(0, release - time.monotonic()))", "pass", "running_time"),
    "judge killed on time": ("ready = select.select([rx], [], [], max(0, end - time.monotonic()))[0]", "ready = select.select([rx], [], [])[0]", "near"),
    "jails killed with judge": ("for pid in children(jail): kill(pid)", "pass", "outlives"),
    "jails killed on close": ("            kill(pid)\n            try: self.p.wait(5)", "            try: self.p.wait(5) if False else None", "outlives"),
    "receipt must be genuine": ("if not genuine:", "if False:", "receipt_cannot"),
    "receipt must be a pass": ('(body["verdict"] != "pass", "verdict', '(False, "verdict', "receipt_cannot"),
    "receipt must match code": ('(body["source"] != digest, ', "(False, ", "receipt_cannot"),
    "export folder must be safe": ("if st.st_uid not in (0, os.geteuid()) or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):", "if False:", "export"),
    "export never overwrites": ("if os.path.lexists(target):", "if False:", "existing_folder"),
    "non-finite numbers refused": ("if not math.isfinite(value):", "if False:", "non_finite"),
    "floats sent exactly": ("or t is float: return v", "or t is float: return v if t is not float else float(f'{v:.12g}')", "nearly"),
    "a caught crash still fails": ("        if w.crash:  ", "        if False:  ", "careless"),
    "no answers after a crash": ("        if self.crash:  ", "        if False:  ", "nothing_after"),
    "fresh keyring per jail": ("self.uid = (1 << 30) + secrets.randbits(29)", "self.uid = 1 << 30", "keyring"),
    "fresh user per jail": ("self.uid = (1 << 30) + secrets.randbits(29)", "self.uid = 1 << 30", "starve"),
    "fresh /tmp per jail": ('mount -t tmpfs -o size=$ROOM,nosuid,nodev tmpfs "$R/tmp"', 'mkdir -p -m 1777 "${R%/*}/tmp"; mount --bind "${R%/*}/tmp" "$R/tmp"', "no_state"),
    "fresh jail per test": ("        w = Worker(self.src, self.timeout, self.deadline, self.runtime, self.tamper)\n", "        w = self.w = getattr(self, 'w', None) or Worker(self.src, self.timeout, self.deadline, self.runtime)\n        yield w\n        return\n", "no_state"),
    "privileges cannot return": ("--no-new-privs ", "", "locked_down"),
    "capabilities dropped": ("--bounding-set=-all --inh-caps=-all ", "", "wall or sandboxed"),
    "groups dropped": ("--clear-groups ", "", "wall or sandboxed"),
    "read-only code": ('mount -o remount,ro,bind,nosuid,nodev "$R/src"', "true", "locked_down"),
    "read-only system": ('mount -o remount,ro,bind,nosuid,nodev "$R/usr"', "true", "locked_down"),
    "process limit": (", (resource.RLIMIT_NPROC, 64)", "", "locked_down"),
    "memory limit": ("(memory, most_memory), ", "", "locked_down"),
    "environment cannot inject": ("if not sys.flags.isolated:", "if False:", "isolated"),
    "preflight checks its answer": ("if got != want:", "if False:", "wall"),
    "preflight checks namespaces": ("    if shared:\n", "    if False:\n", "wall"),
    "names cannot repeat": ('yield node.name\n', 'pass\n', "two_tests"),
    "type kept out of message": ("super().__init__(message) ", "super().__init__(f'{type_}: {message}') ", "programs or (cross and message)"),
    "isa rejects unknown names": ("if not (isinstance(known, type) and issubclass(known, BaseException)):", "if False:", "cross and isa"),
    "unsendable arguments fail": ("except (TypeError, RecursionError) as e:", "except RecursionError as e:", "cross and sent"),
    "every file must load": ("        if judge.failed:\n", "        if False:\n", "fully_load"),
    "processor time follows duration": ("(resource.RLIMIT_CPU, cpu)", "(resource.RLIMIT_CPU, 20)", "slow_honest"),
    "open files are limited": (", (resource.RLIMIT_NOFILE, 256)", "", "locked_down"),
    "processor time is limited": ("(resource.RLIMIT_CPU, cpu),", "", "locked_down"),
    "expected failures are not passes": (' or hasattr(report, "wasxfail"):', ":", "full_plain"),
}


def sabotage(name):
    """Return (what happened, seconds). Names the failing test, so a fluke is easy to spot."""
    remove, leave, tests = DEFENCES[name]
    start = time.monotonic()
    found = [f for f in FILES for _ in range((ROOT / f).read_text().count(remove))]
    if len(found) != 1:
        return f"STALE ENTRY: matches {len(found)} times", 0
    file, code = found[0], (ROOT / found[0]).read_text().replace(remove, leave)
    try:
        if file == "referee.py": compile(code, name, "exec")
    except SyntaxError as e:
        return f"BAD ENTRY: {e}", 0
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "referee"
        shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns("__pycache__"))
        (copy / file).write_text(code)
        p = subprocess.Popen([sys.executable, "-m", "pytest", "tests", "-qx", "-p", "no:cacheprovider",
                              "--tb=no", "-k", tests], cwd=copy, stdout=subprocess.PIPE, text=True, start_new_session=True)
        try:
            out = p.communicate(timeout=75)[0]
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            return "noticed: tests hang", time.monotonic() - start
    failed = re.search(r"FAILED \S+?::(.+?)(?: - |$)", out, re.M)
    result = {0: "SURVIVED", 1: f"noticed: {failed and failed[1]}", 5: "SURVIVED: no such test"}
    return result.get(p.returncode, "ERROR " + out[-300:]), time.monotonic() - start


if __name__ == "__main__":
    chosen = [n for n in DEFENCES if not sys.argv[1:] or any(w in n for w in sys.argv[1:])]
    noticed = 0
    with ThreadPoolExecutor(8) as pool:         # mostly waiting on fixed verdict times, not CPU
        jobs = {pool.submit(sabotage, n): n for n in chosen}
        for job in as_completed(jobs):
            result, seconds = job.result()
            noticed += result.startswith("noticed")
            print(f"{seconds:4.0f}s  {jobs[job]:32} {result}", flush=True)
    print(f"\n{noticed}/{len(chosen)} sabotaged defences were noticed")
    sys.exit(noticed != len(chosen))
