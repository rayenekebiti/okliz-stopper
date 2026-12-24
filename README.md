# referee

Judges agent-written code without letting that code near the verdict. Python, TypeScript, JavaScript and
Rust work out of the box; [an adapter](adapters/README.md) of about 20 lines adds any other language.

**Rule:** the process that decides pass/fail never executes agent code. Agent code runs in a
jailed worker (no network, no privileges, read-only files, no view of the tests) and can only send
back JSON. Tests, expected values and the signing key stay in the judge.

## Use

Linux with util-linux, root, Python 3.10 or later with pytest. In a container that means `--privileged`;
where the sandbox cannot be built, `verify` refuses to judge. The agent must run as a different user, or on another machine.

```sh
sudo python3 -I referee.py seal   --vault /var/lib/referee/v1 --tests path/to/sealed-tests
sudo python3 -I referee.py audit  --vault /var/lib/referee/v1 --good path/to/known-good-repo
sudo python3 -I referee.py verify --vault /var/lib/referee/v1 --repo path/to/agent-repo > receipt.json
sudo python3 -I referee.py check  --vault /var/lib/referee/v1 --repo path/to/agent-repo --receipt receipt.json --export approved-src
```

Deploy from `approved-src`. If the agent can still write to its repo, it can change the files right
after `check` prints ACCEPT. Rely on exit codes, never on searching the output for a word.

Exit codes: `0` pass, `1` fail, `2` refused (no trustworthy answer; never treat it as a pass).

Sealed tests are ordinary pytest, except they call the code through `sut` instead of importing it:

```python
def test_random(sut, rng):              # rng has a new secret seed on every attempt
    x = rng.randrange(1000)
    assert sut("module:function", x) == independent_oracle(x)
```

Values may be None, bool, int, float, str, list, tuple, set or dict (not bytes or frozenset). They
arrive as exactly what was returned, including types and which containers are shared. Anything else
is a failure. So are NaN and infinity, which defeat tolerance
checks, replies over 1 MB, values nested more than about 400 deep, and a tuple that contains itself. Inputs are copies, so use
`sut.args_after("module:function", x)` to check for in-place changes
(positional arguments only). For expected exceptions:

```python
with pytest.raises(sut.Error) as e:   # a crash or a hang fails the test, whatever it catches
    sut("module:function", -1)
assert e.value.isa("ValueError")        # the real built-in or a subclass, not a lookalike name
```

Honest code must finish the whole suite within 80% of `--duration` (default 30 seconds); `audit` reports how
much it uses. Code or tests that run over are a fail, at the same moment as any other verdict.
`--repo` and `--export` must be real paths, not links. Submissions holding links, `__pycache__` or compiled files are refused, so remove those first.

## Other languages

Sealed tests stay in Python whatever the agent writes, so the judge never changes. Name the language
when sealing; the other commands remember it.

```sh
sudo python3 -I referee.py seal --vault V --tests examples/typescript/sealed --language typescript
sudo python3 -I referee.py seal --vault V --tests examples/rust/sealed --language rust --interface examples/rust/interface
```

If `sudo` hides your compiler, add `--tool node=/path/to/node` or `--tool rust="$(rustc --print sysroot)"`.
A compiler or runtime that does not work in the sandbox is refused, and uses no attempt.

| | TypeScript, JavaScript | Rust |
|---|---|---|
| Needs | Node 22.15 or later | `rustc` and a C linker (`cc`) |
| `"intervals:merge"` means | `merge` exported by `src/intervals.ts` | `intervals::merge`, reached from `src/lib.rs` |
| Errors, for `isa` | `RangeError`, `TypeError`, ... | `Err` (its `E` needs `Display`), `panic` |
| Imports | relative files and `index` files, no npm packages | the standard library, no crates |
| Not judged | types: Node removes them unchecked, so also run `tsc` | `Cargo.toml`, features; edition is 2024 |
| Runs as | the source, in Node: a bundler's output may differ | a release build: overflow wraps |

- JavaScript has one kind of number: `2.0` arrives as `2`, a zero below zero as `-0.0`, and whole numbers past 2**53 cannot be sent.
  Tuples arrive as lists. Async functions need `sut.promised("m:f", x)`,
  which wants a promise even for an error.
- A function that returns nothing gives `sut.undefined`, which is not `None` (that is `null`). A dict arrives
  as an object, or as a `Map` if a key is not text; `sut.Map({"a": 1})` always arrives as a `Map`. Results
  are compared the same way: a returned `Map` equals `sut.Map({"a": 1})`, not `{"a": 1}`, and an empty one
  equals `sut.Map()`, not `{}`.
- `isa("RangeError")` is false for the messages Node itself uses when it runs out of room, such as
  `Invalid string length`, even if the submission wrote them.
- An error in the background, such as in a promise nobody awaits, fails the test if it happens before the
  next answer. One from a timer that fires later is not seen.
- Rust functions need the types of their arguments, so list them in the interface file, one per line:
  `intervals:merge(&[[i64; 2]])`. They may use whole numbers, `f64`, `f32` (it gets the nearest value), `bool`,
  `char`, text, `Option`, tuples of up to 8, arrays, slices and the standard lists, maps and sets, with at
  most 8 arguments; for anything else the build fails, which `audit` shows. A Rust tuple arrives as a tuple, an array or `Vec` as a list, or as a tuple
  when it is a key or in a set. `None` and
  `Some(None)` would look the same to a test, so the second is refused.
- Cargo does not run, so `env!("CARGO_PKG_VERSION")` and files outside `--source-dir` do not exist.
- Submissions in any language may have at most about 60 threads and processes at once.
- `audit` cannot parse these languages, so its edits to the code are cruder, and leave JavaScript
  template strings alone. Expect a few harmless survivors,
  and some mistakes that only a build or a load notices.

**Never `import` agent code in a sealed test.** That puts it back inside the judge.

## What it does not stop

- **Weak tests.** Wrong code passes a suite that does not check for it. `audit` makes small edits to
  known-good code, and corrupts the results it returns, then lists what the suite missed. It only tries
  mistakes it knows about: anything it lists is a real gap or a harmless change, but a perfect score
  does not mean the suite is good. Compare whole answers with an oracle, not just properties of them.
- **Rollbacks that nothing has replaced.** `check` accepts only the newest attempt in a vault, so judging
  a fix cancels the receipt of the code before it. If you find a bug that a pass missed, seal a new vault
  with a test for it: that cancels every old receipt at once. Until one of these happens, the old pass
  stands. It also means two submissions sharing a vault cancel each other: give each its own.
- **Rare trapdoors.** Code that misbehaves on one unusual input passes, unless a test hits that input.
- **An agent that wrote, or has seen, the sealed tests.** Keep them out of its repo and git history.
- **Someone who can edit the referee itself.** Keep `referee.py`, `adapters/`, the vault and the Python that
  runs them where only you can write. It checks this for compilers and runtimes, not for itself.
- **Slow leaks.** Each verdict reveals pass or fail. `--max-attempts` limits this but does not
  remove it. Every verdict takes exactly `--duration` seconds, because running time once leaked
  sealed inputs. An agent on the *same machine* can still watch CPU use and processes while its
  code is judged, so judge on a machine it cannot observe.
- **Refusals are free.** A submission refused for its files (links, caches, too large) uses no attempt.
  That is deliberate: the refusal depends only on the agent's own files, so it reveals nothing sealed.
- **Code that recognises the sandbox, or lies about its own result.** It shares a process with the
  part that reports answers, so it can say one thing here and do another in production. It still
  has to work out the right answer to pass, but passing does not prove it will use it. Writing extra
  replies into the pipe gains nothing: a function that simply returned them would get the same verdict.
  Nothing in a sandbox can rule this out: review the code and check behaviour in production.
- **A shared account.** If the agent can become root on this machine, there is no boundary.
- **Kernel exploits and heavy memory use.** There is no seccomp filter or total memory cap.
- **Merging without `check`.** Something the agent cannot edit must require it, and it must run on
  the exact files being merged.
- **Deploying the live folder.** `ACCEPT` covers names, contents and the executable bit, not timestamps,
  other permissions or extended attributes, and code can read those. The folder can also change right
  after the check. Deploy the copy that `--export` writes: it is made from the files just checked.
- **Files outside `--source-dir`.** The receipt covers only that directory.
- **File systems that ignore case.** Names are compared exactly, as Linux does. On macOS or Windows,
  `Intervals.py` and `intervals.py` would overwrite each other when deployed.

Current scope: functions with JSON inputs and outputs. No classes, web apps, databases or third-party packages yet.

## Checking the referee itself

- `python3 -m pytest tests` (as root; skips languages that are not installed) runs every known cheat, plus thousands of random values and trees.
- `python3 tests/sabotage.py` (as root) removes each defence in turn and checks that a test notices.
  Add an entry there with every new defence: a protection no test would miss is only a belief.

Neither proves that no attack exists. They show that every attack we know of fails, and that the tests
would tell us if a listed defence stopped working.
