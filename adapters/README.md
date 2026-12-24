# Adding a language

An adapter is a folder. `seal --language path/to/folder` copies it into the vault with the tests, and
everything in it then runs inside the jail, next to the submission. `referee.py` knows no language but Python.

| File | |
|---|---|
| `adapter.json` | see below |
| `run.sh` | starts the worker |
| `build.sh` | optional. Runs once per verdict, in a jail of its own, and leaves a program in `/tmp/out` |
| `check.sh` | optional. Fails if the compiler or runtime does not work, so that `verify` refuses instead of failing honest code |
| anything else | such as the worker's source |

```json
{
  "tools": {"node": "command -v node"},
  "sources": [".ts", ".js"],
  "errors": ["Error", "RangeError"],
  "rivals": [".ts", ".js"],
  "reserves_memory": true,
  "interface": "one function per line"
}
```

- `tools`: programs or folders outside `/usr` that the jail must show, and a command that finds each.
- `sources`: the files `audit` makes small edits to.
- `skip` (optional): a regular expression for what is not code, such as text and comments, so `audit` leaves it alone.
- `errors`: the names `isa` accepts.
- `rivals` (optional): endings that compete for one name. `a.ts` beside `a.js` is refused.
- `reserves_memory` (optional): limit memory used, not reserved. For runtimes such as Node, Go and Java.
- `interface` (optional): the operator must pass a file with `--interface`. This text explains what goes in it.

In the jail the submission is `/src`, this folder is `/adapter` (with the operator's file as
`/adapter/interface`), tools are `/tools/NAME` and the built program is `/program`. Only `/tmp` can be
written, 16 MB. There is no network.

## The protocol

The worker reads one line of JSON at a time from file descriptor 3 and answers each with one line on 4.
Descriptors 0 to 2 are `/dev/null`, so nothing the submission prints gets in the way.

Request: `["result", "module:function", ["t", ["t", 1, "a"], ["d"]]]`, which is the mode, the target, and the
positional and named arguments. The modes are `result` and `args` (answer with the arguments as the call left
them), and optionally `promise`. Containers carry a tag:

| | |
|---|---|
| `["l", ...]` `["t", ...]` `["s", ...]` | list, tuple, set |
| `["d", [key, value], ...]` | dict |
| `["m", [key, value], ...]` | `sut.Map`: a dict that should arrive as a map type, where a language has two |
| `["v"]` | JavaScript's `undefined` |
| `["r", n]` | the `n`th container again, counting from 0 in the order they open |
| `["u", code, ...]` | text holding half a surrogate pair |

Answer with exactly one of:

- `{"ok": value}`
- `{"error": ["l", "RangeError", "the message", ["l", "RangeError", "Error"]]}`: the function reported an error.
  The last list is what `isa` says yes to.
- `{"bad": "why"}`: no usable answer. The test fails, even one that expects an error.

## Rules that keep wrong code from passing

1. **Never send something similar.** If a value has no exact equal in Python (NaN, `undefined`, an instance of a
   class), answer `bad`. If an argument has none in your language, do the same.
2. **An error is what the function reports**, not a missing function, code that does not load, or a crash.
   Look those up before you start catching errors.
3. **Go by an error's class, not its name**, which code can set to anything.
4. Send random values there and back and compare. That is how the mistakes in our own adapters were found.

`tests/test_languages.py` has a small adapter for Perl, and checks for each rule.
