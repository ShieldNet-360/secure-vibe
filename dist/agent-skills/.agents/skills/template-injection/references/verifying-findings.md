# Verifying a template-injection finding

Read this when a scan or review has flagged a render path and you need to know
whether it is real. The rules in SKILL.md apply while you are writing the render
call; this applies once something is already flagged.

## Why this class is worth the trouble

SSTI happens when user input is evaluated as *part of* a template rather than
passed as data *to* it. Server engines expose rich object access — attribute
traversal, method calls, builtins — so SSTI usually escalates from information
disclosure to remote code execution. `{{7*7}}` returning `49` is the classic
probe; `{{''.__class__.__mro__[1].__subclasses__()}}` the classic Jinja2 exploit.

## 1. Confirm it's real — probe the template boundary

Put the marker in the user field that actually reaches the engine.

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **Direct render** | `{{7*7}}`, `${7*7}`, `#{7*7}`, `<%= 7*7 %>` in the user-controlled field | The output contains `49` — it evaluated | The probe comes back literally |
| **Double render** | Inject the same marker where the value is later re-parsed — a name or label spliced into a template *source* — then trigger the second render | It evaluates on the second pass | It stays literal through both passes |
| **Template-driven DoS** | Submit a large-but-bounded loop, `range`, or include count and watch renderer memory and time | Cost scales with the count, with no cap | Capped or rejected |

**A literal echo on the first render does not clear a double-render pipeline.**
This is the trap in this class. The user value is inert *data* on pass one —
which is exactly what a first-pass probe shows you — and becomes `{{ }}` *code*
when the rendered output is parsed and executed a second time. If a dispatcher
re-parses what an earlier step produced, the marker has to be injected upstream
of that splice and observed after the second render, or you will close a real
finding as a false positive.

The reverse also holds: user data passed as a context variable into a static
template is the correct pattern, and a scanner flagging it is a false positive.
What matters is whether the value reaches the *source* string or only the
*context*.

> Keep the DoS probe bounded. The failure mode is unbounded allocation and an OOM
> in the renderer, and a crash mid-pipeline — before a queue offset is committed
> — can leave the consumer crash-looping. The bug is confirmed by cost scaling
> with the count, which is visible well below the point where you take the
> service down.

## 2. Fix, then lock it with a regression test

For double render the fix is architectural: stop re-parsing rendered output, or
neutralise template metacharacters in user fields before the second pass. A
sandbox alone does not close it.

Assert both directions:

| Input | Expected |
|---|---|
| `{{7*7}}` and the other engine markers | Rendered as literal text, or rejected |
| The same marker through the double-render path | Still literal after the second pass |
| Attribute and builtin access (`__class__`, `__globals__`) | Denied by the sandbox |
| An oversized loop, `range`, or output count | Capped or rejected |
| Ordinary user data in a static template | Still renders correctly |

That last row is not optional. A renderer that escapes or rejects everything
passes every deny assertion above while quietly breaking the feature for every
legitimate user — the emails go out with the placeholders still in them.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
