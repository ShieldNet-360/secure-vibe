# Verifying a deserialization finding

Read this when a scan or review has flagged a deserialization call and you need
to know whether it is real. The rules in SKILL.md apply while you are choosing
the format; this applies once something is already flagged.

## Why this class is worth the trouble

Deserialization is the single most reliable RCE primitive in modern enterprise
stacks. The economics are simple: once the serializer permits arbitrary class
instantiation, the codebase has already imported thousands of classes, many of
which have side-effects in their `readObject`, `__reduce__`, `__wakeup`, or
`Read*` callbacks. A gadget chain strings those side-effects together into code
execution.

ysoserial, ysoserial.net, marshalsec, and the Python pickle gadget catalogues
are mature tooling. In practice, "is this exploitable?" answers itself: yes,
with the gadgets already on your classpath.

## 1. Confirm it's real — fire a benign canary through the sink

Build a payload whose gadget does one harmless, observable thing — touch a
marker file, or sleep for a fixed interval — and send it through the actual
sink, on the real code path.

| Stack | Sink to drive | Canary hook | Neutralised by |
|---|---|---|---|
| Python | `pickle.loads` / `pickle.load`, `yaml.load` | `__reduce__` | `SafeLoader`; `weights_only=True` for checkpoint loads |
| PHP | `unserialize` | `__wakeup` / `__destruct` | HMAC-gated wrapper |
| Java | `ObjectInputStream.readObject`, SnakeYAML (`!!javax…`) | `readObject` | `SafeConstructor`, `PolymorphicTypeValidator` |
| .NET | `BinaryFormatter` | Gadget-chain callback | Strict type allowlist |
| Ruby | `Marshal.load` | Marshal gadget | HMAC-gated wrapper |

**Real** if the canary fires: the marker file appears, or the request hangs for
the interval you chose. That means arbitrary class instantiation is reachable.
**False positive** if the path is HMAC-gated before the decode, uses a safe
loader or a strict type allowlist, or only loads build fixtures that ship in
the repository.

> The canary must be inert. You are proving that arbitrary code runs, and the
> proof runs it — so make it a marker file or a sleep, never a working payload.

### The trap: an HMAC only counts if it runs first

"There is an HMAC on this cookie" is not the false-positive condition. The
condition is that the HMAC is **verified before the bytes reach the decoder**. A
handler that deserialises and then checks the signature has already run the
gadget chain by the time it decides to reject.

The second trap is the fix. Filtering is not one: a denylist of known gadget
classes looks like remediation and reads well in review, but the answer is a
format that does not permit arbitrary class instantiation at all. Where a
polymorphic format is genuinely unavoidable, a type allowlist plus an HMAC is
the floor, not the ceiling.

## 2. Fix, then lock it with a regression test

Swap to a non-polymorphic, schema-validated format — or keep the loader and add
a safe constructor plus a strict type allowlist (`SafeConstructor`,
`PolymorphicTypeValidator`, `weights_only=True`), with HMAC verification ahead
of any decode.

Unit or integration is the developer's call. Assert both directions:

| Input | Expected |
|---|---|
| The canary payload | Rejected — raises, or returns no object; the canary never fires |
| A tampered or unsigned payload | Rejected at the HMAC check, before any decoding |
| A legitimate payload | Still loads, into the expected type |

A test that only asserts rejection passes just as well against a loader that is
broken for every caller. The legitimate payload must still deserialise into the
type the application expects.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
