# Python deserialization — current APIs and version gates

## The pickle family

`pickle`, `cPickle`, `dill`, `joblib`, `shelve`, and `numpy.load(allow_pickle=True)`
all reach the same machinery. Unpickling **executes code as part of parsing** —
`__reduce__` on the payload's classes runs during load, so there is no "validate
first, then unpickle" ordering that helps.

CPython's own documentation is unambiguous: only unpickle data you trust. An HMAC over
the pickle detects tampering in transit; it does not make the format safe, and it does
nothing if the signing key or the producer is what was compromised.

Safe replacements, in order of preference: JSON for plain data, Protobuf or MessagePack
with an explicit type map for structured data, `safetensors` for tensors.

## PyYAML

```python
yaml.safe_load(data)                      # correct for untrusted input
yaml.load(data, Loader=yaml.SafeLoader)   # equivalent
yaml.load(data)                           # Loader is required in current PyYAML
```

`yaml.load` without an explicit `Loader=` was the historical unsafe default. Current
PyYAML requires the argument. The invariant that does not age: untrusted YAML must go
through `SafeLoader`, never `FullLoader` or `UnsafeLoader`.

Version note for static review: PyYAML 6.0 is where the loud failure landed. Older
dependency pins can still reach the permissive path.

## ML checkpoints — `ml-security` owns this

`torch.load` is pickle-backed. Two separate facts, often conflated:

- The `weights_only` parameter has existed since **2.4**, where the default was
  `False` — so on 2.4 and 2.5 you must pass it explicitly.
- The **default flipped to `True` in 2.6** when no `pickle_module` is supplied.

`weights_only=True` narrows the RCE surface; it does not make a downloaded checkpoint
trustworthy, and PyTorch still advises against loading checkpoints from untrusted
sources. Denial-of-service and memory-safety issues remain.

For model artifacts, format choice and provenance, use `ml-security`. This skill owns
only the boundary: an ML loader that can reach pickle is an object-reconstructing
deserializer and inherits every rule in SKILL.md.

## Other reachable primitives

- `jsonpickle` — despite the name, reconstructs arbitrary Python objects.
- `marshal` — CPython-internal, unstable across versions, not a safe interchange format.
- `shelve` — a pickle-backed dict on disk; loading an attacker-writable shelf is
  loading a pickle.

## "Constrained namespace" does not sandbox pickle

Restricting globals does not help: the payload controls what gets imported and called
during load. If isolation is required, isolate the process.
