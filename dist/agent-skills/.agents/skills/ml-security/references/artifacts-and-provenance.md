# Artifact formats and provenance

## What each format can do on load

| Format | Executes code on load? | Notes |
|---|---|---|
| **safetensors** | No | Tensors plus a JSON header. No object graph, no callable. This is the reason to prefer it. |
| `.pt` / `.pth` / `.bin` / `.ckpt` (`torch.save`) | **Yes** — pickle | The extension says nothing; the container is pickle. |
| `.pkl`, `joblib`, `dill` | **Yes** — pickle | `joblib` is pickle with array optimizations, not a safer format. |
| `numpy .npy` / `.npz` | Only with `allow_pickle=True` | The default is off. Object arrays require it, which is why code that "needed" it is worth reading. |
| Keras `.h5` / `.keras` | **Yes** in effect | `Lambda` layers carry serialized Python. Newer Keras gates this behind an explicit opt-in; check what your version does rather than assuming. |
| TensorFlow SavedModel | **Yes** in effect | A graph is a program. It runs in the TF runtime rather than as Python, which bounds it differently but not to zero. |
| ONNX | Not by itself | Protobuf, no embedded Python. But custom operators load native code, and external-data references point at other files. "Cannot execute Python" is not "safe to load from anywhere". |
| GGUF | Not by itself | A tensor container. The exposure is parser memory safety in the runtime that reads it, not code in the file. |

The takeaway the table is arranged around: "does the format have a mechanism for
running code" is the first question, and "is the parser reading it robust" is the
second. Only safetensors gives a clean answer to the first.

## Checking what your PyTorch actually does

`torch.load`'s `weights_only` default has changed across releases, and the release
you are pinned to is the only one whose behaviour matters. Rather than remembering a
version number, ask the installed library:

```python
import inspect, torch
print(torch.__version__)
print(inspect.signature(torch.load).parameters["weights_only"].default)
```

- Default `False` — a bare `torch.load(path)` reaches full pickle. Every call site
  needs the argument.
- Default `True` — a bare call is restricted, but an explicit `weights_only=False`
  anywhere in the codebase opts back in, and that is what to search for.
- Default `None` — the release resolves it internally; pass the value explicitly and
  stop reasoning about it.

Either way the instruction is the same: pass it. Explicit code does not change meaning
when someone bumps the pin.

What `weights_only=True` does **not** do: make a downloaded checkpoint trustworthy. It
restricts which globals the unpickler will reconstruct. It has had bypasses, and
PyTorch's own documentation continues to advise against loading checkpoints from
untrusted sources. Treat it as narrowing the surface, not closing it.

## Loading from a Hub

```python
model = AutoModel.from_pretrained(
    "org/model",
    revision="e7f2c1a9b3d45f60a1c2e3b4d5f6a7b8c9d0e1f2",  # a commit, not a branch
    use_safetensors=True,
)
```

- `revision` defaults to the main branch, which is mutable. A tag is mutable too — it
  can be moved. Only a commit SHA pins the bytes.
- `use_safetensors=True` fails rather than silently falling back to a pickle when the
  repository has no safetensors weights. That failure is the signal you want.
- `trust_remote_code=True` imports and runs Python from the repository. It exists
  because some architectures ship custom modelling code, and it is a full code-execution
  decision — pin the revision, read the code, or use a model that does not need it.

Record the hash you loaded. Provenance is the comparison between what you fetched and
what you decided to trust; without a recorded value there is nothing to compare
against, which is what makes "signed or hashed" too loose a standard on its own.

## Inspecting an untrusted artifact without loading it

The pickle opcode stream can be read without executing it:

```python
import pickletools
with open("suspect.pt", "rb") as f:
    pickletools.dis(f)          # prints opcodes; runs nothing
```

Look for `GLOBAL` / `STACK_GLOBAL` opcodes naming anything outside `torch` and
`collections` — `os`, `subprocess`, `builtins.eval`, `posix.system`. A `.pt` is
usually a ZIP: `zipfile` will list its members, and the pickle is one entry inside.

If the artifact must actually be loaded to be assessed, do it in a container with no
network route, no mounted credentials, no cloud metadata reachable, and a filesystem
you discard afterwards. Never on a training host, which is where the credentials are.

## Ingestion controls for contributed data

The concrete shape of the rule about bounding contributor influence:

- **Attribution per record** — source id, timestamp, and how it arrived, carried
  through preprocessing. A poisoning incident is scoped by this field or it is not
  scoped at all.
- **Separate pools** — contributed data lands somewhere that is not the training set,
  and promotion is an action someone takes.
- **Per-contributor caps** — a ceiling on the fraction of any training run that one
  source can supply, and near-duplicate detection so the same record submitted a
  thousand times counts once.
- **Label integrity** — where labels come from users, treat a label as a claim.
  Disagreement between annotators on the same item is a signal worth keeping.
- **Eval-set isolation** — the evaluation set never draws from contributed data.
  Poisoned training data plus a poisoned eval set produces a model that looks fine.

## Personal data in a trained model

The property that makes this different from ordinary data handling: models memorize.
Rare sequences — a support-ticket phone number, an internal hostname, an API key in a
code corpus — can be recovered from a model trained on them, and no deletion request
reaches the weights.

Consequences worth stating before a fine-tune starts, not after:

- Scrubbing at ingestion is the only control that acts before memorization. Storage
  encryption and access control protect the dataset, not the artifact.
- A model trained on regulated data inherits that data's classification. Publishing
  the weights is a disclosure decision.
- Deleting a training row satisfies the request against the dataset and leaves the
  model unchanged. If deletion must reach the model, the answer is a retraining
  schedule, and that is a commitment to make deliberately.
