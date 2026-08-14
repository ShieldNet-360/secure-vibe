# Verifying an ML model-security finding

Read this when a scan or review has flagged a model load, an artifact's
provenance, or a training-data path. The rules in SKILL.md apply while you are
writing the loader; this applies once something is flagged.

## What this covers

The **artifact** half — how a model is loaded, where it came from, and what
sensitive data it carries. If what was flagged is an application feature that
calls an LLM with prompts (prompt injection, output handling, RAG context
segregation, tool allowlists), you want `llm-app-security` instead; triaging it
here will lead you to the wrong probes. NIST AI 100-2 frames the underlying
categories — evasion, poisoning, extraction — and MITRE ATLAS gives the
kill-chain view.

## 1. Confirm it's real — probe or inspect the artifact

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **Unsafe deserialisation** | Load a crafted artifact whose `__reduce__` touches a canary — writes a sentinel file, sets an env var — through the same `pickle` / `joblib` / `dill` / `torch.load` call the code uses | The canary fires during `load` | The path loads via safetensors, or `torch.load` with `weights_only=True` |
| **Provenance / lineage** | Check the artifact's recorded source, author, and hash or signature against the pinned manifest | No verifiable lineage: unknown source, unpinned version, missing or failed signature | A trusted pre-publication `.pt` checkpoint already slated for safetensors conversion |

> Craft your own canary and feed it to the loader in a throwaway sandbox. Do not
> run the suspect third-party artifact to find out what it does — with these
> deserialisers, loading it **is** the exploit.

**The payload runs at load time, before a single prediction.** A model that
imports cleanly and produces correct outputs is not evidence of anything;
`pickle`, `joblib`, `dill` and bare `torch.load` execute arbitrary code by
design, and they do it while the weights are still being read. Equally, an
artifact that *records* an author has not been verified — provenance means the
hash or signature matched the pinned manifest, not that the file described
itself.

A data-path or notebook finding has nothing to detonate; it is confirmed by
inspection instead. Look at what the pipeline actually ingested and at what was
committed — cell contents and cell *output* both — and call it real when PII,
credentials, or API keys are present in clear. Generated or synthetic data is
allowed to be there, provided it is labelled and has been reviewed for exactly
this.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call. Assert both directions:

| Attack input | Expected | Paired benign case |
|---|---|---|
| Canary-pickle payload | The loader raises **and** the canary never fires | A safetensors file, or a `weights_only=True` tensor load, still succeeds |
| Artifact with a missing or mismatched hash / signature | Refused | The pinned, verified checkpoint still loads |
| Training record carrying known PII or secret patterns | Stripped at ingestion | A clean record passes through unchanged |

**A raised exception is not proof the payload did not run.** That is why the
first row has two assertions: a loader can execute the `__reduce__` and *then*
fail on the malformed tensor that follows. Assert the sentinel file was never
written, not just that an error was raised.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
See the `security-regression-tests` skill for the general shape of this step.
