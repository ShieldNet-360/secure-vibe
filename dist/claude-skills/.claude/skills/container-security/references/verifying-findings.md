# Verifying a container-security finding

Read this when hadolint, Trivy, or a review has flagged a Dockerfile or manifest
line and you need to know whether it is real. The rules in SKILL.md apply while
you are writing the image; this applies once something is already flagged.

## Why this class is worth the trouble

Containers leak two ways: image-layer leaks — secrets in `ENV`, build artifacts
left in the final image, vulnerable base CVEs — and runtime escapes: privileged
mode, a mounted docker socket, host namespaces. NIST SP 800-190 frames these as
image, registry, orchestrator and runtime risks.

AI assistants almost always generate Dockerfiles that work and ship, fast, and
default to a single-stage `FROM node` / `FROM python` with no `USER` at all. The
often-missed class is remote-daemon and multi-tenancy exposure: handing a client
app direct daemon access makes every user root on the host, and running multiple
tenants' privileged containers on one shared daemon means one tenant's escape
compromises all of them.

## 1. Confirm it's real — build and inspect, don't just read the Dockerfile

Interrogate the built artifact, not the source text.

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **Root user** | `docker inspect -f '{{.Config.User}}' img`, or `docker run --rm img id` | Empty, `0`, or `root` — `id` reports `uid=0` | A numeric UID >= 10000 on the final stage |
| **Unpinned or EOL base** | Resolve the final `FROM` | A mutable tag (`latest`, `stable`, `slim`) or an end-of-life runtime | A `@sha256:` digest on a maintained runtime |
| **Secrets in layers** | `docker history --no-trunc img`, or `dive` | A token visible in `ENV`, `ARG` or `COPY` | No credential in any layer |
| **Remote script execution** | Read the `RUN` steps | `curl … \| sh` — an unverified remote script piped to a shell | Downloaded, verified against a pinned SHA-256, then executed |
| **Privileged / host namespaces** | `docker inspect`, or read the pod spec | `privileged`, `allowPrivilegeEscalation`, a mounted `docker.sock`, `hostNetwork` / `hostPID` / `hostIPC`, or `readOnlyRootFilesystem` unset | The hardened property is set, or it is a documented system-pod exception (CNI, CSI, `kubectl debug`) |

**The two findings that mislead both come from reading text instead of the
artifact.** Omitting `USER` entirely is identical to `USER root`, so the root
finding has no offending line to point at — an empty `.Config.User` is the whole
signal. And a secret is real if it appears in *any* layer, even one a later step
deletes and even after `--squash`: BuildKit cache and registry layers still carry
it, so `docker history` is the check, not the final filesystem.

> Build and run the probe image on a throwaway host. If the finding is a
> privileged container, a mounted docker socket, or a host namespace, then
> running it *is* the escape — do not prove it on a shared build host or
> anywhere co-tenants are running.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call; for images the natural form is a CI
config-test over the built artifact. A hadolint gate or `trivy image --exit-code 1`
counts. Assert both directions:

| Property | Expected |
|---|---|
| `docker inspect` / `docker run id` | Non-root USER, numeric UID >= 10000 |
| Final base image | Digest-pinned and not end-of-life |
| `docker history` | No credential in any layer |
| Root filesystem | Read-only, with `emptyDir` for the writable paths |
| Pod spec | No `privileged`, no host namespaces, capabilities dropped |
| A benign baseline image and manifest | Passes the gate cleanly |

The benign baseline is what stops the gate from being tuned into a blocker that
fails every build. A test that only proves the hardened image is rejected when it
regresses tells you nothing about whether a correct image can still ship.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
