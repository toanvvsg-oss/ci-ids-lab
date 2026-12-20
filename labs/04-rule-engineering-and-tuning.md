# Lab 04 — Falco Rule Engineering & Tuning

**Goal:** Read how Falco rules are structured for CI workloads, add a custom detection rule + an exception/tuning condition, hot-reload Falco, and verify it live.

---

## 1. Anatomy of a CI IDS Falco Rule

Open [k8s/falco/ci-ids-rules.yaml](../k8s/falco/ci-ids-rules.yaml). Notice the structure:

```yaml
- macro: ci_runner_container
  condition: container and k8s.ns.name = "ci-runners"
```

Scoping rules with `k8s.ns.name = "ci-runners"` keeps your CI detections separate from noisy system pods in `kube-system` or `ci-ids`.

In Falco's `connect` rule:
- `evt.type = connect` triggers when a `connect()` syscall completes.
- `fd.sport` is the **remote server port** (`53` for DNS, `3128` for `egress-proxy`).

---

## 2. Exercise: Detect Tampering with `/etc/` or Package Managers (`curl` / `pip` / `apt`)

Suppose your CI policy says immutable runner images must never install packages or probe `/etc/passwd` at build time.

1. Edit [k8s/falco/ci-ids-rules.yaml](../k8s/falco/ci-ids-rules.yaml) and append a rule inside `ci-ids-rules.yaml`:

```yaml
    - rule: CI Package Manager Execution
      desc: Detect unexpected package installation inside an immutable CI runner
      condition: >
        ci_runner_container and
        evt.type in (execve, execveat) and
        proc.name in (apt, apt-get, pip, pip3, apk)
      output: >
        CI runner invoked package manager
        (pod=%k8s.pod.name proc=%proc.name cmd=%proc.cmdline)
      priority: WARNING
      tags: [ci_ids, supply_chain]
```

2. Apply and restart Falco:

```bash
make reload-rules
```

3. Test it by exec'ing a one-off runner or checking Falco logs (`make logs-falco`) to confirm zero rule syntax errors.

---

## 3. Tuning False Positives

Imagine a legitimate CI build job needs to connect directly to a fast internal artifact cache on port `5000` without going through `egress-proxy`.

Instead of disabling `CI Direct Outbound Proxy Bypass`, you tune the condition with an explicit exception:

```yaml
and not (fd.sport = 5000 and fd.sip = "10.96.0.50")
```

Good IDS engineering means making exceptions **as narrow as possible** (specific pod/IP/port + binary) rather than disabling the whole rule.

**Next:** [Lab 05 — Automated Quarantine & Runner Hardening](05-automated-response-and-hardening.md)
