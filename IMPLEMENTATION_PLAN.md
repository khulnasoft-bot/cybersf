# CyberSF Next-Gen — Implementation Plan

This plan turns the old `cybersf/` script collection into a modular security
automation platform. It is derived from the architecture in `README.md` and
keeps the same principle:

> **The framework should know how to run a capability, not know every security
> tool that provides that capability.**

Status:

```text
Phase 0        ✅ COMPLETE
Phase 1        ✅ COMPLETE
Phase 1.5      ✅ COMPLETE*   (* Python isolation + container hardening remain
                               required before untrusted/marketplace plugins)
Pre-Phase 2    🟡 GATE OPEN — 5 mandatory gap items (see § Phase 1.6)
Phase 2        🟡 READY TO START once Phase 1.6 gate is closed
Phase 3+       ⏳
```

Phase 1.6 is the post-1.5 architecture review gate. It must be closed before
legacy tool porting (Phase 2) is considered a security-correct activity.

The scaffold in this repository implements **Phase 0 + Phase 1 + Phase 1.5** as
a runnable, tested Python package, so the platform kernel exists before any
real tool porting begins.

---

## 1. Target model

```
User / Agent
     │
     ▼
Workflow ──► Skill ──► Capability ──► Plugin ──► Runtime
                                                   │
                     Evidence ◄─── Normalize ◄──────┘
                        │
                     Knowledge Graph ──► Findings ──► Reports
```

Execution gate ordering (enforced by the runtime, not documentation):

```
Request
   ↓
Authentication        (Phase 5/6, interface reserved)
   ↓
Authorization        → policy engine (capability + plugin + trust)
   ↓
Scope resolution     → canonical target, DNS pinning, redirect validation
   ↓
Skill / Workflow     → declarative, policy-checked before planning
   ↓
Capability           → deterministic provider resolution
   ↓
Plugin               → enabled, API-compatible, available, permitted
   ↓
Adapter              → process/container/http/python
   ↓
Execution sandbox    → timeout, cancellation, resource limits
```

Key separation:

| Concern | Where it lives |
|---|---|
| "I can perform this operation" | **Tool / Plugin** (capability provider) |
| "I know how to reach a security objective" | **Skill** (composes capabilities) |
| "Run this sequence of capabilities" | **Workflow** (declarative steps) |
| "What we actually observed" | **Evidence** (hashed, with provenance) |
| "Security conclusions" | **Findings** |
| "Is this target authorized?" | **Scope engine** (canonical targets) |
| "Is this allowed by policy?" | **Policy engine** |

---

## 2. Phases

### Phase 0 — Architecture + contracts (implemented)

- [x] Error contract: stable codes `E_SCOPE_DENIED`, `E_PLUGIN_NOT_FOUND`,
      `E_CAPABILITY_NOT_FOUND`, `E_POLICY_DENIED`, `E_EXECUTION_TIMEOUT`, ...
- [x] Plugin API versioning (`api: {min, max}`) + `check_api_compat`
- [x] Configuration precedence defined (CLI > assessment > workspace > user >
      system > defaults)
- [x] Module boundaries reserved: `policy/`, `scope/`, `execution/`,
      `provenance/`, `secrets/`, `observability/`, `contracts/`
- [x] Event schema versioning (`schema_version` on every event)

### Phase 1 — Policy-Gated Plugin Runtime (implemented)

Core:

- [x] Plugin manifest (`plugin.yaml`) parsing & validation
- [x] Plugin Registry (discover / list / enable / disable / validate / doctor)
- [x] Capability Registry (capability → providers)
- [x] Deterministic provider resolution (priority, API compat, availability,
      policy, then id tie-break)
- [x] Plugin SDK (`Plugin` base, `PluginContext`, adapters)
- [x] Event Bus (wildcard pub/sub, stable event_ids for idempotent consumers)
- [x] Artifact / Evidence / Finding models

Security gates (all in place before Phase 2):

- [x] Policy engine (capability allow/deny, plugin deny, trust deny,
      plan gating before execution)
- [x] Scope engine: canonical targets (hostname/IPv4/IPv6/CIDR/URL/port/scheme),
      DNS pinning + rebinding guard, independent redirect validation
- [x] Plugin trust levels (official/verified/community/local/untrusted) +
      publisher + content digest
- [x] Plugin API versioning enforcement
- [x] Plugin dependency validation (`plugin doctor`, `check_dependencies`)
- [x] Execution state machine (queued→validating→planning→running→collecting→
      normalizing→completed; terminal: blocked/cancelled/timeout/failed)
- [x] Timeout + cooperative cancellation (`CancellationToken`, `Deadline`)
- [x] Resource limits (`ResourceLimits`: timeout, output bytes, memory, processes)
- [x] Process adapter hardening (argv-only, scrubbed env, cwd, timeout, output cap)
- [x] SSRF guard helpers (private/link-local/metadata blocking, redirect scope check)
- [x] Evidence hashing + provenance (evidence_id, content_hash, execution lineage)
- [x] Stable IDs everywhere (assessment_id, trace_id, execution_id,
      parent_execution_id) with correlated logging
- [x] Secrets abstraction (`secret://provider/name`), env + static providers
- [x] Structured CLI output (`--json`, `--quiet`, `--verbose`) + error contract
- [x] Contract/security regression tests (117 passing)

Known follow-ups (not blocking Phase 2 planning):

- [ ] In-process Python runtime is NOT a sandbox — untrusted plugins must run
      in a subprocess/container before marketplace installation is allowed
- [ ] Container adapter hardening (read-only root, dropped caps, seccomp)
- [ ] Durable/replayable event bus
- [ ] Executor with persistent execution state (needed for `workflow resume`)

### Phase 1.5 — Runtime certification & security invariants (implemented)

A plugin becomes executable only after passing the certification pipeline; the
runtime never trusts a manifest's self-declared trust/publisher.

- [x] Plugin install state machine (DISCOVERED → … → INSTALLED → ENABLED;
      terminal REJECTED / QUARANTINED / DISABLED / BROKEN)
- [x] Certification pipeline gates: manifest → digest → API compat →
      dependencies → trust evaluation → contract → security boundary
- [x] Registry-side trust assertions (manifest claim ≠ registry assertion;
      effective trust = stricter of the two; unknown defaults to LOCAL)
- [x] Auto-certification on registration; failures stay REJECTED and never
      expose capabilities; `enable` gated on certified state
- [x] **Isolation is a framework decision, not a manifest claim.** A plugin
      declares `runtime: {isolation: in_process|process|container}` but the
      framework enforces the minimum for its *effective* trust:
      `untrusted/community/verified → process|container`, `local → in_process`
      (configurable), `official → in_process` permitted. Enforced in
      certification (security gate) AND at runtime (execution blocked).
- [x] Risk classification (informational → critical) with policy `max_risk`,
      `require_approval` levels, `risk: {level: …}` in the manifest, and
      **capability-level risk** (`capabilities: [{id, version, risk}]`).
- [x] **Permissions surface** in the manifest (`network.outbound`,
      `process.spawn`, `filesystem.read/write`, `secrets`) reasoned over by the
      policy engine (`policy.permissions.deny`) and aggregated in every plan.
- [x] **Capability versioning**: requests may carry `capability@range`
      (`dns.discovery@1.x`); plugins declare the capability version they
      provide. Resolution skips providers whose capability version does not
      satisfy the constraint, so a breaking capability bump cannot silently
      change what a plan resolves to.
- [x] **`ExecutionPlan` is a first-class artifact** (plan_id, plan_version,
      assessment_id, workflow/skill ids, requested+resolved targets, scope
      leases, policy snapshot, capability bindings, plugin versions + digests,
      permission surface, risk level, approval, plan_digest). **Invariant:
      after approval, execution cannot resolve a different plugin, policy,
      scope or capability provider** — verified by the plan's binding digest at
      execution time (tampered plans are refused).
- [x] **Observed targets**: plugins record newly discovered targets
      (`ctx.record_observed_target`) which are scope-evaluated independently;
      blocked observations are still recorded (disposition `blocked`) so the
      correlation layer never treats them as authorized.
- [x] Approval lifecycle: `PLANNED → AWAITING_APPROVAL → APPROVED →
      EXECUTING`; terminal `REJECTED / EXPIRED / CANCELLED` (EXPIRED and
      tampered plans are refused at execution).
- [x] **Durable, reproducible certification records** (`CertificationResult`:
      certification_id, tests_run/passed/failed, framework/policy version,
      result_digest, timestamp) persisted to SQLite.
- [x] **Durable execution, wired end-to-end**: every execution persists
      `plan → execution state → events → evidence → completion`; a restarted
      framework can recover full assessment state from the store
      (`recover_assessment`).
- [x] `plugin certify <dir|id>` CLI; `workflow plan <name>`; `--dry-run` on
      `skill run` / `workflow run`; install-state column in `plugin list`
- [x] SQLite storage layer + `migrations/` applied from day one
      (executions, evidence metadata, plans, plugin registry state,
      certifications)
- [x] Executable security invariants INVARIANT-001..015 as tests
      (`tests/test_security_invariants.py`)
- [x] Architecture dependency tests: plugins/skills/workflows may only reach
      the public SDK surface (`tests/test_arch_deps.py`)
- [x] **SDK rule: plugins can record evidence and artifacts but CANNOT create
      findings** (`PluginContext` has no finding API — enforced by test)

Remaining (required before untrusted/marketplace plugins): subprocess/
container isolation execution for python plugins, container adapter hardening
(read-only root, dropped caps, seccomp), durable/replayable event bus.

### Phase 1.6 — Gap acceptance before legacy migration (GATE)

Closing the security-review gap assessment (see "Gap backlog" below). These are
**explicit scope for Phase 2**; everything else in the review is tracked as
backlog and stays out of the current critical path.

**Architectural invariant (applies to every phase):**

> **No plugin, skill, workflow, or AI agent may bypass the ExecutionPlan.**

All entry points (CLI, API, workflow, skill, agent, plugin dependency) must
converge on an approved, immutable `ExecutionPlan` before any adapter runs.
Plan binding digest enforcement is the enforcement point; everything new must
keep passing it.

The five mandatory gaps, with acceptance criteria:

- [ ] **Assessment + AuthorizationRecord as first-class objects.** Assessment
      lifecycle `DRAFT → AUTHORIZED → PLANNED → APPROVED → RUNNING → COMPLETED →
      CLOSED`; an execution may never exist outside an assessment. Authorization
      answers "why was this target considered authorized?" with or without
      `.pentest.yaml` (`authorization_id`, subject, authorized_by, type,
      reference, validity, constraints).
      - Criteria: an `E_SCOPE_DENIED` event can be explained by walking an
        explicit authorization record; storage constraints tie
        executions↔assessments↔authorization.
- [x] **Immutable ExecutionPlan + policy/scope snapshot** — done in Phase 1.5
      (`plan_digest`, `PolicySnapshot`, scope leases; tampered plans refused).
- [ ] **Real isolation + network egress enforcement.** Subprocess/container
      execution for non-local plugins; an egress layer (namespace/firewall/
      proxy) that enforces **the socket's actual destination ∈ approved target
      set** — not just application-level scope checking. TOCTOU-safe DNS
      verification (resolution → approved IP set → connection → verify peer
      IP → execute). Security regression test required.
      - Criteria: a plugin that raw-sockets an out-of-scope IP fails closed,
        with the exact event/audit line. Test exists and is red before
        green.
- [ ] **End-to-end persistence + recovery.** Durable execution state so a
      restarted framework can resume. Already partially wired (Phase 1.5
      `recover_assessment`); make it the recovery path for workflow
      resume/retry/checkpointing (Phase 3).
- [ ] **Canonical evidence/output schemas + secret redaction.**
      Typed schemas (`Host/Service/Port/DNSRecord/HTTPResource/Technology/
      CredentialExposure/VulnerabilityObservation`) instead of arbitrary
      dicts; `SecretRedactor` applied at stdout/stderr/events/artifacts/
      logs/reports — raw secret values never persisted. No secrets in
      `ExecutionPlan`, `AuditEvent`, `PluginManifest`, or evidence metadata.

Decision (no code change yet): `tenant_id`/`workspace_id` identifiers are
added to the persistence layer now (even if `local`) to avoid invasive DB
migration later; time semantics note — wall clock for audit, monotonic for
timeout/deadline enforcement.

Gap acceptance is a **gating** checklist, not a roadmap; everything below is
deferred and explicit backlog, not to be implemented before Phase 2 unless it
blocks the mandatory items.

### Phase 2 — Legacy tool migration

Port old CyberSF integrations as independent plugins through an
anti-corruption layer:

```
Legacy CyberSF → Legacy adapter → New plugin contract → Canonical output
```

**Acceptance rule: legacy plugins may depend on the SDK and public contracts,
but NEVER on `pentest.core` internals.** The architecture dependency tests
(`tests/test_arch_deps.py`) enforce this for all plugin code.

- [ ] Tier A (safe, foundational): Nmap, DNS, HTTP probing, technology
      detection, Nuclei
- [ ] Tier B (specialized): S3 scanner, git discovery, username discovery
- [ ] Tier C (high-risk) gated behind policy + sandboxing: password auditing,
      interception, exploitation, obfuscation
- [ ] `pentest plugin test <dir>` contract tests for every ported plugin

### Phase 3 — Skills + workflow intelligence

Persistence is already wired (Phase 1.5); this phase adds the *semantics* on
top of durable state:

- [ ] Skills: validation, versioning, provenance (skill→execution lineage)
- [ ] Workflow state machine on top of durable state: retry / resume / pause /
      cancel / conditional / parallel steps
- [ ] Checkpointing, parallel state, conditional state, `foreach` state
- [ ] `foreach` over discovered assets, `when` conditions

### Phase 4 — Knowledge + evidence graph

- [ ] Asset/technology/service graph (SQLite-backed MVP)
- [ ] CVE/CWE relationships, ATT&CK mappings
- [ ] Correlation engine: scanner → evidence → analysis → finding (scanners
      never emit findings directly — the SDK has no finding API; enforced by
      `tests/test_security_invariants.py`)

### Phase 5 — AI agent / planning layer

- [ ] Reserved interface: Agent → Planner → Skill → Capability → Policy → Execution
- [ ] **The agent has no capability to invoke adapters directly** (no shell,
      subprocess, HTTP client or Python execution): agent → planner → framework
      API → policy → ExecutionPlan → runtime
- [ ] Agent tool surface = controlled framework APIs only; never raw `exec`
- [ ] Every agent action passes the same policy/scope/runtime gates; the agent
      can generate → explain → request approval → execute an approved plan,
      never obtaining execution authority directly

### Phase 6 — Plugin ecosystem / marketplace

- [ ] Registry/package format + signature verification before install
- [ ] Publisher verification, dependency verification, trust-based install
- [ ] Registry/package format + signature verification before install
- [ ] Publisher verification, dependency verification, trust-based install
- [ ] Multi-user identity/tenant boundaries

### Gap backlog — post-1.5 security review, deferred

Everything here is **explicit non-goal** for Phase 2 except where it blocks a
mandatory item. Priority order reflects the review's final classification:

| # | Gap | Status | Target phase |
|---|---|---|---|
| | Assessment lifecycle object | 🟡 deferred detail of GATE | Phase 1.6 (assessment) |
| | AuthorizationRecord (proof, not config) | 🟡 deferred | Phase 1.6 |
| 3 | Canonical identity (IDN, IPv6, default ports, wildcards…) | 🟡 | Phase 2 (scope) |
| 7 | ArtifactStore policy (size/type/retention/quarantine) | 🟡 | Phase 2 |
| 8 | Parser isolation (XML/archive size + type limits) | 🟡 | Phase 2 |
| 11 | Wall-clock (audit) vs monotonic (timeout) split | 🟢 decision now, no code | — |
| 12 | Hard cancellation escalation (SIGTERM→SIGKILL) | 🟡 | Phase 2 |
| 13 | CPU/disk/network limits, fd, subprocess depth | 🟡 | Phase 2 |
| 14 | Workflow concurrency control (`max_concurrent_*`) | 🟡 | Phase 3 |
| 15 | Rate limiting layer (capability-level RatePolicy) | 🟡 | Phase 3 |
| 16 | Idempotency keys on execution requests | 🟡 | Phase 3 |
| 17 | Retry policy + `safe_to_retry` per capability | 🟡 | Phase 3 |
| 18 | `tenant_id`/`workspace_id` reserved in persistence | 🟢 decision | — |
| 19 | RBAC/ABAC separate from policy engine | 🟡 | Phase 6 |
| 20 | Plugin update/rollback/quarantine lifecycle | 🟡 | Phase 6 |
| 21 | `plugins.lock` reproducibility | 🟡 | Phase 6 |
| 22 | Dependency cycle/conflict graph validation | 🟡 | Phase 6 |
| 23 | Platform (/OS, arch) in manifest + detection | 🟡 | Phase 6 |
| 24 | Stable plugin host RPC protocol | 🟡 | Phase 6 |
| 25 | Progress/current-target/rate/ETA events | 🟡 | Phase 2 |
| 26 | Audit vs operational log separation | 🟡 | Phase 2 |
| 27 | Audit queryability (`audit list/show/explain`) | 🟡 | Phase 2 |
| 28 | Agent proposal → approval record | 🟡 | Phase 5 |
| 29 | AI context provenance (source/evidence_id/confidence) | 🟡 | Phase 5 |
| 30 | Stale-data (observed_at/expires/verified) | 🟡 | Phase 4 |
| 31 | Evidence data classification | 🟡 | Phase 4–5 |
| 32 | AI data egress policy | 🟡 | Phase 5 |
| 33 | Marketplace malware scanning (SBOM, behavioral) | 🟡 | Phase 6 |

Also fold in the review's column on evidence (append-only + lineage), where
current hashing is the wiring; stronger assembly chain is Phase 4+ material.

---

## 3. Repository layout (new)

```text
src/pentest/
  contracts/      error codes, API versioning
  models/         manifest, capability, scope, events, artifacts, findings,
                  risk, permissions, observed targets, skill, workflow,
                  assessment, authorization
  core/           event_bus, registry, capability_registry, capability_resolver,
                  loader, runtime
  scope/          targets, dns (rebinding guard), resolver
  policy/         policy engine
  execution/      state machine, limits, cancellation
  provenance/     id generation, content hashing, lineage
  secrets/        secret providers + resolver + redaction
  observability/  correlated logging
  sdk/            plugin base, context, adapters, ssrf net helpers
  skills/         skill engine
  workflows/      workflow engine
  storage/        SQLite store + migrations
  cli.py          pentest command
plugins/          bundled sample plugins (standalone packages)
skills/           skill packages (skill.yaml)
workflows/        workflow packages (workflow.yaml)
data/schemas/     manifest schema sketch
migrations/       schema migrations (applied from day one)
tests/            unit + integration + security invariants + arch deps + policy + scope
IMPLEMENTATION_PLAN.md
```

The old `cybersf/cybersf/` tree is left untouched; it is the source of Phase 2
plugin ports, not part of the new platform.

---

## 4. Plugin contract (MVP, hardened)

```yaml
id: discovery.dns-enum
name: DNS Enumeration
version: 0.1.0
publisher: official
trust: local                 # official | verified | community | local | untrusted
category: discovery
capabilities:                # what the plugin PROVIDES, with capability version
  - id: dns.discovery
    version: "1.0"
  - id: host.discovery
    version: "1.0"
    risk: informational      # capability-level risk (falls back to plugin risk)
api: {min: "1.0", max: "2.x"}   # framework API compatibility
runtime:
  type: python
  entrypoint: adapter
  isolation: process         # in_process | process | container
                             # framework enforces minimum by effective trust:
                             # untrusted/community/verified → process|container
                             # local → in_process, official → in_process permitted
priority: 100                # deterministic provider selection tie-break
risk: {level: low}           # informational | low | medium | high | critical
permissions:
  network:  {outbound: true}
  process:  {spawn: false}
  filesystem: {read: [workspace], write: []}
  secrets: []                # e.g. [github/token]
safety: {requires_authorized_scope: true}
```

Capability requests (skills/workflows) may pin a version range: a step
`capability: dns.discovery@1.x` resolves only to providers whose declared
capability version satisfies `1.x`.

A Python plugin adapter implements:

```python
from pentest.sdk import Plugin, PluginContext

class DnsEnum(Plugin):
    id = "discovery.dns-enum"
    capabilities = ["dns.discovery", "host.discovery"]

    def execute(self, ctx: PluginContext) -> dict:
        ctx.check_cancelled()
        ...
        ctx.record_evidence("host", {...})      # hashed, provenance attached
        ctx.record_observed_target("cdn.example.net", source="cdn")  # scope-evaluated
        return {"hosts": [...]}
```

Plugins can record evidence and artifacts only; **they cannot create findings**
(no finding API in `PluginContext`). Findings belong to the correlation layer.

---

## 5. Scope & authorization (MVP)

```yaml
# .pentest.yaml
scope:
  allowed_domains: ["example.com"]
  allowed_networks: ["10.0.0.0/24"]
  excluded: ["*.internal.example.com"]
  time_window: null

policy:
  capabilities: {allow: [], deny: ["exploitation.*"]}
  plugins:      {deny: []}
  deny_trust:   ["untrusted"]
  permissions:  {deny: ["process.spawn", "secrets:*"]}
  require_authorized_scope: true
```

Every execution passes: policy gate → scope resolution (canonical target + DNS
pin) → availability/dependency check → adapter run (timeout/cancel/limits) →
normalize → evidence. Every newly discovered target is scope-evaluated
independently (`ObservedTarget`); blocked observations are recorded but never
treated as authorized. Violations emit `execution.blocked` with a stable error
code and an audit record with full lineage.

The full end-to-end gate (the Phase 1.5 acceptance path):

```text
Plugin → Manifest validation → Certification → Trust evaluation →
Dependency check → Risk evaluation → Policy evaluation → Scope resolution →
Scope lease → ExecutionPlan → Approval → Adapter → Sandbox →
Canonical output → Evidence → SQLite persistence → Audit/Event
```

---

## 6. Immediate next steps

1. `pip install -e ".[dev]"` then `pentest plugin list`.
2. `pentest plugin doctor` and `pentest scope check <target>` to inspect gates.
3. `pentest workflow plan web-assessment --target example.com` to preview a plan,
   then `pentest workflow run ... --dry-run`. Executions/certifications persist
   to `<workspace>/.pentest/state.db`.
4. **Close the Phase 1.6 gate before Phase 2:** implement the five mandatory
   gap items (Assessment + AuthorizationRecord, egress enforcement with TOCTOU
   DNS verification, e2e persistence/recovery, canonical schemas + secret
   redaction). Everything in the gap backlog stays deferred.
5. Phase 2: port Tier A plugins using `plugins/_template/` + contract tests.
   Legacy plugins may depend on the SDK and public contracts but never on
   `pentest.core` internals (enforced by `tests/test_arch_deps.py`).
6. Move the in-process Python runtime behind a subprocess/container boundary
   for non-local plugins (`runtime.isolation`, egress layer) — marketplace
   prerequisite.
7. Phase 3: build resume/retry/checkpoint semantics on top of the durable
   execution state already persisted.
