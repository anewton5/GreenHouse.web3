# Plan: Production Baseline and Regulated Venue Operations

VELA will target an EU DLT Trading and Settlement System (DLT TSS), deployed first as a Kubernetes-hosted 4–7 delegate permissioned network. The launch instrument is a private fund/SPV interest, and consensus-grade deal formation is required before the institutional pilot. The program first creates one deployable, recoverable and governable production baseline; then adds regulated venue controls and DORA-grade resilience; in parallel it builds the authorization/interoperability evidence; finally it certifies an institutional pilot. Existing webhook DvP, Pontes registration, PLONK ZK-KYC, RFQ confidentiality, persistence foundations and market-making work are reused, not reimplemented.

## Program sequencing and gates

- **Wave 0 — Baseline control (weeks 1–2):** authoritative status, architecture decisions, threat/data/state inventories.
- **Wave 1 — P0 production baseline (weeks 2–12):** composition, complete recovery, readiness, audit, Kubernetes and release gates. Blocks all production-like pilot activity.
- **Wave 2 — P1 venue operations + P2 resilience (weeks 8–24):** can overlap after P0 state/config boundaries stabilize. Blocks regulated pilot entry.
- **Wave 3 — P3 authorization/interoperability (starts week 1, runs in parallel):** legal/NCA work is calendar-critical and must not wait for engineering completion.
- **Wave 4 — P4 institutional pilot (target months 7–10):** begins only after P0, required P1/P2 controls, provider certification and regulatory approval-to-pilot gates pass.
- **Privacy follow-up:** DealTransaction is on the pre-pilot critical path; ZK provenance and key rotation run with P2; continuous CLOB confidentiality remains a research-gated post-baseline decision.

These are relative sequencing estimates, not committed calendar dates. Rebaseline dates and staffing at program mobilization; do not carry forward the earlier 2026 Q3/Q4 targets without confirming current NCA, provider and participant lead times.

## Steps

### Wave 0 — Authoritative baseline and program controls

1. **Create one authoritative delivery plan and readiness ledger.** Reconcile `PRODUCTION_READINESS_PLAN.md`, `Payment Architecture Hardening Plan.md`, `COMPLIANCE_IDENTITY_LAYER_PLAN.md`, `PRIVACY_LAYER_IMPLEMENTATION_PLAN.md`, `MARKET_MAKING_LIQUIDITY_PLAN.md`, and `VELA Markets Platform Strategy.md` against live code and tests. Mark each claim as implemented/verified, implemented/unverified, open, superseded, or externally dependent. Record evidence links, owner, target wave and exit test. Explicitly correct stale claims about webhook DvP, amount/currency checks, Pontes registration, persistence wiring, P2P lifecycle, backups, metrics, ZK-KYC and RFQ privacy.
2. **Freeze architecture decision records.** Add ADRs for: EU DLT TSS operating model; Kubernetes 4–7 delegate topology; dBFT-only production block path; consensus-authoritative versus operational state; compensating settlement corrections rather than history mutation; Vault Transit Ed25519 signing; X25519 encryption-key lifecycle; private fund/SPV pilot; and ERC-3643 interoperability through adapters/anchoring rather than replacing the Go ledger.
3. **Produce inventories before changing behavior.** Document every mutable `Blockchain` field, its owner, persistence/replay source, privacy class, retention, and whether it is consensus-derived or operational. Produce matching inventories for environment variables/secrets, background goroutines, external providers, privileged API actions, audit events and regulatory evidence. This inventory is the acceptance checklist for P0 state completeness.
4. **Establish program governance.** Assign accountable owners across Engineering, SRE/Security, Market Operations, Compliance/MLRO, Legal/Regulatory, Settlement Operations and Partnerships. Maintain a risk register and weekly gate review. No item may be called production-ready without executable evidence or signed external acceptance.

### Wave 1 — P0 production baseline

5. **Replace environment-driven construction with an explicit composition root.** *Depends on steps 2–3.* Introduce a typed, versioned production configuration and a builder/options-based `Blockchain` construction path that performs no premature production validation. In `cmd/api`, load and validate non-secret configuration, resolve secrets from Kubernetes/Vault, construct BBolt, Vault signing, node X25519 key, network registry, real AML/identity/ZK/reporting/payment providers, register settlement rails, construct the API server, then call one `ValidateProduction()` immediately before start. Remove duplicate validation from `NewBlockchain` and `Server.Start`; keep pure validation callable by tests. Consolidate `GREENHOUSE_DB` and `GREENHOUSE_DB_PATH` into one setting with a compatibility error rather than silent precedence. Production must reject hybrid consensus, ephemeral keys/JWT secrets, mock providers, missing DB/backup target, missing delegate encryption keys, missing webhook verification, unavailable mandatory audit sink, fewer than the approved delegate count, or P2P initialization failure.
6. **Wire every production dependency in the executable.** *Depends on step 5.* Add concrete startup factories for ComplyAdvantage/Elliptic, Onfido/operator identity as approved, `PlonkClaimVerifier`, Vault Transit `KeyProvider`, Modulr, EURC, Pontes/CeBM, NCA/ARM reporting, registration registry and block store. Set the corresponding `Server.ModulrProvider`, `Server.EURCProvider` and `Server.PontesProvider` used for webhook verification. Add bounded startup probes that verify credentials and capabilities without causing financial side effects. Retain AWS KMS only for envelope protection where already applicable; do not attempt raw Ed25519 signing through AWS KMS.
7. **Define a versioned complete recovery model.** *Depends on step 3.* Extend `stateSnapshot` (or replace it with explicit versioned projections) so every authoritative state has a source of truth: order books/orders, trades and execution evidence; pending instructions/settlements/assets; liquidity windows/results; SPVs; deals; corporate actions and dividend snapshots; cost basis; recent surveillance windows; rule versions; venue halts; pending/approved control actions; entity/role assignments; delegates/nodes/locked wallets where required. Decide per field whether to snapshot or deterministically rebuild from blocks. Reject unknown future snapshot versions, provide migration tooling, checksum snapshots, and verify the last-applied block/hash pair.
8. **Make commit and replay semantics crash-consistent.** *Depends on step 7.* Replace the split SaveBlock/SaveState ambiguity with a documented BBolt transaction/checkpoint protocol. Persist inbound provider webhook IDs, payment state transitions and reconciliation work before acknowledging callbacks; use an outbox for external reporting/registration side effects; keep all handlers idempotent. Expand catch-up replay to every transaction family and ensure replay never repeats an external payment or provider call. Rebuild committed transaction hashes and derived indexes deterministically. Remove the second manual `LoadBlocks` path from `cmd/api` so exactly one restore path exists.
9. **Add consensus-grade deal formation before pilot.** *Depends on steps 7–8; privacy dependency in step 33.* Define signed `DealTransaction` actions for create/update lifecycle, commitment, anchor/co-investor approval, close/cancel and any permitted amendment. Add the family to `Block`, hashing, typed validation, duplicate prevention, `applyBlockState`, replay and state snapshots. Preserve C6 envelope confidentiality at API/P2P serialization boundaries. Multi-node tests must show identical deal status and commitments, non-recipient confidentiality, restart recovery and deterministic rejection of invalid transitions.
10. **Separate liveness, readiness and diagnostics.** *Depends on steps 5–8.* Keep a minimal `/livez` that proves the process/event loop is alive. Add `/readyz` that fails when store writes/checkpoints fail, chain restore is incomplete, dBFT quorum or delegate mesh is unavailable, block finality exceeds threshold, signing/encryption keys are unavailable, mandatory providers/reporting/audit are unavailable, backup freshness exceeds policy, or reconciliation backlog breaches threshold. Keep detailed dependency state in an authenticated operations endpoint, not public health output. Instrument readiness transitions and Kubernetes readiness/startup probes.
11. **Make audit evidence durable and fail closed.** *Depends on step 5.* Replace the package-global NDJSON-only logger with an injected `AuditSink` interface and a durable append-only primary sink with sequence number, previous-entry hash, event ID, actor/organization/role, request/transaction/block/trade/settlement correlation IDs, policy version and outcome. Cover all privileged reads/writes, configuration/rule changes, asset/deal admission, order/RFQ actions, market controls, compliance decisions, settlement state transitions, key operations and evidence exports. Define retention/legal hold, archival, access auditing and integrity verification. In production, inability to record mandatory privileged or financial events must block the mutation; stderr is diagnostics only.
12. **Create reproducible release and Kubernetes delivery.** *Depends on steps 5–10; parallel with step 11.* Add multi-stage non-root images for API/node/operator tools, SBOM and provenance generation, vulnerability/license/secret scans, immutable image tags and signed artifacts. Add Kubernetes manifests or a Helm chart for 4–7 delegates with StatefulSets, per-node persistent volumes, anti-affinity/topology spread, PodDisruptionBudgets, NetworkPolicies, TLS ingress, service accounts, Vault integration, backup jobs and Prometheus/OpenTelemetry configuration. Do not deploy delegate private keys in manifests or ConfigMaps. Add separate dev/integration/staging values and prevent production hybrid consensus.
13. **Build CI and release gates.** *Depends on steps 5–12.* On every change run format, vet, build, unit/integration/race tests, dependency/security scans, image build and config/schema checks. Add a disposable multi-node Kubernetes or kind test that creates an asset/deal, runs RFQ and CLOB scenarios, settles through deterministic provider simulators, restarts delegates, restores from backup and compares state hashes. Promotion requires signed approvals, database migration rehearsal, rollback/roll-forward procedure and passing smoke tests. Preserve existing `scripts/check_consensus_mode.sh` behavior as one gate, not the whole preflight.

**P0 exit gate:** A clean cluster can deploy a 4-node dBFT network from immutable artifacts, reject unsafe configuration, execute and settle representative private-fund trades, persist deals and all venue state, survive kill/restart and minority-node loss, restore from backup to the declared RPO, reproduce identical state hashes, expose correct readiness, and produce verifiable audit evidence without manual database repair.

## Wave 0 and Wave 1 Code-Level Execution Plan

This section turns the preceding workstreams into the initial engineering sequence. The listed files are implementation targets, not a declaration that all surrounding code is currently clean or unchanged. The repository has an active dirty worktree; preserve it, record its state, and do not reset, stage, or rewrite unrelated user changes as part of this program.

### Wave 0 — Baseline artifacts before code changes

#### W0.0 — Freeze the observed baseline

**Purpose:** Make later changes attributable and prevent existing work-in-progress from being mistaken for program regressions.

**Actions and artifacts:**

1. Record the current commit, `git status --short`, Go version, module version, environment variables relevant to tests, and whether P2P is disabled in package test setup. Do not include secret values.
2. Run and save outputs for `go test ./...`, `go test -race ./...`, `go vet ./...`, and `go build ./...`. Label failures as pre-existing until a focused comparison proves otherwise. If the working tree is changing, capture a dated baseline note and rerun before the first source edit.
3. Keep the existing code changes intact. Do not use a destructive cleanup or assume that a dirty file belongs to this program. Implementation PRs should be small enough to review independently; use a separate worktree only if the repository owner chooses that workflow.

**Exit:** A baseline record identifies the exact tree and the known test/build state, including pre-existing failures.

#### W0.1 — Create the readiness ledger and reconcile stale plans

**Create:** `docs/program/READINESS_LEDGER.md`.

Use one row per claim, with these required columns: `ID`, `claim`, `status`, `live-code evidence`, `test evidence`, `remaining gap`, `owner`, `wave`, `exit criterion`, `last verified commit`. Allowed statuses are `implemented/verified`, `implemented/unverified`, `partial`, `open`, `superseded`, and `externally dependent`. A status is not `verified` merely because an implementation or test file exists; the relevant test must pass against the recorded baseline.

Seed the ledger with at least these rows before editing source:

| Claim | Initial classification | Evidence to inspect and record |
|---|---|---|
| Webhook DvP and amount/currency enforcement | Implemented; verify on current tree | `blockchain.go` (`ConfirmAndSettle`, confirmation persistence); `payment_validation_test.go`; `api/payment_webhook_test.go` |
| Pontes settlement registration/retry | Implemented; verify on current tree | `blockchain.go` registration dispatch; `settlement_registration_test.go`; `pontes_payment_test.go` |
| BBolt block/state persistence and backup | Partial | `persistence.go`; `persistence_test.go`; `persistence_delegates_test.go`; compare `cmd/api/main.go` with `NewBlockchain` restore path |
| Wallet-sequence restoration and transaction-hash rebuild | Implemented; verify on current tree | `persistence_delegates_test.go`; `blockchain.go` recovery path |
| Complete business-state recovery and deterministic replay | Open | `stateSnapshot` in `persistence.go`; `Blockchain` fields and `catchUpBlock` in `blockchain.go` |
| P2P lifecycle, inbox drops and backup worker | Implemented in part; verify on current tree | `p2p.go`; `dBFT.go`; relevant P2P/dBFT tests; `persistence_test.go` |
| Metrics and operational health | Partial | `api/handlers.go` (`handleHealth`, `handleMetrics`); `api/metrics_test.go` |
| PLONK ZK-KYC and RFQ privacy | Implemented for current stated scope; verify on current tree | `zk/`, `zk_claims.go`, `rfq.go`, `encryption.go`; `zk_claims_test.go`, `rfq_confidentiality_test.go`, `api/stream_redaction_test.go` |
| Deal privacy versus deal consensus/persistence | Partial | `deal.go`; `api/deal_confidentiality_test.go`; `Block`/`blockHashInput` in `blockchain.go`; `stateSnapshot` in `persistence.go` |
| Production API composition and provider injection | Open | `cmd/api/main.go`; `productionReadinessError` in `blockchain.go`; `api/server.go` (`NewServerWithWalletKeys`, `Start`) |
| Production dBFT mutation path from HTTP/API | Blocking open item | All `SealBlock`, `SealClaimBlock`, `SealRFQBlock`, `SealMarketMakerBlock` calls in `api/handlers.go`; `AchieveConsensus` and `finalizeBlock` in `dBFT.go` |

For each supplied plan, add a short reconciliation note with its corrected status and the ledger rows that supersede old claims:

- `PRODUCTION_READINESS_PLAN.md`: do not continue to label completed lifecycle, backup, metrics and persistence foundations as uniformly open; distinguish foundations from the still-incomplete state coverage and production composition.
- `Payment Architecture Hardening Plan.md`: correct stale F-1/F-3/F-4 claims only after the current focused tests pass; retain any provider certification, reconciliation, reversal or operational gaps that remain.
- `COMPLIANCE_IDENTITY_LAYER_PLAN.md`: replace hooks-only ZK language with the implemented Phase 6 scope, while preserving documented proof-provenance limitations.
- `PRIVACY_LAYER_IMPLEMENTATION_PLAN.md`: retain its C6 limitation: deal serialization privacy is not consensus replication or durable deal recovery.
- `MARKET_MAKING_LIQUIDITY_PLAN.md`: record delivered W1/W2/W3/W5 and stakeholder removal of W4; identify operational controls still absent.
- `VELA Markets Platform Strategy.md`: mark RFQ, DvP, PLONK, privacy and market-maker capabilities as implemented where evidenced; keep authorization, standards registration, certified providers, institutional adoption and venue operations as open/external.

**Tests/checks:** `go test ./...` and the focused files in the table; inspect current implementation before changing any stale status. Do not edit the older plans in the same patch as this first ledger. Review the ledger first, then reconcile those documents in a separate documentation-only change.

**Exit:** Each named plan has an owner and ledger mapping; no stale claim is silently deleted without a live-code/test reference.

#### W0.2 — Record architecture decisions

**Create:** `docs/architecture/adr/` and one short ADR per decision. Suggested IDs and files:

| ADR | File | Decision to record | Required reviewers |
|---|---|---|---|
| ADR-0001 | `0001-eu-dlt-tss-operating-model.md` | EU DLT TSS target, legal assumptions, in/out of scope and NCA questions | Legal, Compliance, Product |
| ADR-0002 | `0002-kubernetes-delegate-topology.md` | 4–7 delegates, failure domains, storage, network exposure and rollout model | SRE, Security, Consensus |
| ADR-0003 | `0003-production-consensus-and-api-write-path.md` | dBFT-only production plus how every API mutation is submitted and acknowledged at finality | Consensus, API, Operations |
| ADR-0004 | `0004-authoritative-state-and-recovery.md` | State derived from blocks versus operational stores; snapshots, replay and side-effect boundaries | Blockchain, Payments, Compliance |
| ADR-0005 | `0005-settlement-corrections-are-compensating.md` | Finality is immutable; correction/reversal uses linked compensating transactions | Payments, Legal, Compliance |
| ADR-0006 | `0006-ed25519-signing-vault-transit.md` | Vault Transit signing provider, failure policy, key identity and rotation | Security, SRE, Consensus |
| ADR-0007 | `0007-x25519-envelope-key-lifecycle.md` | Key binding, versioning, rotation, revocation and historical decryption policy | Security, Privacy, P2P |
| ADR-0008 | `0008-private-fund-spv-pilot.md` | One pilot instrument, participant scope, RFQ-first market design and limits | Product, Legal, Market Ops |
| ADR-0009 | `0009-erc3643-interoperability-boundary.md` | Adapter/anchoring proof of concept; no production bridge or core-ledger replacement implied | Architecture, Security, Compliance |

Each ADR has `Status`, `Context`, `Decision`, `Alternatives`, `Consequences`, `Security/privacy impact`, `Evidence required`, `Owners`, and `Review date`. Keep ADRs short; move legal research into the regulatory evidence repository. ADR-0003 and ADR-0004 are hard prerequisites to production constructor and persistence changes.

**Exit:** ADR-0003 explicitly resolves the HTTP-to-dBFT write path; ADR-0004 assigns every state category a durable source of truth; remaining decisions are either accepted or visibly pending with an owner.

#### W0.3 — Produce implementation inventories

**Create the following reviewable inventories:**

1. `docs/architecture/BLOCKCHAIN_STATE_OWNERSHIP.md`: enumerate every mutable field in `Blockchain` (`blockchain.go`), fields in `Node` (`dBFT.go`), and mutable registry/manager state. Required columns: symbol/type, writer/call site, reader, lock owner, consensus or operational authority, snapshot/bucket, replay source, external side effect, sensitivity class, retention, migration strategy, test. Explicitly classify runtime-only fields such as mutexes, channels, P2P handles, service clients and counters as reconstructed/ephemeral rather than serialized.
2. `docs/operations/CONFIG_AND_SECRET_INVENTORY.md`: inventory every `os.Getenv`/`LookupEnv` under `cmd/`, `api/` and constructor startup code. Record name, type, default, secret/non-secret, consumer, validation point, reload policy, production requirement and test. Include the duplicate database variables and the differing validation/default behavior in `NewBlockchain`, `cmd/api` and `api/server.go`.
3. `docs/operations/BACKGROUND_WORKER_INVENTORY.md`: enumerate PEP re-screening, P2P/DHT, reporting outbox, backup, event fanout, ping, refresh-token sweep and provider retry/reconciliation workers. Record start point, context owner, cancellation, wait/close behavior, readiness effect and failure policy.
4. `docs/security/PRIVILEGED_ACTION_INVENTORY.md`: enumerate admin/compliance/issuer/payment/deal/order/RFQ/market-maker/claim mutation routes from `api/server.go`; record auth middleware, organization scope, maker-checker requirement, audit event, idempotency, state mutation and test.
5. `docs/regulatory/EVIDENCE_TRACEABILITY_MATRIX.md`: map requirement/claim to code, test, operating procedure, release artifact, owner and external evidence. Mark NCA/ARM, counsel, provider, DTI and QVI evidence as externally dependent, not code-complete.

**Exit:** Every mutable field and privileged route has a disposition; unknown writers, implicit external calls and unowned settings are recorded as blocking findings.

#### W0.4 — Establish governance and risk tracking

**Create:** `docs/program/DELIVERY_RACI.md` and `docs/program/PROGRAM_RISK_REGISTER.md`.

Assign a named accountable owner and approver for Engineering, SRE, Security, Market Operations, Compliance/MLRO, Legal/Regulatory, Settlement Operations and Partnerships. Risk entries include trigger, impact, likelihood, mitigation, owner, due/gate, evidence and residual risk. Seed at minimum: API cannot currently mutate through dBFT; startup uses competing config/restore paths; state replay incomplete; block commit/persistence errors can be logged and ignored; audit does not gate operations; production provider/network composition is incomplete; regulatory/provider timelines uncertain; and user-owned dirty changes require a stable baseline.

Run a weekly gate review. Owners may mark work complete only with passing test/deployment output or signed external evidence. No person should be sole requester and approver for a high-impact action once P1 controls are implemented.

### Wave 1 — P0 implementation slices and exact order

Do not split constructor, consensus submission, block persistence, and replay across independent implementations. They share transaction semantics and need one owner/review thread. Provider onboarding, ADR drafting, and Kubernetes skeleton work can proceed in parallel only after interfaces and production config contract are agreed.

#### P0.0 — Confirm the executable write-path architecture (blocks P0.1–P0.5)

**Observed issue:** `Blockchain` has separate `ConsensusModeHTTP` and `ConsensusModeDBFT` paths. `SealBlock` and typed `Seal*Block` methods reject in dBFT mode; API handlers directly call those methods. dBFT accepts `Block` proposals through `AchieveConsensus`/`finalizeBlock`, but API handlers do not currently submit those typed mutations through a common consensus boundary. A production dBFT API must not return success for a mutation that was not finalized.

**Files to inspect/update:** `dBFT.go` (`AchieveConsensus`, proposal creation, `finalizeBlock`), `blockchain.go` (`Block`, `blockHashInput`, `SetPayloadHash`, all `Seal*Block` methods), all matching mutation call sites in `api/handlers.go`, and `api/server.go` route semantics.

**Implementation decision:** Define one `BlockSubmitter`/proposal interface used by API mutation handlers. It accepts a typed block proposal, validates and submits to the elected dBFT path, and returns a request/transaction identifier plus a finality result. If the endpoint is asynchronous, return `202` with an observable status resource; otherwise respond success only after finality. Do not silently call HTTP sealing in production dBFT mode. Keep an explicitly named development/HTTP path only if its deployment mode remains supported and separately guarded.

**Focused tests before broad refactor:** Add an API integration test proving a representative asset/order write reaches `finalizeBlock` in dBFT mode and does not mutate state on rejected/unfinalized proposal. Then cover every typed block family: asset/order/credential, claim/issuer, RFQ, market-maker and later deal. Existing route call sites must be enumerated so no `Seal*Block` mutation is missed.

**Exit:** One documented production write path exists for every transaction family; API success corresponds to finalized state; failed consensus produces an error/status and no optimistic state mutation.

#### P0.1 — Introduce typed configuration and a testable composition root

**Create/modify:**

- `cmd/api/config.go`: `RuntimeConfig`, `LoadRuntimeConfig(lookup)` and pure `Validate()`; parse all API/node/provider settings once. Keep secrets in a secret-source interface and never print them. Validate enums, durations, URLs, paths and cross-field requirements. Defaults are explicitly dev-only.
- `cmd/api/config_test.go`: table tests for defaults, malformed values, missing production settings, provider-specific requirements, conflict between `GREENHOUSE_DB` and `GREENHOUSE_DB_PATH`, and secret redaction.
- `cmd/api/runtime.go`: `BuildRuntime(ctx, cfg, deps) (*Runtime, error)` and `Runtime.Close(ctx) error`; this owns construction order, workers and cleanup. `main()` becomes signal/config/run orchestration and returns errors rather than calling `log.Fatal` inside reusable builders.
- `blockchain.go`: add an options-based constructor that returns `(*Blockchain, error)` and does not call `log.Fatal`, inspect process environment or silently start external workers. Preserve `NewBlockchain(ctx, topic)` as a compatibility wrapper for existing tests/dev callers during migration; migrate production entry points first, then deprecate the wrapper as appropriate.
- `api/server.go`: add explicit server options for JWT secret, wallet/organization policy and provider dependencies. Keep existing constructors as test/dev compatibility wrappers until callers are migrated. Move panic-based startup validation into a pure `ValidateRuntime`/`ValidateProduction` function.

**Important sequencing:** First extract config parsing without changing runtime behavior; add tests; then add the new constructor path; then migrate `cmd/api`. Do not change consensus defaults for all unit tests in the same patch. Resolve `GREENHOUSE_CONSENSUS_MODE` and environment semantics in the config layer and pass the result explicitly.

**Tests:** `production_guard_test.go`; new `cmd/api/config_test.go` and `cmd/api/runtime_test.go`; `api/server` tests for explicit JWT/provider options; run `go test ./cmd/api ./api .` after each slice. Keep `api/main_test.go` package-wide rate limiter setup intact.

**Exit:** `cmd/api` startup is testable without `os.Exit`; no production dependency is injected after the production validator has run; invalid config returns a structured error before binding ports or starting goroutines.

#### P0.2 — Separate construction, recovery, and service startup

**Files:** `blockchain.go` (`NewBlockchain`, `restoreFromBlockStore`, `initP2PNode`, `initReportingService`); `cmd/api/main.go`; `persistence.go`; P2P/reporting/persistence tests.

**Order:**

1. Make constructor initialize deterministic in-memory structures only. Return errors for invalid options instead of `log.Fatalf`.
2. Add explicit `OpenStore`/`Restore` stage. Use exactly one configured DB path; remove the manual `OpenBlockStore` + `LoadBlocks` block in `cmd/api/main.go` after equivalent restore tests pass through the canonical startup path.
3. Add explicit `StartNetwork`/`StartWorkers` stage after recovery and dependency validation. Make P2P failure fatal for production configuration but retain opt-in standalone mode for tests/dev.
4. Add graceful shutdown: cancel context, stop HTTP server with deadline, stop workers, close P2P and BlockStore, and wait for owned goroutines. Remove signal goroutine `os.Exit(0)` path in `cmd/api/main.go` once cleanup is wired.
5. Ensure failure at any startup stage closes resources already acquired. No partially initialized node may serve HTTP.

**Tests:** constructor option validation; no network/storage side effects from pure constructor; restore before worker/network start; P2P failure policy differs only by explicit mode; cancellation closes resources; shutdown timeout; preserve existing P2P lifecycle tests and `persistence_delegates_test.go` startup restore coverage.

**Exit:** Startup order is deterministic and visible in logs; all acquired resources close on failure and shutdown; no API listener is active before restore and validation complete.

#### P0.3 — Complete state ownership and snapshot schema

**Depends on:** W0.3 and ADR-0004. **Files:** `persistence.go`, `blockchain.go`, domain type serializers, `persistence_test.go`, `persistence_delegates_test.go`.

1. Turn `BLOCKCHAIN_STATE_OWNERSHIP.md` into a field-by-field implementation table. For each `Blockchain` field choose exactly one: authoritative block-derived state; snapshot cache reproducible from blocks; durable operational state; or runtime-only reconstruction. Do not snapshot mutexes, channels, provider clients, P2P hosts, or secrets.
2. Add `SchemaVersion`, `LastAppliedBlock`, `LastAppliedBlockHash`, and a canonical snapshot checksum to the snapshot envelope. Define migration functions from the currently deployed schema; reject unsupported future versions and mismatched block/hash/checksum with a startup error (not a warning followed by serving).
3. Add fields only after defining how each is restored and tested. Prioritize Orders/OrderBooks and Trades; PaymentInstructions/PendingSettlements; deals; corporate actions/dividend snapshots; SPVs; liquidity windows/results; cost basis and surveillance data. Rebuild derived order indexes from canonical orders/trades where feasible rather than persisting redundant caches.
4. Keep each field's sensitivity and retention policy in the inventory. Encrypt or exclude private operational data as required; never place provider credentials or private keys in the state snapshot.

**Tests:** Extend `TestPersistence_SaveAndLoadState_RoundTrip` with one representative value per persisted field; add old-schema migration, future-schema rejection, checksum mismatch, wrong last-applied hash, empty-store and partial-snapshot tests. Round-trip after close/reopen, not only same-process LoadState.

**Exit:** Every mutable field is classified; snapshot migration is deterministic; unknown/corrupt state stops startup; all selected persistent state has a round-trip test.

#### P0.4 — Make block commit and replay one failure-aware pipeline

**Depends on:** P0.0 and P0.3. **Files:** `blockchain.go` (`SealBlock`, `SealClaimBlock`, `SealRFQBlock`, `SealMarketMakerBlock`, `applyBlockState`, `catchUpBlock`); `dBFT.go` (`finalizeBlock`); `persistence.go`; all affected block/persistence/settlement tests.

1. Consolidate duplicated typed sealing/finalization persistence into a shared `commitFinalizedBlock` path. It must validate and hash the complete block, collect required signatures, persist before exposing finality, apply deterministic state, checkpoint state, emit finality, then broadcast. Return errors; do not log-and-continue after persistence/signature failure.
2. Define fail behavior at each boundary: block write failure means no apply/finality/broadcast; checkpoint failure leaves a durable block that startup can deterministically replay and keeps readiness false; broadcast failure does not roll back a finalized block and must be observable/retried.
3. Make `catchUpBlock` equivalent to deterministic committed-state application for every typed family. It must not call external providers, resend payments, register settlements, emit duplicate user-visible events, or generate nondeterministic timestamps. Separate deterministic state transition from effects/outbox dispatch.
4. Move provider/reporting/settlement registration calls behind durable outbox records keyed by stable event/transaction IDs. Dispatch only after durable commit; retry idempotently; mark completion durably. Add provider webhook inbox keyed by provider + event ID and persist it before acknowledging a callback. Replays of the same event must not duplicate DvP or external reports.
5. Rebuild `CommittedTxHashes`, indexes and all derivable state from the canonical block sequence and verify chain continuity, payload hashes and parent hashes before readiness.
6. Add fault injection around store writes/checkpoints/outbox dispatch. Do not attempt to claim atomicity across external providers; use idempotent outbox/inbox semantics and reconciliation.

**Tests:** Existing `TestPersistence_SealBlock_PersistsBlock`, `TestPersistence_SealBlock_PersistsState`, wallet-sequence catch-up tests, `confirm_and_settle_race_test.go`, `payment_validation_test.go`, `settlement_registration_test.go`, `nca_reporting_wiring_test.go`. Add failpoint tests for each commit boundary, replay every tx family, duplicate webhook delivery, checkpoint corruption and no repeated external side effect on restart. Run focused race tests.

**Exit:** All block families use one commit contract; every injected failure has a deterministic recovery result; production never acknowledges an unpersisted financial mutation.

#### P0.5 — Add consensus-grade DealTransaction

**Depends on:** P0.0 and P0.4. **Files:** `deal.go`, `blockchain.go` (`Block`, `blockHashInput`, hashing, validation, apply), `dBFT.go`, `persistence.go`, deal/API/privacy tests.

1. Define a finite action enum and transition table for create, commitment, anchor, co-investor approval, close and cancel. Reject invalid transitions, duplicate action IDs, unknown deals, stale versions and unauthorized actor/signature.
2. Add `DealTransactions` to both `Block` and `blockHashInput`; ensure serialization and payload hash include exactly the same fields.
3. Apply only through the finalized block path. Remove direct API mutation as the authoritative source; handlers submit proposals and read committed deal state.
4. Update snapshot version/migrations and catch-up replay; ensure replay does not rerun notifications or external settlement effects.
5. Preserve C6 serialization/envelope redaction. Document which data is consensus-visible (IDs/status/commitments as required) versus encrypted recipient payload; assert serialized logs/metrics/blocks do not contain protected amount plaintext.

**Tests:** `deal_test.go`, `api/deal_confidentiality_test.go`; add block hash mutation tests, invalid transition tests, multi-node identical-state/replay tests, restart tests and non-recipient plaintext scans.

**Exit:** Deal status and commitment history are block-derived, consistent across delegates and restored after restart; API handlers cannot create uncommitted canonical deal state.

#### P0.6 — Compose all production dependencies after interfaces stabilize

**Depends on:** P0.1–P0.4. **Files:** `cmd/api/config.go`, `cmd/api/runtime.go`, `cmd/api/main.go`, `keymanager.go`, `api/server.go`, provider constructors and focused provider tests.

1. Implement provider factories selected by typed config: AML provider, approved identity provider, PLONK verifier, Vault Transit key provider, Modulr, EURC, Pontes/CeBM, NCA/ARM reporting, network registry and BlockStore.
2. Register each settlement method with its provider and assign the same concrete webhook-verifier instance to `Server.ModulrProvider`, `Server.EURCProvider`, and `Server.PontesProvider`. Validate enabled rail, credentials, webhook secret and currency/settlement-method mapping as one config rule.
3. Keep secrets out of logs/errors and avoid secret-bearing `fmt` formatting. Probe credentials with bounded, read-only health/capability requests; do not register a settlement or create an account as a startup probe.
4. Resolve the intentional mock/default provider behavior for dev/test versus production through explicit runtime profiles, not `GH_ENV` checks distributed across constructors and handlers.
5. Confirm that AWS KMS raw Ed25519 signing is not used. Vault is the configured signing provider; maintain separate encryption/envelope services only where their cryptographic API supports the operation.

**Tests:** Factory config matrix with fake HTTP servers; missing/invalid credential tests; webhook verifies using the exact provider registered for the rail; constructor side-effect tests; provider outage behavior; secret-redaction assertions. Reuse existing `modulr_payment_unit_test.go`, `eurc_payment_test.go`, `pontes_payment_test.go`, `kms_oracle_test.go`, `keymanager_test.go`, and API webhook tests.

**Exit:** One production runtime can be assembled from explicit dependencies; no enabled payment rail lacks both settlement routing and webhook authentication; all startup probes are bounded and non-mutating.

#### P0.7 — Readiness, audit, and request-to-finality observability

**Depends on:** P0.1–P0.6. **Files:** `api/server.go`, `api/handlers.go`, `api/audit.go`, `api/stream.go`, `blockchain.go`, metrics/tests.

1. Add `/livez` and `/readyz` with distinct contracts. `/livez` detects a dead process/event loop; `/readyz` uses explicit health-provider interfaces for restored state, store writes, consensus quorum/finality, key availability, enabled providers, report outbox, audit sink, backup age and reconciliation backlog. Do not probe by signing a real block or causing a provider mutation.
2. Add authenticated diagnostics with dependency-specific status and bounded detail; public probes expose only ready/not-ready and a correlation ID.
3. Define an injected `AuditSink`, initially with unit-test memory sink and durable production sink. Hash-chain records and verify chain on open. Gate only the mutation classes designated mandatory by policy; avoid a partial migration where a handler mutates state before writing its required audit event.
4. Migrate handler audit coverage by route groups, starting with privileged financial mutations and reads. Add event IDs and request/block/trade/settlement references; never log secrets, raw KYC, unencrypted RFQ quote content or wallet private data.
5. Add bounded-cardinality metrics for readiness transitions, consensus finality, store/checkpoint failures, provider/reconciliation/outbox state and audit errors. Add trace context propagation only after stable request/transaction correlation identifiers exist.

**Tests:** New `api/health_test.go` for every ready dependency and failure; `api/audit_test.go` for chain integrity, append errors and mutation fail-closed behavior; metrics tests for bounded labels and no PII. Existing `api/metrics_test.go`, stream redaction tests and handler authorization tests remain regression gates.

**Exit:** Kubernetes probes represent actual service state; required audit failure prevents the corresponding mutation; operators can correlate an API request to a finalized block and settlement without exposing confidential data.

#### P0.8 — Package, deploy, and gate releases

**Depends on:** P0.1–P0.7. **Files/artifacts:** `Dockerfile`, `.dockerignore`, `deploy/helm/` (or selected equivalent), `.github/workflows/`, `MakeFile`, scripts and integration tests.

1. Add a minimal, non-root multi-stage API/node image with pinned base/build inputs, health probe binaries or HTTP probes, explicit writable state directories and no embedded credentials.
2. Add Helm resources for delegate StatefulSet, API Deployment, per-delegate PVC, anti-affinity/topology spread, PDB, NetworkPolicies, RBAC/service accounts, TLS ingress, Vault auth, backup job, metrics/traces and dev/test/staging values. Keep production credentials and private keys out of Git and ConfigMaps.
3. Add CI gates incrementally: Go formatting/vet/build/test/race; config schema; dependency and secret scans; image build/SBOM; chart lint/template; kind-based integration; artifact signing/provenance. Pin tool versions and make scan exceptions reviewed/expiring.
4. Add a multi-node kind acceptance harness that starts four delegates and the API, uses test-only payment/AML/identity adapters, proposes representative typed transactions, verifies finality, restarts one delegate, restores a backup and compares canonical state hashes.
5. Add rollout/migration rehearsal and rollback/roll-forward instructions. A database schema change is not releasable until it can open/migrate a copy of the preceding supported schema and restore its backup.

**Tests/commands:** `make ci-production-preflight` plus Go gates; `helm lint`/render; image vulnerability scan; kind acceptance workflow. Do not gate merely on successful container startup or `/livez`; assert `/readyz`, finality and post-restart state equality.

**Exit:** Reproducible signed image and chart deploy into a clean test cluster; unsafe production settings fail preflight; full acceptance workflow is repeatable by CI.

### P0 ordering, parallelism and review boundaries

| Sequence | Work | Can parallelize with | Must wait for |
|---|---|---|---|
| 0 | W0.0 baseline | Documentation inventory preparation | Stable recorded tree/test output |
| 1 | W0.1–W0.4 ledger, ADRs, inventories, governance | Legal/NCA engagement and provider contact | W0.0; ADR-0003/0004 before source changes |
| 2 | P0.0 API-to-dBFT proof and ADR | Provider sandbox discovery | None; blocks production-write claims |
| 3 | P0.1 config/constructor seams | Provider factories can be prototyped behind interfaces | P0.0 decision; W0 config inventory |
| 4 | P0.2 lifecycle/startup/restore ordering | Image skeleton | P0.1 interfaces |
| 5 | P0.3 state classification/schema | Runtime/provider interface tests | W0.3; must precede P0.4 |
| 6 | P0.4 commit/replay/outboxes | Audit schema design | P0.0 and P0.3 |
| 7 | P0.5 DealTransaction | None on transaction engine | P0.4 finalized typed-block API |
| 8 | P0.6 production provider composition | P0.7 interface design | P0.1–P0.4 stable contracts |
| 9 | P0.7 readiness/audit | Kubernetes chart draft | Health and lifecycle interfaces; mandatory audit policy |
| 10 | P0.8 end-to-end deployment gates | Provider/NCA sandbox tests | P0.1–P0.7 integration-ready |

Keep each implementation slice reviewable and reversible. Do not combine source changes with stale-plan cleanup or a broad formatting/refactor patch. For every slice: focused test first, full relevant package tests, then `go vet ./...`, `go build ./...`, `go test ./...`, and race tests at the release gate. If a baseline failure exists, compare against W0.0 rather than expanding scope to unrelated failures.

### Wave 0/P0 Definition of Done

- The readiness ledger is current at a named commit and every assertion has evidence or an explicit external owner.
- ADR-0003 and ADR-0004 settle the dBFT submission and state-recovery contracts before production-path code is changed.
- Every mutable blockchain field and API mutation route is accounted for.
- The production composition root returns errors, has deterministic startup/shutdown, and validates only after complete dependency injection.
- Every API mutation in production dBFT mode reaches consensus and reports success only at the documented finality boundary.
- Every committed typed block has one persistence/replay contract; startup rejects corruption and never repeats external side effects.
- Complete supported state (including deals) restores consistently across delegates and restart.
- Readiness, durable audit and release artifacts are exercised in a clean four-node deployment.
- W0/P0 changes have focused test evidence and the full repository gate results attached to the ledger; non-code approvals remain explicitly external.

### Wave 2A — P1 regulated venue operations

14. **Introduce organization-scoped entitlements and segregation of duties.** *Depends on P0 state/config boundaries.* Reuse `LegalEntityIdentity`, LEI and institutional role claims, but distinguish identity claims from venue entitlements. Add organization membership, scoped roles, effective/expiry times and status for Venue Operator, Compliance/MLRO, Market Surveillance, Settlement Operations, Issuer Operations, Security Administrator, Auditor and Regulator Read. Replace wallet sets as the production authorization source while retaining them only for bootstrap recovery. Centralize authorization policy and test every route/resource/action combination, including cross-organization isolation.
15. **Implement maker-checker workflows for high-impact actions.** *Depends on step 14.* Define signed action proposals with immutable payload hash, requester organization/role, required independent roles/quorum, expiry, approvals/rejections and execution reference. The requester cannot approve their own action. Require dual control for asset admission/suspension, issuer/claim authority changes, market-maker agreements, rule changes, manual settlement corrections, key/peer changes, emergency resume and evidence deletion/legal-hold changes. Put consensus-affecting approved actions in typed block transactions; keep non-consensus operational approvals in durable workflow storage linked to audit evidence.
16. **Add market state, halts and resumptions.** *Depends on steps 14–15.* Add venue-wide and per-instrument states such as pre-open, open, paused, halted, close-only and suspended, with reason, authority, effective block/time and approval reference. Enforce state in order placement, RFQ creation/quote/acceptance, matching, liquidity windows and settlement initiation while allowing defined cancellations and completion of already-final trades. Automatic circuit breakers may halt immediately but resumption requires maker-checker approval. Persist/replay state and emit redacted public plus privileged detailed events.
17. **Implement configurable pre-trade risk and circuit breakers.** *Depends on step 16.* Add versioned per-instrument/participant limits for maximum order notional/quantity, price collars against an approved reference hierarchy, duplicate/order-rate controls, market-maker inventory/position limits and dynamic price/volume/volatility thresholds. Define stale/missing reference-price behavior that fails closed or routes to manual review. Validate at API admission and again during consensus validation. Record the exact control/rule version and reference snapshot used.
18. **Create immutable best-execution and TCA evidence.** *Depends on steps 7, 16–17.* At execution, capture venue/method, available RFQ alternatives or CLOB top-of-book/depth snapshot, approved reference price/source/timestamp, explicit fees/settlement cost, selection reason and control versions. Do not expose confidential competitor quotes outside authorized evidence views. Add deterministic TCA projections for effective spread, slippage, implementation shortfall where measurable, fill/response rates, time-to-fill, rejection reasons, dealer performance and settlement quality. Provide period/instrument/participant reports and signed evidence export for surveillance/compliance.
19. **Model settlement as a durable state machine and exception queue.** *Depends on P0 persistence.* Preserve existing idempotent `ConfirmAndSettle` and amount/currency checks. Add explicit states and history for instructed, registered, pending cash, cash confirmed, asset delivered, settled, expired, failed, disputed, correction pending, compensating and closed. Reconciliation compares internal instruction, provider state, asset leg and cash leg; discrepancies create assigned cases with SLA, evidence and escalation. Dashboard APIs expose aging, unmatched items, provider health and retry state without leaking PII.
20. **Add correction and reversal through compensating actions.** *Depends on steps 15 and 19.* Never rewrite or remove finalised trades/blocks. Define maker-checker-approved correction/reversal transactions referencing the original trade/settlement, legal reason, evidence hash and affected legs. Generate explicit compensating asset and cash instructions, preserve full lineage, apply compliance/holding checks, handle impossible/partial recovery, and report both original and correction to the NCA/ARM as required. Provider-originated reversals enter the exception queue and cannot directly mutate holdings.
21. **Version all rules and reproducible compliance decisions.** *Depends on steps 15 and 17.* Create effective-dated, append-only versions for jurisdiction, suitability, AML/surveillance, market controls, fees, settlement routing and instrument eligibility. Changes carry source/regulatory citation, reason, proposal/approval chain and activation block/time. Every decision records input hashes, rule versions and result so it can be replayed later. Support scheduled future activation and emergency suspension without mutating historical versions.
22. **Expand surveillance and case management.** *Depends on steps 17–18.* Build on STOR/wash-trade/VWAP logic with order-event history, cancellations, layering/spoofing indicators, marking-the-close/window manipulation, concentration and related-party patterns. Version models/thresholds, suppress duplicate alerts, provide analyst assignment/disposition/escalation, preserve evidence and link reports to STOR submission. Validate false-positive rates using synthetic and pilot scenarios; automated alerts do not autonomously accuse or sanction participants.
23. **Deliver the operations API/console surface.** *Depends on steps 14–22.* Provide role-scoped views for venue state, proposals/approvals, circuit-breaker events, reconciliation/settlement cases, surveillance cases, reporting outbox, delegate health and evidence export. Require reason codes for overrides and step-up authentication for emergency actions. If a frontend is added, preserve the existing API as the authority; do not place privileged business logic only in the browser.

**P1 exit gate:** Independent roles can admit/suspend instruments, halt/resume trading, approve rule changes and process settlement exceptions under dual control. Every order/trade is checked against versioned controls, every execution has best-execution evidence, every discrepancy is reconciled or case-managed, and finalised history is corrected only through linked compensating actions.

### Wave 2B — P2 security, key lifecycle and DORA resilience

24. **Productionize signing and key custody.** *Can start with P0 step 6.* Use Vault Transit Ed25519 for delegate/operator signing; prove private keys never enter application memory or Kubernetes secrets. Define key creation, authorization, backup/restore, compromise, revocation, rotation and emergency procedures. Add key identifiers/versions to signatures/manifests so historical verification remains stable. Require quorum-controlled registry changes and test old/new overlap. Keep oracle envelope-decryption use of AWS KMS separate from signing.
25. **Implement X25519 encryption-key lifecycle.** *Depends on step 24 and existing RFQ/deal envelopes.* Version encryption keys in participant/delegate manifests; sign key binding with the Ed25519 identity and registry; support activation/expiry/revocation and overlap. New envelopes use the active key; old keys remain available under retention policy for authorized historical access. Define behavior for compromise, participant removal and delegate rotation, and avoid bulk re-encryption unless policy requires it. Test RFQ/deal continuity through rotations and revocation.
26. **Add end-to-end observability and SLOs.** *Depends on P0 correlation IDs/readiness.* Instrument OpenTelemetry traces and structured logs across HTTP, block proposal/finality, P2P/dBFT, compliance/ZK, RFQ/order matching, payment/provider calls, reporting and persistence. Expand Prometheus metrics for finality latency, view changes, quorum/peer health, inbox/event drops, API/error/latency, settlement aging, reconciliation mismatch, outbox backlog, backup age, audit failures and key-provider latency. Define SLOs and alert runbooks; avoid high-cardinality wallet/trade labels and PII.
27. **Exercise resilience, capacity and Byzantine behavior.** *Depends on P0 cluster harness and step 26.* Establish workload profiles for pilot and projected growth. Run load/soak tests for RFQ bursts, liquidity windows, matching, webhooks and reporting. Run controlled minority delegate loss, packet loss/partition, delayed/out-of-order gossip, inbox saturation, disk full/corruption, Vault/provider/ARM outage, duplicate callbacks, clock skew and malicious/invalid delegate messages. Verify safety, liveness, backpressure, bounded memory and recovery; document maximum tested capacity.
28. **Prove backup, disaster recovery and operational continuity.** *Depends on P0 recovery.* Set approved RPO/RTO by data class; automate encrypted off-cluster backups and restore verification; run full-cluster rebuild and regional recovery exercises. Maintain incident classification, communications/NCA notification, evidence preservation, participant support, third-party outage and orderly wind-down runbooks. Conduct tabletop plus technical exercises and track remediation to closure.
29. **Complete security assurance.** *Depends on stable P0/P1 behavior.* Refresh threat models for consensus, API, custody, privacy, settlement, supply chain and privileged operations. Add SAST/SCA/container/IaC/secret scanning, dependency policy and secure SDLC evidence. Commission independent penetration testing, dBFT/P2P review and cryptographic review of PLONK/SRS/envelope/key-rotation use. Resolve critical/high findings or obtain documented risk acceptance before pilot.

**P2 exit gate:** SLOs are monitored, approved load is sustained, minority failures and third-party outages preserve safety, RPO/RTO are demonstrated by exercise, key rotations preserve current and historical verification/decryption policy, and independent security findings are closed or formally accepted.

### Wave 3 — P3 EU DLT TSS authorization, reporting and interoperability

30. **Start the EU DLT TSS authorization workstream immediately.** *Parallel with all engineering waves.* Engage specialist counsel and target NCA; confirm operating entity, instrument eligibility, requested MiFID II/CSDR exemptions, settlement asset model, custody/recording model and treatment of retail/professional participants. Schedule pre-application engagement. Maintain an assumptions log because proposed regime changes are not treated as enacted law until confirmed.
31. **Build a regulator evidence repository mapped to executable controls.** Create technical architecture, governance charter, venue rulebook, participant/delegate admission, conflicts/market-maker policy, outsourcing register, DORA/ICT risk, AML/compliance framework, market-surveillance procedure, settlement/default management, complaints, data protection, business continuity, orderly wind-down and financial-resource documents. Map every assertion to an owner, code/test/release artifact or external signed procedure; use immutable release/evidence identifiers.
32. **Certify NCA/ARM reporting and settlement providers.** *Depends on access from step 30; engineering can prepare simulators earlier.* Obtain formal sandbox/API contracts for ARM, Modulr, EURC/Circle and Pontes. Verify authentication, idempotency, amount/currency/identifier mapping, retries, rate limits, reconciliation, outage/recovery, webhook signing/key rotation and support escalation. Run contract tests and end-to-end scenarios from trade through DvP and report acknowledgement. Store certification results, provider versions and exceptions in the evidence repository.
33. **Operationalize standards-based identifiers and institutional identity.** Register real ISO 24165 DTIs for the security and settlement token/rail representation, validate them at asset admission and include them in reporting/evidence. Add a swappable GLEIF/QVI vLEI verifier with credential chain, status/revocation and role verification; bind institutional wallets to verified legal entity and role while retaining manual fallback only under approved exception. Do not self-issue credentials and label them vLEI.
34. **Prove ERC-3643 interoperability without changing the core ledger prematurely.** Define a versioned claim/topic and asset metadata mapping, export signed eligibility/identity assertions with privacy minimization, and implement an adapter/anchoring proof of concept against an approved EVM testnet/reference contract. Demonstrate freeze/recovery/transfer-restriction semantics and define bridge/oracle trust, replay protection and failure handling. A production bridge is a separate authorization/security decision, not assumed by the proof of concept.
35. **Formalize network and market governance.** Define delegate admission/removal, quorum changes, software upgrades, emergency powers, rule amendments, market-maker conflicts/incentives, participant defaults, sanctions and appeals. Use the maker-checker and versioned-rule implementation as technical enforcement. Draft node operator, issuer, custodian/registrar, market-maker and participant agreements with measurable SLAs and liability/incident obligations.

**P3 exit gate:** NCA agrees the DLT TSS application path and pilot perimeter; the dossier maps claims to evidence; ARM and settlement providers are sandbox-certified; launch assets/cash references have DTIs; institutional roles can be externally verified; governance and participant agreements are approved; and any ERC-3643 proof of concept has a documented trust/security boundary.

### Wave 4 — P4 private fund/SPV institutional pilot

36. **Define the narrow pilot product and success measures.** *Depends on regulatory perimeter in step 30.* Use one private fund/SPV interest, one base currency/primary settlement route plus approved fallback, professional/eligible participants, RFQ-first execution, scheduled liquidity windows and CLOB only where justified. Specify issuance cap, participant/market-maker concentration limits, trading hours, NAV/reference-price source, fees, corporate actions, incident thresholds and no-go conditions.
37. **Recruit and onboard the pilot ecosystem.** *Parallel after steps 30 and 35 begin.* Secure issuer/fund administrator, registrar/custodian as required, settlement provider, ARM, 2–3 independent designated market makers and institutional investors. Complete legal agreements, LEI/vLEI/role onboarding, technical conformance, key ceremonies, node admission where applicable, operational contacts and training.
38. **Run conformance and dress rehearsals.** *Depends on P0 and required P1/P2 gates.* On the staging network test issuance/admission, subscriptions/deals, secondary RFQs, quote comparison, partial fills, liquidity windows, CLOB controls, DvP on each approved rail, corporate actions/NAV updates, reporting, halts/resume, maker-checker changes, settlement mismatch/correction, participant/default scenario, provider/ARM outage, key rotation, node loss, backup restore and evidence export. Rehearsals use production-equivalent artifacts/configuration with synthetic funds.
39. **Operate a controlled pilot with progressive limits.** Start read-only/connectivity, then synthetic trading, then capped-value live activity only after signed go/no-go. Use daily reconciliation, surveillance and operational review; weekly participant/NCA reporting; change freeze around launch; explicit rollback/market-halt authority; and issue severity/SLA gates. No expansion while critical reconciliation, security, reporting or liquidity issues remain open.
40. **Measure market and platform outcomes.** Track quote response/competition, spread and slippage, fill/time-to-fill, liquidity-window participation, market-maker inventory/concentration, settlement/finality/reporting latency, exception/failure rates, uptime/SLOs, surveillance alerts/false positives and participant operational burden. Produce an independently reviewable pilot report and remediation backlog.
41. **Gate expansion rather than assume it.** Expansion to more assets, currencies, retail participation, jurisdictions, public-chain settlement or cross-platform liquidity requires NCA approval as applicable, demonstrated pilot metrics, provider capacity, updated threat/risk assessments and a new release/evidence baseline.

**P4 exit gate:** The pilot completes its approved volume/time period with no unresolved critical incidents; trades, DvP, reports and corrections reconcile; liquidity and market-maker metrics meet agreed thresholds; RPO/RTO and halt/default procedures are exercised; participant/NCA findings are closed or planned; and a signed decision authorizes or rejects expansion.

### Privacy follow-up

42. **Preserve completed privacy guarantees as regression gates.** Keep PLONK verification fail closed, RFQ recipient envelopes, HTTP authorization, stream redaction and deal amount serialization protection in CI. Add privacy-focused schema/golden tests so new audit, observability, TCA, reconciliation and evidence exports cannot reintroduce wallet, quote, commitment, KYC or amount leakage.
43. **Strengthen ZK proof provenance and stateful predicates.** Existing numeric/eligibility circuits are not reimplemented. Add issuer-attested commitment provenance, root/version binding, revocation/freshness, replay/domain separation and policy-version binding. Research/prototype only the predicates actually needed for the pilot, such as amount/holding within limits and aggregate cap satisfaction, while retaining validator-verifiable correctness. Commission cryptographic review before production use.
44. **Research continuous-order confidentiality behind an architecture gate.** *Not a launch blocker unless the NCA/pilot risk assessment requires it.* Compare threshold encryption/batch auctions, MPC, FHE and sequencer/TEE models against deterministic matching, latency, liveness, validator independence, market surveillance and key governance. Build a bounded proof of concept using representative load; write an ADR choosing a model or explicitly retaining permissioned-validator plaintext. Do not encrypt CLOB fields using the RFQ pattern if it prevents validators from independently matching and validating.
45. **Apply privacy lifecycle controls to deals, evidence and keys.** *Depends on steps 9, 11 and 25.* Ensure DealTransaction stores only consensus-required commitments/hashes and encrypted recipient payloads; define regulator/compliance escrow recipients by policy; version/revoke encryption keys; enforce retention/deletion/legal hold for off-chain evidence; and test that snapshots, backups, logs, traces, metrics, reports and support bundles contain no unauthorized plaintext.

## Relevant files

- `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/blockchain.go` — `Blockchain`, `NewBlockchain`, `productionReadinessError`, `applyBlockState`, `catchUpBlock`, settlement state and metrics.
- `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/persistence.go` — `stateSnapshot`, `SaveState`, `LoadState`, blocks, delegates, confirmations, outboxes and backups.
- `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/cmd/api/main.go` — production composition root, provider/config wiring and shutdown.
- `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/api/server.go` — server construction, production guards, routes and middleware composition.
- `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/api/handlers.go` — health/readiness, privileged workflows, RFQ/order/deal/payment/reporting operations.
- `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/api/audit.go` — current audit logger to replace with injected durable sink.
- `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/keymanager.go` — `KeyProvider`, Vault Transit Ed25519 provider and deprecated AWS raw-signing stub.
- `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/keys.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/encryption.go` — Ed25519/X25519 identities and envelope cryptography.
- `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/p2p.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/dBFT.go` — delegate lifecycle, manifests, dBFT health/finality and key bindings.
- `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/orderbook.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/rfq.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/liquidity.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/market_data.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/market_makers.go` — market controls, execution evidence and pilot liquidity.
- `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/payment.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/modulr_payment.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/eurc_payment.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/pontes_payment.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/payment_retry.go` — settlement state, provider certification and reconciliation.
- `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/compliance.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/aml_rules.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/claims.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/entity_identity.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/regulatory_reporting.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/nca_reporting.go` — versioned rules, identity, surveillance and regulatory evidence.
- `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/deal.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/spv.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/corporate.go` — launch instrument/deal lifecycle.
- `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/zk/circuits.go`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/zk_claims.go` — existing PLONK circuits/verifier and provenance follow-up.
- `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/MakeFile`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/scripts/check_consensus_mode.sh` — current release/preflight surface to expand.
- `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/VELA Markets Platform Strategy.md`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/PRODUCTION_READINESS_PLAN.md`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/Payment Architecture Hardening Plan.md`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/COMPLIANCE_IDENTITY_LAYER_PLAN.md`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/PRIVACY_LAYER_IMPLEMENTATION_PLAN.md`, `/Users/amosnewton/code/GreenHouse/App/GreenHouse.web3/MARKET_MAKING_LIQUIDITY_PLAN.md` — status reconciliation and evidence sources.

## Verification

1. **Baseline code gates:** `gofmt -w` on touched Go files, `go vet ./...`, `go build ./...`, `go test ./...`, and `go test -race ./...` on every release candidate.
2. **Focused state/recovery tests:** table-driven snapshot migration/round-trip tests for every authoritative field; crash injection before/after block, checkpoint, webhook inbox and external outbox commits; restart and compare canonical state hashes across delegates.
3. **Multi-node consensus tests:** 4–7 nodes with minority failure, invalid delegate messages, view changes, key rotation, halt/rule/deal transactions and deterministic replay; assert no divergent finalised state.
4. **Settlement certification:** provider contract suites plus duplicate/out-of-order/wrong amount/wrong currency/timeout/reversal scenarios; reconcile provider, cash, holdings, internal state and ARM report acknowledgements.
5. **Kubernetes acceptance:** deploy with production-equivalent Helm values to disposable cluster; validate NetworkPolicies, probes, anti-affinity, PDB behavior, persistent volume recovery, Vault identity, rolling upgrade, rollback and full backup restore.
6. **DORA/load acceptance:** execute approved load/soak/chaos matrix; publish finality/API/DvP/reporting SLO results, maximum tested capacity, RPO/RTO exercise evidence and remediation status.
7. **Security/privacy acceptance:** automated SAST/SCA/container/IaC/secret scans; independent penetration/consensus/cryptography reports; log/trace/metric/snapshot/backup scans for forbidden plaintext; valid/invalid/revoked ZK and encryption-key rotation scenarios.
8. **Venue-operations acceptance:** permission matrix, self-approval rejection, dual-control execution, halt/resume, stale reference price, price collar, best-execution snapshot, surveillance case and compensating correction end-to-end tests.
9. **Regulatory evidence acceptance:** trace sample requirements from DLT TSS dossier to rulebook, ADR, code, test result, release digest and runbook; counsel/compliance sign-off and NCA pre-application feedback recorded.
10. **Pilot acceptance:** complete two dress rehearsals and the approved live pilot period; daily zero-unexplained reconciliation difference, all reports acknowledged or case-managed, no unresolved critical incidents, and signed go/no-go for expansion.

## Decisions

- Primary authorization target: EU DLT TSS, not MTF-only or UK-first.
- Initial infrastructure: Kubernetes-hosted permissioned network with 4–7 delegates.
- Launch product: one private fund/SPV interest, RFQ-first with controlled liquidity windows.
- Deal formation is production scope before pilot and must become a typed, replicated, replayable transaction family.
- Finalised history is immutable; corrections/reversals are explicit compensating actions with full lineage.
- Vault Transit is the production Ed25519 signing path; AWS KMS raw Ed25519 signing remains unsupported.
- Existing real PLONK ZK-KYC and numeric circuits are preserved; follow-up addresses provenance, freshness, revocation and stateful limits.
- Continuous CLOB confidentiality is research-gated and is not achieved by simply applying RFQ recipient encryption.
- Legal/regulatory, provider onboarding and participant recruitment begin in parallel with P0 because their external lead times dominate the calendar.

## Scope boundaries

- Included: P0–P4, EU DLT TSS evidence, production composition/recovery, regulated market controls, DORA/security, provider/ARM certification, DTI/vLEI/ERC-3643 interoperability proof, private fund/SPV pilot and privacy follow-up.
- Excluded from initial pilot unless later approved: retail participation, multiple instrument types, multiple jurisdictions, production public-chain bridge, AMM, confidential continuous CLOB, autonomous sanctions/market-abuse decisions and expansion beyond capped pilot limits.
- Legal conclusions, NCA approvals, vLEI/QVI issuance, DTI allocation, provider credentials/certification and independent assurance require external parties; engineering supplies evidence and integrations but cannot self-certify them.