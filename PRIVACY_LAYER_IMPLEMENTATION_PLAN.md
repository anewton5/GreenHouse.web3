# Privacy Layer Implementation Plan — Real ZK-KYC, RFQ Confidentiality & Compliance-Query Hardening

> Companion to `VELA Markets Platform Strategy.md`, `COMPLIANCE_IDENTITY_LAYER_PLAN.md`, and
> `MARKET_MAKING_LIQUIDITY_PLAN.md`. Builds directly on `COMPLIANCE_IDENTITY_LAYER_PLAN.md`'s
> Phase 5 (ZK-KYC hooks-only groundwork, `zk_claims.go`) rather than starting fresh, and treats
> RFQ confidentiality as architecturally distinct from CLOB order-book confidentiality (the
> latter cannot be encrypted without breaking decentralized order matching — explicitly out of
> scope here, see "Explicitly Out of Scope").

**Audit reference:** full findings in repo memory (`/memories/repo/privacy-audit-notes.md`).
Summary: every node fully replicates all state in plaintext (Holdings, Credentials, Claims,
RFQRequests/Quotes, OrderBooks, Trades, Deals); `Claim.Data` is plaintext and
`GET /v1/claims/{walletKey}` is under-protected; RFQ's HTTP-layer access control is good but the
underlying `RFQTransaction` is broadcast in full plaintext to every node via `SealRFQBlock` →
`BroadcastBlock`; order book/trade/deal endpoints have no access control at all; SAR/STOR/insider
data is admin-gated but not RBAC-scoped or paginated.

**Two additional gaps found during pre-implementation review (see A6 and B0 below), confirmed
before any code was written:**
1. The WebSocket event stream (`api/stream.go`) is a **second leak path** independent of the
   P2P/HTTP fixes elsewhere in this plan — `hub.broadcast` filters only by event *type*, never
   by viewer identity, so `EventTradeExecuted`/`EventRFQRequestCreated`/`EventCredentialIssued`
   push full plaintext (including post-decryption RFQ amounts, once Phase C ships) to every
   connected subscriber. Addressed in new **Phase A6**.
2. `CheckProspectusLimits`/`ApplyJurisdictionRule`/`UpdateRetailCounts`/
   `CountJurisdictionRetailHolders` key exclusively off the legacy `*CredentialAttestation` map,
   not `Claim`/`EffectiveClaims`. As originally scoped, Phase B's ZK-only onboarding path would
   silently break jurisdiction-rule enforcement for ZK-onboarded wallets (confirmed live bypass:
   `rfq.go`'s `ValidateRFQAcceptCompliance` only calls `ApplyJurisdictionRule` when
   `buyerCred != nil`) and under-count retail holders. Addressed in new **Phase B0**, which also
   narrows `JurisdictionResidentCircuit`/`AccreditedInvestorCircuit`'s privacy guarantee to match
   what these numeric aggregate rules can actually consume.

**Scope decisions (confirmed with stakeholder):**
- All four tracks in scope: data-exposure hardening, real ZK-KYC, RFQ P2P confidentiality,
  aggregate-query hardening.
- ZK backend: **gnark + PLONK** (KZG commitment, universal SRS) — avoids a per-circuit trusted
  setup ceremony.
- RFQ/order confidentiality approach: **field-level envelope encryption** to intended recipients
  (requester + designated dealers + current dBFT validator set), keeping the existing single
  gossip topic — not a scoped-subtopic redesign.
- Dual-keypair model: existing Ed25519 keys stay **signing-only**; a new companion X25519
  keypair is added purely for encryption (no Ed25519→X25519 conversion).

---

## Phase A — Data-Exposure & Aggregate-Query Hardening

*No cryptography. Independent of Phases B/C. Fastest risk reduction — do this first.*

### A1. Order book / trade / deal access control

**Files:** `orderbook.go`, `deal.go`, `api/handlers.go`

1. `orderbook.go`: add
   - `type DepthLevel struct { Price, TotalQuantity float64; OrderCount int }`
   - `type OrderBookDepth struct { AssetID string; Bids, Asks []DepthLevel }`
   - `func (ob *OrderBook) AggregatedDepth() OrderBookDepth` — groups `Bids`/`Asks` by `Price`,
     summing `Quantity-Filled` and counting orders per level; omits `PlacedBy`/`ID`.
   - `func (ob *OrderBook) HasParticipant(walletKey string) bool` — true if any order's
     `PlacedBy == walletKey`.
   - `type TradeTapeEntry struct { AssetID string; Price, Quantity float64; Currency string; ExecutedAt int64 }`
   - `func RedactTrade(t Trade) TradeTapeEntry` — strips `BuyerID`/`SellerID`/`BidOrderID`/`AskOrderID`.
2. `deal.go`: add
   - `type DealSummary struct { ID, AssetID string; Status DealStatus; TargetRaiseAmount, MinAnchorFraction float64; AnchorDeadlineAt int64 }`
   - `func (d *Deal) Summary() DealSummary`
   - `func (d *Deal) HasParticipant(walletKey string) bool` — true if `IssuerKey == walletKey`,
     `Anchor != nil && Anchor.AnchorWalletKey == walletKey`, or any `CoInvestors[i].InvestorKey == walletKey`.
3. `api/handlers.go`:
   - `handleGetOrderBook`: after the existing not-found check, compute
     `isAdmin := len(s.adminWalletKeys) == 0 || s.adminWalletKeys[walletFromCtx(r)]`; if not admin
     and `!ob.HasParticipant(caller)`, return `ob.AggregatedDepth()` instead of the full `ob`.
   - `handleListTrades`: if `walletFilter != "" && walletFilter != caller && !isAdmin` → 403
     ("can only query your own trade history"). When unfiltered/asset-only and caller is not
     admin, map results through `gonetwork.RedactTrade` instead of returning full `Trade`.
   - `handleListDeals`: for each deal, return the full `*Deal` only if `isAdmin ||
     d.HasParticipant(caller)`; otherwise append `d.Summary()`.

**Tests (new file `api/market_data_access_test.go`):**
- `TestHandleGetOrderBook_NonParticipant_ReturnsAggregatedDepth`
- `TestHandleGetOrderBook_Participant_ReturnsFullBook`
- `TestHandleGetOrderBook_Admin_ReturnsFullBook`
- `TestHandleListTrades_WalletFilter_ForbiddenForOtherWallet`
- `TestHandleListTrades_Unfiltered_RedactsCounterparties`
- `TestHandleListDeals_NonParticipant_ReturnsSummaryOnly`
- `TestHandleListDeals_Participant_ReturnsFullDetail`
- `TestHandleListDeals_Admin_ReturnsFullDetail`

### A2. Claims endpoint hardening

**Files:** new `relationship.go`, `api/handlers.go`

1. `relationship.go`: add
   ```
   func HasActiveCounterpartyRelationship(bc *Blockchain, walletA, walletB string) bool
   ```
   Returns true if `walletA`/`walletB` appear as a Buyer/Seller pair in `bc.Trades`, or if one is
   an `RFQRequest.RequesterKey` and the other has a quote (`bc.RFQQuotes[reqID][i].DealerKey`)
   against that same request.
2. `api/handlers.go` `handleListClaims`: reject with 403 ("insufficient relationship to view
   claims for this wallet") unless `callerKey == walletKey`, caller is admin, or
   `gonetwork.HasActiveCounterpartyRelationship(s.bc, callerKey, walletKey)` is true.
   *(Interim access-control fix — Phase B step B5 replaces plaintext `Claim.Data` exposure at
   the data-model level once a wallet has a ZK-issued claim for a topic.)*

**Tests (new file `api/claims_access_test.go`):**
- `TestHandleListClaims_Self_Allowed`
- `TestHandleListClaims_Admin_Allowed`
- `TestHandleListClaims_UnrelatedThirdParty_Forbidden`
- `TestHandleListClaims_ActiveCounterparty_Allowed`
- `relationship_test.go`: `TestHasActiveCounterpartyRelationship_TradeMatch`,
  `TestHasActiveCounterpartyRelationship_RFQMatch`, `TestHasActiveCounterpartyRelationship_NoMatch`

### A3. Compliance-data RBAC + pagination

**Files:** `api/server.go`, `api/handlers.go`, `cmd/api/main.go`

1. `api/server.go`: add `complianceReadWalletKeys map[string]bool` field to `Server` (mirrors
   `adminWalletKeys`); populate in `NewServer` from a new parameter, sourced in
   `cmd/api/main.go` from `GREENHOUSE_COMPLIANCE_READ_WALLET_KEYS` (comma-separated base64 keys),
   parsed alongside the existing `GREENHOUSE_ADMIN_WALLET_KEYS` parsing.
2. `api/server.go`: add
   ```
   func (s *Server) jwtComplianceRead(next http.Handler) http.Handler
   ```
   — allows the caller if `adminWalletKeys[caller]` **or** `complianceReadWalletKeys[caller]`.
   Rewire `GET /v1/compliance/sar`, `/sar/closed`, `/stor`, `/stor/closed`,
   `/v1/assets/{id}/insiders` from `s.jwtAdmin` to `s.jwtComplianceRead`. Keep the `/resolve`
   mutation endpoints (`handleResolveSAR`/`handleResolveSTOR`) on `s.jwtAdmin` only.
3. `api/handlers.go`: add `?limit=&offset=&since=&until=` query parameters to
   `handleListSARs`, `handleListClosedSARs`, `handleListSTORs` (equivalent), `handleListClosedSTORs`
   (equivalent), `handleListInsiders`. Default `limit=50`, clamp to `max 500`; `since`/`until` are
   Unix timestamps filtering on `CreatedAt`/`DetectedAt`.

**Tests (new file `api/compliance_rbac_test.go`):**
- `TestJwtComplianceRead_ComplianceReadWallet_CanList`
- `TestJwtComplianceRead_ComplianceReadWallet_CannotResolve`
- `TestJwtComplianceRead_AdminWallet_CanListAndResolve`
- `TestJwtComplianceRead_UnrelatedWallet_Forbidden`
- `TestHandleListSARs_Pagination_DefaultAndMaxLimit`
- `TestHandleListSARs_DateRangeFilter`

### A4. Rate limiting

**Files:** new `api/ratelimit.go`, `api/server.go`

1. `api/ratelimit.go`: minimal manual per-wallet token bucket (no new dependency —
   `golang.org/x/crypto` is already vendored, avoid adding `golang.org/x/time` for one
   feature):
   ```
   type rateLimiter struct {
       mu      sync.Mutex
       buckets map[string]*tokenBucket
       ratePerMin int
       burst      int
   }
   func (rl *rateLimiter) Allow(key string) bool
   func (s *Server) rateLimit(next http.Handler) http.Handler
   ```
   Keyed by `walletFromCtx(r)`. Configurable via `GREENHOUSE_RATE_LIMIT_PER_MIN` (default 60).
2. Wire `s.rateLimit` around the SAR/STOR/insiders/claims/`/v1/reporting/*` route groups in
   `api/server.go`'s route table.

**Tests (new file `api/ratelimit_test.go`):**
- `TestRateLimiter_AllowsBurstThenBlocks`
- `TestRateLimiter_ResetsAfterWindow`
- `TestRateLimiter_PerWalletIsolation` (wallet A's usage doesn't block wallet B)

### A5. Aggregate-query k-anonymity guard rail

**Files:** `compliance.go`

1. Add `func SuppressSmallCohort(count, minCohortSize int) string` — returns `strconv.Itoa(count)`
   when `count >= minCohortSize`, else `fmt.Sprintf("<%d", minCohortSize)`. Default
   `minCohortSize = 5`, configurable via `GREENHOUSE_MIN_COHORT_SIZE`, read once in
   `cmd/api/main.go` into a new `Blockchain.MinCohortSize int` field (defaulted in
   `NewBlockchain`).
2. Note: `RetailHoldersByJurisdiction` (compliance.go) is not directly exposed via any existing
   HTTP endpoint today — A2/A3 already close the concrete combinable-de-anonymization path found
   in the audit (claims + SAR data). `SuppressSmallCohort` is a guard rail for any *future*
   endpoint that surfaces jurisdiction/cohort counts, applied proactively so this can't regress.

**Tests:** `compliance_test.go` additions — `TestSuppressSmallCohort_BelowThreshold`,
`TestSuppressSmallCohort_AtOrAboveThreshold`.

### A6. Event-stream (WebSocket) redaction — a second, independent leak path

**Problem:** `hub.broadcast` (`api/stream.go`) filters connected clients only by `event.Type` via
each client's `subscribe` set — never by the connected wallet's identity or relationship to the
event's subject. Any authenticated (`jwt`) client on `GET /v1/stream` receives the full,
unredacted `StreamEvent.Payload` for every event of a subscribed type. This is independent of
(and would undo) every other fix in this plan — confirmed concretely:
- `EventRFQRequestCreated`/`EventRFQQuoteSubmitted`/`EventRFQAccepted` (`blockchain.go`) —
  `requester`/`dealer_key`, `quantity`, `limit_price`/`price` to every subscriber, regardless of
  requester/designated-dealer status.
- `EventTradeExecuted` (`settleRFQAccept` and the CLOB matching path) — `buyer_id`, `seller_id`,
  `quantity`, `price`. This fires with **already-decrypted** plaintext on the delegate node after
  Phase C's `OpenRFQFields` call — meaning this single event undoes Phase C's P2P confidentiality
  entirely unless fixed.
- `EventCredentialIssued` (`applyCredentialTransactions`) — `wallet_key`, `investor_class`,
  `kyc_status` to every subscriber.
- `EventOrderPlaced`/`EventOrderCancelled`, `EventSARCreated`/`EventSTORCreated` — same class of
  problem; treat as sensitive by default.
- `EventClaimIssued`/`EventClaimIssuerUpdated` already only carry `subject`/`topic`/`issuer` (no
  `Data`/`CommitmentHash`) — already safe, no change needed.

**Files:** new `api/stream_redaction.go`, `api/stream.go`

1. New `api/stream_redaction.go`:
   ```
   // EventRedactor produces the payload a specific viewer is authorized to see
   // for a given event, replacing the current "broadcast raw payload to
   // everyone" model. viewerWallet is the connected client's authenticated
   // wallet key (captured at WebSocket upgrade); isAdmin mirrors the existing
   // adminWalletKeys check used elsewhere.
   type EventRedactor func(payload any, viewerWallet string, isAdmin bool) any
   var eventRedactors map[string]EventRedactor
   ```
   Register redactors for each event type listed above:
   - RFQ events: full payload only if `viewerWallet` is the requester/designated dealer/admin
     (reuse `bc.MarketMakerRegistry.IsDesignatedMarketMaker`); else `{request_id/quote_id,
     asset_id, status}` only.
   - `EventTradeExecuted`: full payload only if `viewerWallet` is `buyer_id`/`seller_id`/admin;
     else the `gonetwork.RedactTrade`-shaped payload (reuses A1's helper).
   - `EventCredentialIssued`: full payload only if `viewerWallet == wallet_key` or admin; else
     `{wallet_key, kyc_status}` only (drop `investor_class`).
   - `EventOrderPlaced`/`EventOrderCancelled`: full payload only if `viewerWallet == placed_by`
     or admin; else drop `placed_by`.
   - `EventSARCreated`/`EventSTORCreated`: **type-level** gate, not just field-level — non
     `jwtComplianceRead`-equivalent viewers receive no event at all (mirrors A3's RBAC).
2. `api/stream.go`: add `walletKey string` and `isAdmin bool` to `wsClient`, populated at
   `handleStream`'s upgrade time from the JWT already required to open the stream. Change
   `hub.broadcast` to resolve `eventRedactors[event.Type]` (default: unchanged pass-through for
   event types not in the map, e.g. `block_finalised`, `payment_confirmed`) **per client** before
   marshaling and sending — this changes broadcast from "marshal once, send to everyone" to
   "resolve+marshal per distinct viewer class"; cache the (at most two or three) distinct
   redacted variants per event rather than recomputing per client to bound the cost.
3. **Revisit once Phase C ships:** `applyRFQRequest`/`applyRFQQuote`/`settleRFQAccept`'s
   `emitEvent` calls should stop putting plaintext `quantity`/`limit_price`/`price` directly into
   the event payload at all; the redactor should be the only place that ever reconstructs "what
   the viewer is allowed to see," rather than also holding decrypted plaintext in an event
   payload that outlives the compliance check that needed it.

**Tests (new file `api/stream_redaction_test.go`):**
- `TestEventRedactor_RFQRequestCreated_NonParticipantSeesNoSensitiveFields`
- `TestEventRedactor_RFQRequestCreated_RequesterSeesFullPayload`
- `TestEventRedactor_TradeExecuted_NonCounterpartySeesRedactedTape`
- `TestEventRedactor_CredentialIssued_SelfSeesInvestorClass_OthersDoNot`
- `TestEventRedactor_SARCreated_NonComplianceViewerReceivesNoEvent`
- `TestHub_Broadcast_PerClientRedaction_TwoClientsDifferentPayloads` — two `wsClient`s with
  different wallet keys connected, one event broadcast, assert each received a payload
  appropriate to its own role, not identical bytes.

### Phase A verification
`go build ./... && go vet ./... && go test ./... && go test -race ./...`

---

## Phase B — Real ZK-KYC Proof Engine

*Independent of Phase A; can run in parallel. Depends on Phase C only for the shared dual-keypair
convention (X25519 keys), not functionally.*

### B1. Dependency baseline

1. Run `go build ./... && go vet ./... && go test ./...` **before** any change, to have a clean
   baseline.
2. `go get github.com/consensys/gnark@latest github.com/consensys/gnark-crypto@latest`, then
   `go mod tidy`. Re-run the same three commands; confirm no downgrade of `go-libp2p`/AWS SDK
   transitive versions (gnark-crypto has no libp2p overlap, low collision risk, but verify).

### B0. Scope correction (resolve before B2): jurisdiction/investor-class values must stay visible to the platform

**Problem, confirmed by reading `compliance.go`/`rfq.go` directly:** `CheckProspectusLimits`,
`ApplyJurisdictionRule`, `UpdateRetailCounts`, and `CountJurisdictionRetailHolders` are **numeric,
per-jurisdiction aggregate rules** — they need to know a wallet's actual jurisdiction/investor-
class value (not just "some threshold is met") to apply the correct per-country rule and keep an
accurate rolling count. All four key exclusively off `bc.Credentials` (`*CredentialAttestation`),
never `Claim`/`EffectiveClaims`. If `JurisdictionResidentCircuit`/`AccreditedInvestorCircuit` (as
originally scoped) fully hide the jurisdiction/class value from the platform, a ZK-only-onboarded
wallet (no legacy `CredentialAttestation`) causes one of three breakages:
1. **Silent bypass (confirmed live bug path):** `rfq.go`'s `ValidateRFQAcceptCompliance` only
   calls `ApplyJurisdictionRule` `if buyerCred != nil` — a ZK-only wallet has `buyerCred == nil`,
   so blocked-asset-type/min-max-ticket-size/jurisdiction rules are skipped outright, not merely
   defaulted safely.
2. **Under-counting:** `CountJurisdictionRetailHolders`/`UpdateRetailCounts` both `continue` past
   any wallet absent from `credentials` — ZK-onboarded retail holders never count toward
   `MaxRetailPerJurisdiction`, letting the true retail population in a jurisdiction exceed the
   regulatory cap without any single check ever firing.
3. **Permanent block:** `CheckProspectusLimits` fails closed on a nil credential — safe, but
   permanently blocks ZK-onboarded wallets from any prospectus-exempt asset, defeating the point
   of building ZK-KYC for them at all.

`AgeOverThresholdCircuit` and `NotSanctionedCircuit` are **unaffected** — no aggregate/
per-jurisdiction rule reads DOB or the specific matched sanctions entry, so those two stay fully
hidden exactly as originally scoped in B2.

**Resolution:** narrow `JurisdictionResidentCircuit`/`AccreditedInvestorCircuit`'s privacy
guarantee to what the compliance engine can safely consume: the jurisdiction code / investor
class **remains a disclosed value** stored in `Claim.Data` exactly as today; the ZK proof attests
to the *provenance* of that disclosed value (a genuine, unexpired KYC check) without the platform
ever seeing/storing the underlying passport/proof-of-address document. This matches VELA's own
strategy doc framing ("prove EU-residency without disclosing the underlying document") and is a
materially different, achievable guarantee from "hide the jurisdiction from the platform
entirely" (which no per-country numeric rule engine could function against without a much larger
stateful/recursive ZK redesign — see "Explicitly out of scope" item 2).

**Concrete changes:**
1. `identity.go`: keep `IssueZKEligibilityCommitment` (B4) only for `ClaimTopicKYC`,
   `ClaimTopicAMLClear`, `ClaimTopicPEPClear` — fully hidden, binary, no aggregate dependency.
2. For `ClaimTopicJurisdictionResident`/`ClaimTopicAccredited`, add a parallel issuance path:
   ```
   func IssueClaimWithZKProvenance(walletKey string, topic ClaimTopic, disclosedValue string, proof ZKClaimProof, validForDays int, issuerKey *PrivateKey) (*Claim, error)
   ```
   Stores `Data = disclosedValue` (plaintext, as today) **and** attaches the proof as evidence of
   provenance. `claims.go`'s `Claim` struct gains `ProvenanceProof *ZKClaimProof
   \`json:"provenance_proof,omitempty"\`` alongside the `CommitmentHash` field from B5, so
   `CheckProspectusLimits`/`ApplyJurisdictionRule`/`UpdateRetailCounts` keep working exactly as
   today — they only ever read `Data`/`InvestorClass`/`Jurisdiction`, unaware of the extra proof.
3. **New required bridging step** (closes `COMPLIANCE_IDENTITY_LAYER_PLAN.md`'s Phase 2 "Further
   Consideration #2" deferral — now mandatory, not optional, once ZK-only onboarding exists).
   Add to `claims.go`:
   ```
   // EffectiveCredentialView resolves an InvestorClass+Jurisdiction pair for
   // walletKey from the legacy CredentialAttestation if present, else
   // synthesizes an equivalent view from EffectiveClaims (ClaimTopicAccredited /
   // ClaimTopicJurisdictionResident) — so claims-only-onboarded wallets are
   // correctly counted and correctly gated instead of being silently skipped.
   func EffectiveCredentialView(bc *Blockchain, walletKey string) *CredentialAttestation
   ```
   Rewire the four call sites that currently do a direct `bc.Credentials[walletKey]` read where
   `bc` is in scope — `rfq.go` `ValidateRFQAcceptCompliance`, `assets.go`
   `Validate`/`checkProspectusLimits`, `api/handlers.go` `handleFillOrder`'s G-11 block, and the
   `compliance.go` call sites feeding `UpdateRetailCounts`/`CountJurisdictionRetailHolders` — to
   call `EffectiveCredentialView(bc, walletKey)` instead. `CheckProspectusLimits`,
   `ApplyJurisdictionRule`, `UpdateRetailCounts`, and `CountJurisdictionRetailHolders` themselves
   stay untouched (mirrors Phase 2's existing "additive new entry point, narrower functions
   unchanged for old callers" pattern — this time the *callers* are updated, not the functions).
   This closes breakages 1 and 2 above; breakage 3 is closed as a side effect since
   `EffectiveCredentialView` now returns a non-nil synthesized credential for claims-only wallets.

**Tests:**
- `claims_test.go`: `TestEffectiveCredentialView_FallsBackToClaimsWhenNoAttestation`,
  `TestEffectiveCredentialView_PrefersLegacyAttestationWhenPresent`.
- `compliance_extended_test.go`: `TestCountJurisdictionRetailHolders_CountsClaimsOnlyWallet`,
  `TestUpdateRetailCounts_CountsClaimsOnlyWallet`.
- `rfq_test.go`: `TestValidateRFQAcceptCompliance_JurisdictionRuleAppliesToClaimsOnlyBuyer` —
  regression test for the exact silent-skip bug identified above; asserts `ApplyJurisdictionRule`
  fires and can block a ZK-only wallet exactly as it would a legacy-credentialed one.
- `zk_claims_test.go`: `TestIssueClaimWithZKProvenance_StoresDisclosedValuePlusProof`.

### B2. Circuits

**New package `zk/`, file `zk/circuits.go`:**

1. `AccreditedInvestorCircuit{ ClassCommitment frontend.Variable \`gnark:",public"\`;
   InvestorClass, Salt frontend.Variable }` — constrains
   `mimc(InvestorClass, Salt) == ClassCommitment` (gnark's in-circuit MiMC hash) and
   `InvestorClass` equals one of the accredited-class integer encodings (professional/eligible_cp/
   accredited), rejecting retail.
2. `JurisdictionResidentCircuit{ MerkleRoot frontend.Variable \`gnark:",public"\`; Jurisdiction
   frontend.Variable; Path [depth]frontend.Variable; PathIndices [depth]frontend.Variable }` —
   proves `Jurisdiction` is a leaf under `MerkleRoot` using `gnark/std/accumulator/merkle`.
3. `NotSanctionedCircuit{ SanctionsRoot frontend.Variable \`gnark:",public"\`; Identifier,
   LeftNeighbor, RightNeighbor frontend.Variable; ... }` — sorted-Merkle-tree non-membership
   proof (identifier falls strictly between two adjacent, proven-present leaves).
4. `AgeOverThresholdCircuit{ ThresholdDate frontend.Variable \`gnark:",public"\`; DateOfBirth
   frontend.Variable }` — proves `DateOfBirth <= ThresholdDate` via `gnark/std/rangecheck` /
   comparator gadgets.

**`zk/setup.go`:**
- `func Compile(circuit frontend.Circuit) (constraint.ConstraintSystem, error)` wraps
  `frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, circuit)`.
- `func Setup(ccs constraint.ConstraintSystem, srs kzg.SRS) (plonk.ProvingKey, plonk.VerifyingKey, error)`
  wraps `plonk.Setup`.

**`zk/srs.go`:**
- `func LoadSRS(path string) (kzg.SRS, error)` — loads a **pre-generated universal SRS** from
  disk. Per the risk-register recommendation, this should be an existing, widely-audited public
  ceremony transcript (e.g. derived from the Ethereum KZG ceremony), not a VELA-run ceremony.

**`zk/prove.go`, `zk/verify.go`:**
- `func Prove(ccs constraint.ConstraintSystem, pk plonk.ProvingKey, witness witness.Witness) ([]byte, error)`
  wraps `plonk.Prove` and serializes the resulting proof.
- `func Verify(vk plonk.VerifyingKey, proofBytes []byte, publicWitness witness.Witness) (bool, error)`
  wraps `plonk.Verify`.

### B3. Replace `StubZKVerifier` usage with a real verifier

**File:** `zk_claims.go`

1. Add:
   ```
   type PlonkClaimVerifier struct {
       VerifyingKeys map[ClaimTopic]plonk.VerifyingKey
       SRS           kzg.SRS
   }
   func NewPlonkClaimVerifier(srsPath string, vkPaths map[ClaimTopic]string) (*PlonkClaimVerifier, error)
   func (v *PlonkClaimVerifier) VerifyProof(proof ZKClaimProof, topic ClaimTopic) (bool, error)
   ```
2. `VerifyProof` fails closed when: `v == nil`, `proof.ClaimTopic != topic`, no verifying key
   registered for `topic`, `proof.CommitmentHash` doesn't match a hash of `proof.PublicInputs`
   (binding check, prevents replaying a proof against a different claim), or the underlying
   `plonk.Verify` call fails/errors.
3. **`StubZKVerifier` is unchanged** and remains the dev/test default. `PlonkClaimVerifier` is
   opt-in: `cmd/api/main.go` gains a `loadZKVerifier()` helper selected via
   `GREENHOUSE_ZK_PROVIDER` (`plonk` | unset/`stub`), reading `GREENHOUSE_ZK_SRS_PATH` and
   `GREENHOUSE_ZK_VK_DIR` — mirrors the existing `loadAMLScreener()` pattern
   (`GREENHOUSE_AML_PROVIDER`) from `COMPLIANCE_IDENTITY_LAYER_PLAN.md` Bug 4.

### B4. Proof issuance path

**File:** `identity.go`

1. Extend the `IdentityRegistry` interface:
   ```
   IssueZKEligibilityCommitment(walletKey string, topic ClaimTopic, rawAttribute string) (commitmentHash string, salt []byte, err error)
   ```
2. Implement on `MockIdentityRegistry`, `OperatorIdentityRegistry`, `OnfidoIdentityRegistry`
   (mirrors how `IssueClaim` was added to all three in Phase 2 of
   `COMPLIANCE_IDENTITY_LAYER_PLAN.md`): computes `commitmentHash = hex(mimc(rawAttribute, salt))`
   with a fresh random `salt`, returns both. The registry stores **only** `commitmentHash`
   on-chain (via `NewClaimWithCommitment`, below); `rawAttribute`/`salt` are returned once,
   out-of-band, to the wallet holder (e.g. in the KYC-approval API response body, not persisted
   server-side) so the holder alone can later construct a `ZKClaimProof` witness.

### B5. Claim precedence + data-model fix

**File:** `claims.go`

1. Add `CommitmentHash string \`json:"commitment_hash,omitempty"\`` to the `Claim` struct.
2. Add
   ```
   func NewClaimWithCommitment(topic ClaimTopic, subject, commitmentHash string, validForDays int, issuerKey *PrivateKey) (*Claim, error)
   ```
   — identical to `NewClaim` but leaves `Data` empty and sets `CommitmentHash`.
3. `EvaluateComplianceRequirements`: reorder the check so that when `proofs` is non-empty and
   `bc.ZKVerifier` is configured, the ZK-proof path (`hasVerifiedProofForTopic`) is checked
   **before** falling back to `hasValidClaimForTopic` (currently the reverse order). Existing
   callers that never pass `proofs` are unaffected — this only changes precedence when a caller
   supplies both a proof and has a legacy claim.
4. **File:** `api/handlers.go` `handleListClaims`: when a returned claim has
   `CommitmentHash != ""` (ZK-onboarded), the JSON response already omits `Data` (it's empty) —
   add an explicit `"verification":"zk"` marker per such claim in the response so API consumers
   can distinguish ZK-backed claims (no raw attribute ever transmitted) from legacy plaintext
   claims. This is the actual fix for audit gap #1, at the data-model level, once a wallet has
   migrated to the ZK path — A2's access-control fix remains the guard for wallets still on the
   legacy path.

### B6. Tests

- `zk/circuits_test.go`: for each of the 4 circuits — valid witness proves and verifies; invalid
  witness (wrong class / jurisdiction not in set / sanctioned identifier / under-age) fails to
  prove or fails verification.
- `zk_claims_test.go` additions: `TestPlonkClaimVerifier_ValidProof_Passes`,
  `TestPlonkClaimVerifier_TamperedPublicInput_FailsClosed`,
  `TestPlonkClaimVerifier_WrongTopic_FailsClosed`,
  `TestPlonkClaimVerifier_MissingVerifyingKey_FailsClosed`.
- `claims_test.go` additions: `TestEvaluateComplianceRequirements_PrefersZKProofOverLegacyClaim`,
  `TestNewClaimWithCommitment_OmitsPlaintextData`.
- `identity_test.go` additions: `TestIssueZKEligibilityCommitment_MockRegistry`,
  `TestIssueZKEligibilityCommitment_OperatorRegistry`,
  `TestIssueZKEligibilityCommitment_OnfidoRegistry`.

### Phase B verification
`go build ./... && go vet ./... && go test ./... && go test -race ./...`

### Phase B Final Review Findings (resolved before Phase C)

A dedicated review pass was run after B0–B5 implementation and before starting
Phase C, specifically to catch gaps that would otherwise undermine trust in
the ZK-KYC pipeline once Phase C's RFQ confidentiality builds on top of it.
Two genuine security gaps were found and **fixed**; one design gap was found
and is **documented but deliberately deferred**.

**1. Fixed — proof/wallet binding gap.** `hasVerifiedProofForTopic`
(claims.go) originally only checked that a `ZKClaimProof` cryptographically
verified for a topic — it never confirmed the proof's commitment was ever
issued to the specific wallet presenting it. Any wallet could replay any
other wallet's valid proof for the same topic. Fixed by:
- `PlonkClaimVerifier.VerifyProof` (zk_claims.go) now extracts the circuit's
  actual public commitment scalar (via new `zk.PublicCommitment`) and
  requires `ZKClaimProof.CommitmentHash` to equal its hex encoding — the same
  encoding `IdentityRegistry.IssueZKEligibilityCommitment` uses for the
  on-chain `Claim.CommitmentHash` — making the two directly comparable
  (previously `CommitmentHash` was a meaningless `sha3(PublicInputs)`
  self-check with no connection to any on-chain state).
- `hasVerifiedProofForTopic` now also calls new `claimCommitmentBelongsToWallet`
  to require a currently-valid, on-chain `Claim` for that `(walletKey, topic)`
  whose `CommitmentHash` matches the proof's, before ever invoking the
  verifier.
- New circuit `zk.EligibilityCommitmentCircuit` (proves knowledge of
  `(Attribute, Salt)` s.t. `mimc(Attribute, Salt) == Commitment`, no semantic
  assertion on Attribute) was added as the actual circuit backing
  `IssueZKEligibilityCommitment`/`NewClaimWithCommitment` for the fully-hidden
  KYC/AML/PEP-clear topics — no such circuit existed before this review.
- Regression tests: `TestEvaluateComplianceRequirements_ZKProof_RejectsProofNotBoundToWallet`,
  `TestZKEligibilityCommitment_EndToEnd_KYC` (full real PLONK proof, wired
  through `IssueZKEligibilityCommitment` → `NewClaimWithCommitment` →
  `EligibilityCommitmentCircuit` → `PlonkClaimVerifier` →
  `EvaluateComplianceRequirements`, plus asserting a different wallet
  presenting the identical proof is rejected).

**2. Fixed — commitment-only claim bypass.** `hasValidClaimForTopic`
originally treated *any* signed, unexpired `Claim` as sufficient — including
a commitment-only claim (`CommitmentHash` set, `Data` empty, issued via
`NewClaimWithCommitment`) with no proof ever presented. This made the entire
ZK proof requirement optional/bypassable: a compliance check could pass
merely because the on-chain commitment claim record existed, without the
wallet ever having proven knowledge of its preimage. Fixed by excluding
commitment-only claims (`CommitmentHash != "" && Data == ""`) from
`hasValidClaimForTopic` — they can now only be redeemed via a verified,
wallet-bound `ZKClaimProof` (finding 1 above). Regression test:
`TestEvaluateComplianceRequirements_CommitmentOnlyClaim_InsufficientWithoutProof`.

**3. Documented, not yet resolved — `AccreditedInvestorCircuit` /
`JurisdictionResidentCircuit` don't yet implement B0's "disclosed value +
provenance proof" design.** Both circuits (as literally specified in the
original B2 section above, written before B0's correction existed) fully
*hide* the investor-class/jurisdiction value behind a public
commitment/Merkle-root — the opposite of B0's requirement that this value
remain disclosed in `Claim.Data` for direct consumption by
`CheckProspectusLimits`/`ApplyJurisdictionRule`/`UpdateRetailCounts`/
`CountJurisdictionRetailHolders`. No circuit implementing "prove provenance
of an already-disclosed value" (as opposed to "hide the value entirely")
exists yet. Consequently, `Claim.ProvenanceProof` (attached by
`IssueClaimWithZKProvenance`) is **never cryptographically re-verified
anywhere** — trust for jurisdiction/accredited claims currently rests
entirely on the issuer's Ed25519 signature over the claim, exactly like a
legacy claim. This is safe (no security regression — the signature is a real
trust anchor) but means the "ZK provenance" property described in B0 is not
yet actually enforced/checked. **Do not** wire
`AccreditedInvestorCircuit`/`JurisdictionResidentCircuit` into
`PlonkClaimVerifier` for `ClaimTopicAccredited`/`ClaimTopicJurisdictionResident`
without first designing and building the correct provenance-proof circuit.
KYC/AML/PEP-clear (`EligibilityCommitmentCircuit`, finding 1) are unaffected
and fully functional end-to-end. See doc comments on `zk/circuits.go`,
`AccreditedInvestorCircuit`, `JurisdictionResidentCircuit`, and
`IssueClaimWithZKProvenance` (claims.go) for the same notes in-code.

**Also fixed (test infrastructure, not a design gap):** `api` package tests
were flaky/failing intermittently due to `globalRateLimiter`/`authRateLimiter`
(api/middleware.go) being process-wide singletons shared across the entire
`api` test binary run — the cumulative request volume from this phase's many
new tests could exceed the production write-request budget (100/min) within
the test run's sub-second wall clock. Fixed via `api/main_test.go`'s
`TestMain`, which raises both limiters' capacity before running the suite.

Full verification re-run after all fixes above:
`go build ./... && go vet ./... && go test ./... && go test -race ./...` — all green.

---

## Phase C — RFQ Confidentiality

*Depends on Phase A being merged first is not required, but should land after Phase B's
dual-keypair convention is settled to avoid rework.*

### C1. Dual-keypair model (X25519 alongside existing Ed25519)

**Files:** `keys.go`, `identity.go`, `registration.go`, `dBFT.go`, `p2p.go`

1. `keys.go`: add, using `golang.org/x/crypto/nacl/box` (already available transitively via the
   existing `golang.org/x/crypto` direct dependency — no new module needed):
   ```
   type EncryptionKeyPair struct { priv, pub [32]byte }
   func GenerateEncryptionKeyPair() (*EncryptionKeyPair, error) // wraps box.GenerateKey
   func (k *EncryptionKeyPair) PublicBytes() []byte
   func EncryptionPublicKeyFromBytes(b []byte) (*[32]byte, error)
   ```
2. `identity.go`: add `EncryptionPublicKey string \`json:"encryption_public_key,omitempty"\`
   (base64 X25519 public key) to `CredentialAttestation`. Populate in `commitIssuedCredential`
   (`api/handlers.go`) — the wallet generates its own `EncryptionKeyPair` client-side and submits
   only the public half; the private half never leaves the client, matching the existing
   Ed25519 custody model.
3. `registration.go`: add the same `EncryptionPublicKey string` field to `RegistrationRecord`,
   populated at registration submission.
4. `dBFT.go`: add `EncryptionPublicKey [32]byte` to `Node`.
5. `p2p.go` `LoadPeerManifest`: extend the manifest entry schema with an optional
   `encryption_pubkey` field (hex-encoded), registry-signed alongside `peer_id` — reuses the
   existing trusted-distribution mechanism (no new channel). Add
   `func DelegateEncryptionKey(gater *AllowlistGater, delegateID string) (*[32]byte, error)`.

**Tests:** `keys_test.go` additions — `TestGenerateEncryptionKeyPair_RoundTrip`,
`TestEncryptionPublicKeyFromBytes_InvalidLength`. `allowlist_manifest_test.go` additions —
`TestLoadPeerManifest_ParsesEncryptionPubkey`, `TestLoadPeerManifest_MissingEncryptionPubkeyIsOptional`.

#### C1 implementation notes (complete)

- `keys.go`: `EncryptionKeyPair` (unexported `priv`/`pub [32]byte`), `GenerateEncryptionKeyPair`,
  `PublicBytes()`, `EncryptionPublicKeyFromBytes` — implemented exactly as specified, using
  `golang.org/x/crypto/nacl/box.GenerateKey`.
- `identity.go`: `CredentialAttestation.EncryptionPublicKey` added. Populated in
  `commitIssuedCredential` (`api/handlers.go`) by copying from the wallet's
  `RegistrationRecord.EncryptionPublicKey` (via `s.RegRegistry.Get`) whenever the attestation
  doesn't already carry one — this is the concrete mechanism by which "populate in
  commitIssuedCredential" (as the plan specifies) is satisfied, sourcing the value from
  registration rather than requiring KYC-approval endpoints to accept it directly.
- `registration.go`: `RegistrationRecord.EncryptionPublicKey` added.
  `api/handlers.go`'s `handleRegister` accepts an optional `encryption_public_key` (base64) in
  the `POST /v1/register` body, validated via `EncryptionPublicKeyFromBytes` before being stored.
- `dBFT.go`: `Node.EncryptionPublicKey [32]byte` added.
- `p2p.go`: `LoadPeerManifest` extended with optional `encryption_pubkey` (hex). When present,
  the signature must cover the peer ID **and** the encryption key together (new
  `allowlistSigningPayload` — raw peer-ID bytes followed by the 32 raw key bytes, verified via
  new `AllowlistGater.AllowPeerWithEncryptionKey`) rather than the peer ID alone, so a signature
  cannot be replayed with a substituted encryption key. Entries without `encryption_pubkey`
  continue to use the original `AllowPeer` path unchanged — fully backward compatible with
  manifests generated before Phase C1. `AllowlistGater` gained an `encryptionKeys` map;
  `DelegateEncryptionKey(gater, delegateID string) (*[32]byte, error)` looks up a registered
  peer's key by its libp2p peer-ID string.
- Additional tests beyond the plan's list (all passing): `TestLoadPeerManifest_InvalidEncryptionPubkeySkipsEntry`,
  `TestAllowPeerWithEncryptionKey_WrongSignatureRejected` (p2p/allowlist), and
  `api/encryption_key_wiring_test.go`'s `TestCommitIssuedCredential_CopiesEncryptionPublicKeyFromRegistration`
  / `_PreservesExplicitEncryptionPublicKey` / `_NoRegistrationRecord_LeavesEncryptionPublicKeyEmpty`
  (verifies the commitIssuedCredential wiring end-to-end).
- Verified: `go build ./... && go vet ./... && go test ./... && go test -race ./...` — all green.

### C2. Envelope encryption helper

**New file `encryption.go`:**
```go
type RFQEnvelope struct {
    Nonce      [24]byte          `json:"nonce"`
    Ciphertext []byte            `json:"ciphertext"`
    Recipients map[string][]byte `json:"recipients"` // recipient pubkey (base64) -> sealed data key
}
type RFQSensitiveFields struct {
    Quantity, LimitPrice, Price float64
}
func SealRFQFields(fields RFQSensitiveFields, recipientPubKeys [][32]byte) (*RFQEnvelope, error)
func OpenRFQFields(env *RFQEnvelope, recipientPub, recipientPriv [32]byte) (*RFQSensitiveFields, error)
```
Implementation: marshal `fields` to JSON, generate a random AES-256-GCM data key, encrypt once
(`Nonce`+`Ciphertext`); for each recipient public key, seal the data key using
`box.SealAnonymous` (fresh ephemeral sender keypair per envelope, so the sealing node needs no
prior relationship with recipients) into `Recipients[base64(recipientPubKey)]`. `OpenRFQFields`
looks up the caller's own entry in `Recipients` by its public key, opens it with
`box.OpenAnonymous` + its private key to recover the data key, then AES-GCM-decrypts `Ciphertext`.

**Tests (new file `encryption_test.go`):**
- `TestSealRFQFields_AuthorizedRecipientDecrypts`
- `TestOpenRFQFields_NonRecipientFails`
- `TestOpenRFQFields_TamperedCiphertextFails`
- `TestSealRFQFields_MultipleRecipientsAllDecryptIndependently`

#### C2 implementation notes (complete)

- `encryption.go`: `RFQEnvelope`, `RFQSensitiveFields`, `SealRFQFields`, `OpenRFQFields`
  implemented exactly as specified — AES-256-GCM data key encrypted once, sealed per-recipient
  via `box.SealAnonymous`/`box.OpenAnonymous` (nacl/box's anonymous sealed-box construction, no
  new dependency). `SealRFQFields` fails closed on an empty recipient list (an envelope no one
  can open is a footgun, not a valid state).
- Additional tests beyond the plan's list (all passing): `TestSealRFQFields_NoRecipients_ReturnsError`,
  `TestOpenRFQFields_NilEnvelope_ReturnsError`.
- Verified: `go build ./... && go vet ./... && go test ./... && go test -race ./...` — all green.

### C3. Wire into `SealRFQBlock` / `applyBlockState`

**Files:** `rfq.go`, `blockchain.go`, `api/handlers.go`

1. `rfq.go`: add `Envelope *RFQEnvelope \`json:"envelope,omitempty"\`` to `RFQRequest` and
   `RFQQuote`. Existing `Quantity`/`LimitPrice`/`Price` fields remain in the struct (already
   `omitempty` where applicable) but are left zero-valued once `Envelope != nil`.
2. `blockchain.go`/`rfq.go`: add
   ```
   func (bc *Blockchain) recipientPubKeysForRFQ(assetID, requesterKey string) ([][32]byte, error)
   ```
   — collects the requester's `EncryptionPublicKey` (via `bc.Credentials`/`RegistrationRegistry`),
   every wallet `bc.MarketMakerRegistry.IsDesignatedMarketMaker(assetID, dealerKey)` matches, and
   every `bc.Delegates[i].EncryptionPublicKey`.
3. `api/handlers.go` `handleCreateRFQRequest`/`handleCreateRFQQuote`: before constructing the
   `RFQTransaction`, call `recipientPubKeysForRFQ` + `SealRFQFields`, attach the resulting
   `Envelope`, and zero the plaintext `Quantity`/`LimitPrice`/`Price` fields on the struct that
   gets embedded in the transaction — so `BroadcastBlock`'s `json.Marshal(block)` never carries
   plaintext for these fields.
4. `blockchain.go` `applyRFQRequest`/`applyRFQQuote`/`applyRFQAccept` (and
   `ValidateRFQAcceptCompliance` in `rfq.go`): each validating node calls `OpenRFQFields` using
   its own delegate `EncryptionKeyPair` to recover `Quantity`/`LimitPrice`/`Price` into local
   variables before running the existing plaintext-based checks — the checks themselves
   (`ValidateRFQAcceptCompliance`, `checkMarketMakerPositionLimitLocked`, etc.) are **unchanged**;
   only the source of the plaintext values changes from "already in the struct" to "decrypted
   from the envelope this node is a recipient of." This preserves the existing defense-in-depth
   property (every delegate independently re-derives the compliance verdict from real plaintext)
   documented in `MARKET_MAKING_LIQUIDITY_PLAN.md` §14.5.
5. Nodes that are not recipients (non-delegate, non-designated-dealer, non-requester observers)
   receive the block but `OpenRFQFields` errors for them — this is expected: the platform's
   consensus/enforcement set is `bc.Delegates` (see `AchieveConsensus`), so a non-delegate
   observer was never part of the trust boundary that independently re-verifies compliance.

#### C3 implementation notes (complete)

- **New required field, not explicitly named by the plan text:** `Blockchain.NodeEncryptionKeyPair
  *EncryptionKeyPair` (`blockchain.go`, alongside `OperatorKeyProvider`). Before C3 there was no
  way to decrypt *anything* — `Node.EncryptionPublicKey` (added in C1) only stores *other*
  delegates' public keys as known via `bc.Delegates`; nothing stored this node's own private key.
  `NodeEncryptionKeyPair` is nil by default (no behavior change for existing deployments/tests)
  and must be configured for a node to decrypt any `RFQEnvelope` it's a recipient of.
- `rfq.go`: `Envelope *RFQEnvelope` added to `RFQRequest`/`RFQQuote` exactly as specified.
  `RecipientPubKeysForRFQ(assetID, requesterKey string) ([][32]byte, error)` implemented as an
  **exported** method (the plan's draft text used a lowercase name, written before it was decided
  that `api/handlers.go` — a separate package — needs to call it directly to seal envelopes
  before `SealRFQBlock`). Collects the requester's key, every
  `bc.MarketMakerRegistry.ActiveAgreementsFor(assetID)` dealer key, and every
  `bc.Delegates[i].EncryptionPublicKey`, deduplicated; resolves each wallet's key from
  `bc.Credentials` first, falling back to `bc.RegistrationRegistry.Get` for wallets whose
  credential hasn't been issued yet. Returns an error when zero recipients are found.
- `blockchain.go`: `tryOpenRFQEnvelope(env *RFQEnvelope) (*RFQSensitiveFields, error)` — thin
  wrapper around `OpenRFQFields` using `bc.NodeEncryptionKeyPair`; returns an error (never
  panics) when no key is configured or this node isn't a recipient, which callers treat as
  "cannot see plaintext," not a validation failure.
- **Deviation from the plan's literal point 4, decided after tracing the actual data flow:**
  decryption is wired into `applyRFQRequest` and `applyRFQQuote` only (overwriting
  `Quantity`/`LimitPrice`/`Price` on the canonical, in-memory `bc.RFQRequests`/`bc.RFQQuotes`
  entries at ingestion time), plus the equivalent `catchUpBlock` RFQ replay cases for
  crash-recovery consistency. `applyRFQAccept`/`prepareRFQAcceptTrade`/
  `ValidateRFQAcceptCompliance`/`settleRFQAccept`/`settleRFQFill` were **not** changed: they all
  read `bc.RFQRequests[...]`/`bc.RFQQuotes[...]` (confirmed via `resolveRFQAcceptTargets`) rather
  than the transaction payload's own fields, so they transparently see the correct
  decrypted-or-zero values with no extra `OpenRFQFields` calls needed — adding them there would
  have been redundant, not incorrect.
- `api/handlers.go`: `handleCreateRFQRequest`/`handleCreateRFQQuote` build a plaintext struct
  returned to the original HTTP caller unchanged, and a separate on-chain copy: under
  `s.bc.Mu.RLock()`, call `RecipientPubKeysForRFQ` + `gonetwork.SealRFQFields`; on success, attach
  `Envelope` and zero `Quantity`/`LimitPrice`/`Price` on the on-chain copy only. When no recipient
  key is found (`RecipientPubKeysForRFQ` errors, e.g. wallets onboarded before Phase C1), the
  on-chain copy falls back to plaintext with no envelope — fully backward compatible.
- Additional tests beyond the plan's list (all passing): `TestRecipientPubKeysForRFQ_CollectsRequesterDealerAndDelegate`,
  `TestRecipientPubKeysForRFQ_DeduplicatesAndErrorsWhenEmpty`, `TestTryOpenRFQEnvelope_NoNodeKeyConfiguredFails`,
  `TestTryOpenRFQEnvelope_NonRecipientNodeFails`, `TestApplyRFQRequest_DecryptsEnvelopeForRecipientNode`,
  `TestApplyRFQRequest_NonRecipientNodeSeesZeroValues`, `TestApplyRFQQuote_DecryptsEnvelopeForRecipientNode`
  (`rfq_test.go`), and `api/rfq_test.go`'s
  `TestRFQRoutes_CreateRequestSealsEnvelopeWhenRecipientHasEncryptionKey` (full handler →
  `SealRFQBlock` → `applyRFQRequest` round trip, asserting the HTTP response stays plaintext
  while the on-chain copy is sealed and only a matching-key node can recover it).
- Verified: `go build ./... && go vet ./... && go test ./... && go test -race ./...` — all green.

### C4. HTTP-layer decrypt-for-authorized-caller

**File:** `api/handlers.go`

1. `handleListRFQRequests`/`handleListRFQQuotes`: after the existing requester/designated-dealer
   scoping check passes (unchanged), if `req.Envelope != nil`, decrypt using the serving node's
   own recipient key (the API server holds a recipient key — either the co-located delegate key,
   or a dedicated "API read" key added to the recipient set specifically so the serving node can
   decrypt for authorized HTTP callers) and populate `Quantity`/`LimitPrice`/`Price` in the JSON
   response. Callers who fail the existing scoping check are rejected before reaching this point
   (unchanged behavior). If decryption fails for any reason, return the envelope metadata only
   (id/asset/status/expiry, no price/qty) rather than erroring the whole request.

**Tests:** extend `rfq_test.go` / `api` RFQ tests — `TestHandleListRFQRequests_DecryptsForRequester`,
`TestHandleListRFQRequests_DecryptsForDesignatedDealer`,
`TestHandleListRFQRequests_OmitsFieldsWhenDecryptionUnavailable`.

#### C4 implementation notes (complete)

- **New required behavior, not explicitly named by the plan text:** `RecipientPubKeysForRFQ`
  (`rfq.go`) now *always* includes this node's own `NodeEncryptionKeyPair` public key as a
  recipient, in addition to the requester/dealers/delegates. This closes a real gap found while
  implementing C4: a requester's own registered `EncryptionPublicKey` is a client-side key whose
  private half never reaches the server (matching the Ed25519 custody model), so the serving
  node could never decrypt via the requester's own recipient slot. Without the node's own key
  always present, a serving node that is neither a delegate nor a designated dealer for the asset
  would seal an envelope during creation that it could then never decrypt again — permanently
  hiding `Quantity`/`LimitPrice`/`Price` from list endpoints, including from the requester who
  submitted them. This is safe: it lets the serving node re-display data it *itself* just sealed
  back to the caller who submitted it, not any other party's data.
- No separate decrypt-at-read-time call was needed in `handleListRFQRequests`/
  `handleListRFQQuotes` — decryption already happens once at ingestion (Phase C3's
  `applyRFQRequest`/`applyRFQQuote`), so `bc.RFQRequests`/`bc.RFQQuotes` already hold plaintext
  values whenever this serving node is a recipient. The list handlers were changed only to
  render the response through new `rfqRequestView`/`rfqQuoteView` types (`api/handlers.go`):
  since a genuine submission always has `Quantity > 0` (`RFQQuote` additionally always has
  `Price > 0`, enforced by both handlers' existing validation), a zero value alongside a non-nil
  `Envelope` unambiguously means this node could not decrypt it. In that case the view omits
  `Quantity`/`LimitPrice`/`Price` (`omitempty`) and sets `Confidential: true`, matching the plan's
  "return envelope metadata only... rather than erroring the whole request" — instead of
  silently returning zero as if it were real decrypted data.
- Additional tests beyond the plan's list (all passing, `api/rfq_test.go`):
  `TestRFQRoutes_ListRequests_DecryptsViaServingNodeOwnKey`,
  `TestRFQRoutes_ListRequests_ConfidentialWhenServingNodeCannotDecrypt`,
  `TestRFQRoutes_ListQuotes_DecryptsViaServingNodeOwnKey`.
- Verified: `go build ./... && go vet ./... && go test ./... && go test -race ./...` — all green.

### C5. Multi-node consistency tests

**New file `rfq_confidentiality_test.go`:**
- `TestApplyRFQRequest_MultiDelegate_AllReachSameComplianceVerdict` — construct 3 `Blockchain`
  instances, each with its own delegate `EncryptionKeyPair` registered in
   `bc.Delegates[i].EncryptionPublicKey`; construct one encrypted RFQ request+quote+accept block
   sequence and replay it through `applyBlockState` on all three instances (mirrors the shared
   state-transition path used by dBFT finalization); assert
  all three reach an identical `RFQRequestStatus` and identical `ValidateRFQAcceptCompliance`
  outcome.
- `TestNonDelegateObserver_CannotDecryptRFQEnvelope` — a 4th `Blockchain` instance with no
  matching recipient key receives the same blocks; assert `OpenRFQFields` errors and the
  observer's local `RFQRequests`/`RFQQuotes` entries carry zero-valued `Quantity`/`Price`.

#### C5 implementation notes (complete)

- `TestApplyRFQRequest_MultiDelegate_AllReachSameComplianceVerdict` constructs three independent
   `Blockchain` instances with distinct `NodeEncryptionKeyPair` values and the same three public
   delegate keys. The same encrypted request, quote, and accept blocks are applied to each node
   through `applyBlockState`; all three recover identical request/quote values, independently
   return the same `ValidateRFQAcceptCompliance` result, and finish with identical accepted
   request/quote status.
- `TestNonDelegateObserver_CannotDecryptRFQEnvelope` applies the same envelope shape to a fourth
   node with no matching private key. The request and designated-dealer quote are both accepted
   into canonical state, but `OpenRFQFields` fails and their sensitive fields remain zero.
- This deterministic replay test is the automated equivalent of Phase D's manual four-node
   verification: it exercises the exact shared state-transition engine used by both HTTP sealing
   and dBFT finalization without introducing P2P timing into a cryptographic consistency test.

### C6. Deal commitment envelope extension (complete)

Extend the same envelope pattern to `deal.go`'s `DealCommitment.CommitmentAmount` and
`DealAnchor.CommitmentAmount` (recipients = issuer + anchor + delegates). The original stretch
target assumed a block-replicated deal transaction family; implementation analysis confirmed
deals are currently direct API-managed state, so C6 applies encryption at that existing
serialization boundary and records the consensus/persistence prerequisite below.

#### C6 implementation notes (complete)

- `RFQSensitiveFields` gained `CommitmentAmount`; `SealDealCommitmentAmount` and
   `OpenDealCommitmentAmount` reuse the audited AES-256-GCM/X25519 envelope construction from C2.
- `DealAnchor` and `DealCommitment` gained `Envelope *RFQEnvelope`. Their custom JSON marshalers
   emit `commitment_amount: 0` whenever an envelope is present, so API/state serialization carries
   ciphertext and recipient slots rather than plaintext. The validated local amount remains in
   memory for `AttachAnchor`, `TotalCommitted`, and `IsOversubscribed`; signature verification
   explicitly excludes the post-signing envelope, preserving the existing Ed25519 contract.
- `RecipientPubKeysForDeal` collects issuer, anchor, and committing-investor wallet keys, current
   dBFT delegates, and the serving node's own key, with deduplication. `handleAttachAnchor` and
   `handleAddCommitment` seal only after signature and lifecycle validation succeeds; deployments
   without any encryption keys retain the existing plaintext behavior for backward compatibility.
- Fixed an existing prerequisite bug in `handleAddCommitment`: decoding directly into
   `DealCommitment` could never populate `Signature` because that field is `json:"-"`. The handler
   now accepts a base64 `signature` request field and reconstructs the signed domain object before
   verification.
- Scope boundary: deals are currently direct API-managed `bc.Deals` state and are not represented
   by a block transaction family or included in `stateSnapshot`. C6 therefore protects serialized
   commitment amounts at the ownership boundary that exists today; it does not claim multi-node
   deal consensus or restart recovery. Adding a `DealTransaction` family and deal persistence is
   a prerequisite for RFQ-equivalent delegate replay and is outside this privacy-layer plan.
- Tests cover authorized decrypt, non-recipient failure, serialized-amount suppression while
   totals/signatures remain valid, participant/delegate/serving-node recipient collection, and
   the full signed anchor + co-investor HTTP endpoint flow (`api/deal_confidentiality_test.go`).

### Phase C verification
`go build ./... && go vet ./... && go test ./... && go test -race ./...`

---

## Phase D — Documentation & Full Verification

1. Add a "Phase 6 — Real ZK-KYC + RFQ Confidentiality" section to
   `COMPLIANCE_IDENTITY_LAYER_PLAN.md` summarizing B3–B5 (mirrors that document's existing style),
   so it remains the canonical companion doc for the claims/identity layer.
2. Full verification: `go build ./...`, `go vet ./...`, `go test ./...`, `go test -race ./...`.
3. Manual verification: extend the existing 3-node local dBFT harness pattern
   (`testmain_p2p_harness_test.go`) to create an RFQ end-to-end, confirming a simulated 4th
   non-delegate observer node cannot decrypt `Quantity`/`Price` while all 3 delegates
   independently reach the same accept/reject compliance verdict.

### Phase D implementation notes (complete)

- Added Phase 6 to `COMPLIANCE_IDENTITY_LAYER_PLAN.md`, making the companion identity document
   reflect the real PLONK verifier, commitment-backed claims, effective credential bridging, and
   RFQ X25519 envelope model delivered by this plan.
- C5's deterministic three-delegate plus one-observer replay tests automate the manual
   verification requirement against `applyBlockState`, the same state-transition engine used by
   finalized dBFT blocks.
- Full build, vet, standard test, and race-test results are recorded after the final run below.
- Final verification completed 2026-08-08: `go build ./...`, `go vet ./...`, `go test ./...`, and
   `go test -race ./...` all pass. The race build emits the existing benign macOS linker
   `LC_DYSYMTAB` warning for test binaries; there are no build, vet, test, or race failures.

---

## New environment variables

| Variable | Default | Purpose |
|---|---|---|
| `GREENHOUSE_COMPLIANCE_READ_WALLET_KEYS` | unset | Comma-separated base64 wallet keys granted read-only access to SAR/STOR/insider endpoints (A3) |
| `GREENHOUSE_RATE_LIMIT_PER_MIN` | 60 | Per-wallet request budget for rate-limited endpoint groups (A4) |
| `GREENHOUSE_MIN_COHORT_SIZE` | 5 | k-anonymity suppression threshold for cohort-count outputs (A5) |
| `GREENHOUSE_ZK_PROVIDER` | `stub` | Selects `StubZKVerifier` (default) vs `plonk` (`PlonkClaimVerifier`) (B3) |
| `GREENHOUSE_ZK_SRS_PATH` | unset | Path to the pre-generated universal PLONK SRS transcript (B2/B3) |
| `GREENHOUSE_ZK_VK_DIR` | unset | Directory of per-topic PLONK verifying keys (B3) |

---

## Relevant files

- `zk_claims.go` / `zk_claims_test.go` — `StubZKVerifier` stays default; `PlonkClaimVerifier` added.
- `zk/` (new package) — circuits, compile/setup/prove/verify wrappers, SRS loader.
- `claims.go` — `Claim.CommitmentHash`, `NewClaimWithCommitment`, `EvaluateComplianceRequirements` precedence.
- `identity.go` — `IdentityRegistry.IssueZKEligibilityCommitment`, `CredentialAttestation.EncryptionPublicKey`.
- `registration.go` — `RegistrationRecord.EncryptionPublicKey`.
- `keys.go` — `EncryptionKeyPair` (X25519, nacl/box).
- `encryption.go` (new) — `RFQEnvelope`, `SealRFQFields`/`OpenRFQFields`.
- `rfq.go` — `RFQRequest.Envelope`/`RFQQuote.Envelope`, `recipientPubKeysForRFQ`.
- `blockchain.go` — `applyRFQRequest`/`applyRFQQuote`/`applyRFQAccept` decrypt-before-validate.
- `dBFT.go` — `Node.EncryptionPublicKey`.
- `p2p.go` — `LoadPeerManifest` extended with `encryption_pubkey`.
- `orderbook.go` — `OrderBookDepth`/`DepthLevel`/`TradeTapeEntry`/`RedactTrade`.
- `deal.go` — `DealSummary`, `HasParticipant`.
- `relationship.go` (new) — `HasActiveCounterpartyRelationship`.
- `compliance.go` — `SuppressSmallCohort`, `Blockchain.MinCohortSize`, `EffectiveCredentialView`
  call-site rewiring (B0).
- `api/stream.go` / `api/stream_redaction.go` (new) — per-client event redaction (A6).
- `api/server.go` — `complianceReadWalletKeys`, `jwtComplianceRead`, rate-limit wiring.
- `api/ratelimit.go` (new) — token-bucket rate limiter.
- `api/handlers.go` — `handleGetOrderBook`, `handleListTrades`, `handleListDeals`,
  `handleListClaims`, SAR/STOR/insider pagination, `handleCreateRFQRequest`/`handleCreateRFQQuote`,
  `handleListRFQRequests`/`handleListRFQQuotes`.
- `cmd/api/main.go` — `loadZKVerifier()`, `GREENHOUSE_COMPLIANCE_READ_WALLET_KEYS` parsing,
  rate-limit config.
- `COMPLIANCE_IDENTITY_LAYER_PLAN.md` — Phase 6 addition.

---

## Explicitly out of scope (documented, not silently dropped)

1. **Continuous CLOB order-book/trade confidentiality.** `runMatchingEngine` requires plaintext
   `Order.Price`/`Quantity` on every node to match bids/asks. Encrypting those fields breaks
   decentralized matching entirely and needs a fundamentally different design (a permissioned
   matching sequencer, or ZK/MPC-based order matching) — not attempted in this plan. A1's
   aggregated-depth view is the mitigation available today without that redesign.
2. **ZK compliance-predicate proofs for RFQ/Deal amounts.** Phase C hides RFQ amounts from
   non-delegate observers but still requires every *delegate* to decrypt and re-run
   `ValidateRFQAcceptCompliance` on real plaintext (preserving today's defense-in-depth). Hiding
   amounts even from delegates would require replacing that plaintext AML/suitability/
   position-limit re-derivation with ZK proofs of the compliance predicates themselves — a
   materially larger circuit-design problem than the eligibility-only circuits in Phase B.
   Deliberately deferred; Phase C is the pragmatic bridge until that's built. The same
   stateful-aggregate limitation is why B0 narrows the jurisdiction/accredited circuits to
   provenance-proofs-of-a-disclosed-value rather than fully hiding the value: fully hiding it
   would require the same class of "prove a numeric aggregate rule without revealing the inputs"
   circuit, generalized to every jurisdiction/prospectus rule in `JurisdictionRule`/
   `ProspectusExemption` — out of scope for this plan.
3. **VELA-run SRS ceremony.** Phase B loads an existing, widely-audited public universal SRS
   transcript rather than generating VELA's own, directly avoiding the trusted-setup-compromise
   risk already flagged in VELA's own risk register.
