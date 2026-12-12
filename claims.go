package gonetwork

// ---------------------------------------------------------------------------
// Phase 2 — Claim-Topic / Trusted-Issuer Registry (ERC-3643/ONCHAINID-style)
//
// This generalises the flat, single-issuer CredentialAttestation model
// (identity.go) into independently issued, expired, and revoked per-topic
// Claims, each signed by whichever issuer TrustedIssuersRegistry authorises
// for that specific topic — mirroring ERC-3643's ITrustedIssuersRegistry +
// IClaimTopicsRegistry pattern, collapsed into one registry since a fixed
// ClaimTopic enum makes a separate topics registry unnecessary for now.
//
// This layer is purely additive: SynthesizeClaimsFromAttestation lets every
// wallet with a legacy CredentialAttestation satisfy claim-topic checks via
// EvaluateComplianceRequirements without being re-onboarded, and none of the
// existing identity/compliance code paths are modified by this file.
// ---------------------------------------------------------------------------

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"golang.org/x/crypto/sha3"
)

// ---------------------------------------------------------------------------
// ClaimTopic
// ---------------------------------------------------------------------------

// ClaimTopic identifies the kind of eligibility fact a Claim attests to.
// Kept as a fixed enum (+ a custom escape hatch) rather than a fully dynamic
// on-chain topic registry, to avoid unnecessary complexity at this stage.
type ClaimTopic string

const (
	ClaimTopicKYC                  ClaimTopic = "kyc"
	ClaimTopicAMLClear             ClaimTopic = "aml_clear"
	ClaimTopicAccredited           ClaimTopic = "accredited"
	ClaimTopicJurisdictionResident ClaimTopic = "jurisdiction_resident"
	ClaimTopicPEPClear             ClaimTopic = "pep_clear"
	ClaimTopicSuitability          ClaimTopic = "suitability"
	ClaimTopicInstitutionalRole    ClaimTopic = "institutional_role"
	// ClaimTopicCustom is an escape hatch for topics not yet in the fixed enum
	// above; use Claim.CustomTopic to name the specific topic when this
	// constant is used.
	ClaimTopicCustom ClaimTopic = "custom"
)

// ---------------------------------------------------------------------------
// Claim
// ---------------------------------------------------------------------------

// Claim is a single, independently issued and independently revocable
// eligibility attestation about a wallet, scoped to one ClaimTopic. A wallet
// may hold multiple claims across different topics, each signed by whichever
// issuer is trusted for that topic (see TrustedIssuersRegistry) — unlike
// CredentialAttestation, which bundles KYC status, investor class, and
// jurisdiction into a single all-or-nothing record signed by exactly one
// registry.
type Claim struct {
	Topic ClaimTopic `json:"topic"`
	// CustomTopic is set only when Topic == ClaimTopicCustom.
	CustomTopic string `json:"custom_topic,omitempty"`
	// Subject is the base64-encoded Ed25519 public key of the wallet the
	// claim is about.
	Subject string `json:"subject"`
	// Issuer is the base64-encoded Ed25519 public key of the issuing
	// authority. For claims synthesized from a legacy CredentialAttestation
	// (see SynthesizeClaimsFromAttestation) this is the sentinel string
	// "legacy:credential_attestation" rather than a real key.
	Issuer string `json:"issuer"`
	// Data carries topic-specific payload as a plain string, e.g. the
	// jurisdiction code for ClaimTopicJurisdictionResident, or the investor
	// class for ClaimTopicAccredited.
	Data string `json:"data,omitempty"`
	// ProvenanceProof optionally attaches a ZK proof that Data was derived from
	// a genuine, unexpired KYC check without disclosing the underlying
	// passport/proof-of-address document. Data itself remains a disclosed
	// plaintext value — only the document-verification provenance is hidden.
	// See IssueClaimWithZKProvenance and PRIVACY_LAYER_IMPLEMENTATION_PLAN.md
	// Phase B0.
	ProvenanceProof *ZKClaimProof `json:"provenance_proof,omitempty"`
	// CommitmentHash, when set, means this claim was ZK-onboarded via
	// NewClaimWithCommitment: Data is deliberately left empty and only a
	// MiMC eligibility commitment (see IdentityRegistry.IssueZKEligibilityCommitment)
	// is stored on-chain. The wallet holder alone knows the raw attribute and
	// salt satisfying this commitment and can later present a ZKClaimProof
	// proving that knowledge without ever disclosing the raw attribute
	// on-chain (Phase B5).
	CommitmentHash string `json:"commitment_hash,omitempty"`
	IssuedAt       int64  `json:"issued_at"`
	ExpiresAt      int64  `json:"expires_at"`
	// Signature is the Ed25519 signature by Issuer over the claim's JSON
	// representation with Signature set to nil.
	Signature []byte `json:"signature"`
}

// NewClaim creates and signs a new Claim. issuerKey signs the claim; any
// mutation of the claim after issuance is detectable via VerifySignature.
func NewClaim(
	topic ClaimTopic,
	customTopic string,
	subject string,
	data string,
	validForDays int,
	issuerKey *PrivateKey,
) (*Claim, error) {
	if subject == "" {
		return nil, fmt.Errorf("claim subject must not be empty")
	}
	if issuerKey == nil {
		return nil, fmt.Errorf("issuer key must not be nil")
	}
	if validForDays <= 0 {
		return nil, fmt.Errorf("validForDays must be greater than zero")
	}
	if topic == ClaimTopicCustom && customTopic == "" {
		return nil, fmt.Errorf("custom_topic must be set when topic is %q", ClaimTopicCustom)
	}

	now := time.Now().Unix()
	c := &Claim{
		Topic:       topic,
		CustomTopic: customTopic,
		Subject:     subject,
		Issuer:      base64.StdEncoding.EncodeToString(issuerKey.Public().Bytes()),
		Data:        data,
		IssuedAt:    now,
		ExpiresAt:   now + int64(validForDays)*86400,
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal claim for signing: %w", err)
	}
	hash := sha3.Sum256(payload)
	c.Signature = issuerKey.Sign(hash[:]).Bytes()
	return c, nil
}

// IssueClaimWithZKProvenance issues a Claim for topic whose Data remains the
// disclosed value (jurisdiction code / investor class) exactly as with
// NewClaim, but additionally attaches proof as evidence that disclosedValue
// was derived from a genuine, unexpired KYC check without the platform ever
// seeing/storing the underlying passport/proof-of-address document.
//
// Restricted to ClaimTopicJurisdictionResident / ClaimTopicAccredited — the
// two topics whose disclosed value must remain visible to
// CheckProspectusLimits/ApplyJurisdictionRule/UpdateRetailCounts/
// CountJurisdictionRetailHolders (see PRIVACY_LAYER_IMPLEMENTATION_PLAN.md
// Phase B0). Fully-hidden binary topics (KYC/AML/PEP-clear) use
// IssueZKEligibilityCommitment (B4) instead.
//
// KNOWN GAP: proof is stored as-is but is NOT cryptographically re-verified
// anywhere at read time (no circuit implementing "prove provenance of a
// disclosed value" exists yet in the zk package — see zk/circuits.go's
// package doc comment). Trust for the resulting claim currently rests
// entirely on the issuer's Ed25519 signature (via Claim.Signature /
// VerifySignature), identical to a legacy claim; proof is retained for
// audit/dispute-resolution purposes only until that circuit is built.
func IssueClaimWithZKProvenance(
	walletKey string,
	topic ClaimTopic,
	disclosedValue string,
	proof ZKClaimProof,
	validForDays int,
	issuerKey *PrivateKey,
) (*Claim, error) {
	if walletKey == "" {
		return nil, fmt.Errorf("claim subject must not be empty")
	}
	if issuerKey == nil {
		return nil, fmt.Errorf("issuer key must not be nil")
	}
	if validForDays <= 0 {
		return nil, fmt.Errorf("validForDays must be greater than zero")
	}
	if topic != ClaimTopicJurisdictionResident && topic != ClaimTopicAccredited {
		return nil, fmt.Errorf("IssueClaimWithZKProvenance only supports %q or %q topics, got %q",
			ClaimTopicJurisdictionResident, ClaimTopicAccredited, topic)
	}
	if proof.ClaimTopic != topic {
		return nil, fmt.Errorf("proof topic %q does not match claim topic %q", proof.ClaimTopic, topic)
	}

	now := time.Now().Unix()
	proofCopy := proof
	c := &Claim{
		Topic:           topic,
		Subject:         walletKey,
		Issuer:          base64.StdEncoding.EncodeToString(issuerKey.Public().Bytes()),
		Data:            disclosedValue,
		ProvenanceProof: &proofCopy,
		IssuedAt:        now,
		ExpiresAt:       now + int64(validForDays)*86400,
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal claim for signing: %w", err)
	}
	hash := sha3.Sum256(payload)
	c.Signature = issuerKey.Sign(hash[:]).Bytes()
	return c, nil
}

// NewClaimWithCommitment creates and signs a new Claim identical to NewClaim
// except that Data is left empty and CommitmentHash is set instead — the
// wallet holder alone knows the raw attribute + salt satisfying
// commitmentHash (see IdentityRegistry.IssueZKEligibilityCommitment) and can
// later present a ZKClaimProof proving that knowledge without ever
// disclosing the raw attribute on-chain. Intended for the fully-hidden,
// binary topics (KYC/AML/PEP-clear) — see IssueClaimWithZKProvenance for the
// jurisdiction/accredited topics, which must keep a disclosed Data value.
func NewClaimWithCommitment(
	topic ClaimTopic,
	subject string,
	commitmentHash string,
	validForDays int,
	issuerKey *PrivateKey,
) (*Claim, error) {
	if subject == "" {
		return nil, fmt.Errorf("claim subject must not be empty")
	}
	if issuerKey == nil {
		return nil, fmt.Errorf("issuer key must not be nil")
	}
	if validForDays <= 0 {
		return nil, fmt.Errorf("validForDays must be greater than zero")
	}
	if commitmentHash == "" {
		return nil, fmt.Errorf("commitment hash must not be empty")
	}

	now := time.Now().Unix()
	c := &Claim{
		Topic:          topic,
		Subject:        subject,
		Issuer:         base64.StdEncoding.EncodeToString(issuerKey.Public().Bytes()),
		CommitmentHash: commitmentHash,
		IssuedAt:       now,
		ExpiresAt:      now + int64(validForDays)*86400,
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal claim for signing: %w", err)
	}
	hash := sha3.Sum256(payload)
	c.Signature = issuerKey.Sign(hash[:]).Bytes()
	return c, nil
}

// VerifySignature checks issuerPubKey's Ed25519 signature on the claim.
// Returns false if the claim has been tampered with since it was signed.
func (c *Claim) VerifySignature(issuerPubKey *PublicKey) bool {
	claimCopy := *c
	claimCopy.Signature = nil
	payload, err := json.Marshal(claimCopy)
	if err != nil {
		return false
	}
	hash := sha3.Sum256(payload)
	sig := &Signature{value: c.Signature}
	return sig.Verify(issuerPubKey, hash[:])
}

// IsExpired returns true if the claim has passed its expiry timestamp.
func (c *Claim) IsExpired() bool {
	return time.Now().Unix() > c.ExpiresAt
}

// IsValid returns true if the claim carries a signature and has not expired.
// Note this checks presence of a signature only — cryptographic validity
// against a specific issuer key is checked separately via VerifySignature
// (real claims) or is not applicable (synthesized claims; see
// SynthesizeClaimsFromAttestation).
func (c *Claim) IsValid() bool {
	return len(c.Signature) > 0 && !c.IsExpired()
}

// ---------------------------------------------------------------------------
// TrustedIssuersRegistry
// ---------------------------------------------------------------------------

// TrustedIssuersRegistry maps each ClaimTopic to the set of issuer public
// keys (base64-encoded) authorised to issue claims for that topic. Mirrors
// ERC-3643's ITrustedIssuersRegistry + IClaimTopicsRegistry pattern.
type TrustedIssuersRegistry struct {
	// Issuers maps topic -> set of trusted issuer public keys (base64).
	Issuers map[ClaimTopic]map[string]bool `json:"issuers"`
}

// NewTrustedIssuersRegistry returns an empty registry (no issuer trusted for
// any topic). Trust must be granted explicitly via AddIssuer.
func NewTrustedIssuersRegistry() *TrustedIssuersRegistry {
	return &TrustedIssuersRegistry{Issuers: make(map[ClaimTopic]map[string]bool)}
}

// IsTrusted returns true if issuerKey is authorised to issue claims for topic.
func (r *TrustedIssuersRegistry) IsTrusted(topic ClaimTopic, issuerKey string) bool {
	if r == nil || r.Issuers == nil {
		return false
	}
	set, ok := r.Issuers[topic]
	if !ok {
		return false
	}
	return set[issuerKey]
}

// AddIssuer authorises issuerKey to issue claims for topic. Idempotent.
func (r *TrustedIssuersRegistry) AddIssuer(topic ClaimTopic, issuerKey string) {
	if r.Issuers == nil {
		r.Issuers = make(map[ClaimTopic]map[string]bool)
	}
	if r.Issuers[topic] == nil {
		r.Issuers[topic] = make(map[string]bool)
	}
	r.Issuers[topic][issuerKey] = true
}

// RemoveIssuer revokes issuerKey's authorisation to issue claims for topic.
func (r *TrustedIssuersRegistry) RemoveIssuer(topic ClaimTopic, issuerKey string) {
	if r.Issuers == nil || r.Issuers[topic] == nil {
		return
	}
	delete(r.Issuers[topic], issuerKey)
}

// ---------------------------------------------------------------------------
// On-chain transactions
// ---------------------------------------------------------------------------

// ClaimTransaction is broadcast/committed when an issuer issues a Claim to a
// wallet. Included in a block via SealClaimBlock, mirroring how
// CredentialTransaction commits a CredentialAttestation.
type ClaimTransaction struct {
	Claim Claim `json:"claim"`
}

// ClaimIssuerAction distinguishes an add vs. remove operation in a
// ClaimIssuerTransaction.
type ClaimIssuerAction string

const (
	ClaimIssuerActionAdd    ClaimIssuerAction = "add"
	ClaimIssuerActionRemove ClaimIssuerAction = "remove"
)

// ClaimIssuerTransaction records a governance action authorising or revoking
// an issuer's trust for a specific ClaimTopic. Committed on-chain (via
// SealClaimBlock) so trusted-issuer changes are auditable.
//
// At this stage (single-operator governance — see VELA roadmap Section 6.4)
// the transaction must be signed by the node's own OperatorKeyProvider, the
// same key that already signs every sealed block. This avoids inventing a
// new admin-key concept and matches the "centrally-operated, licensed
// regulated entity" posture appropriate before a genuine multi-institution
// governance body exists.
type ClaimIssuerTransaction struct {
	Topic          ClaimTopic        `json:"topic"`
	IssuerKey      string            `json:"issuer_key"` // base64 Ed25519 public key being added/removed
	Action         ClaimIssuerAction `json:"action"`
	RecordedAt     int64             `json:"recorded_at"`
	AdminSignature []byte            `json:"admin_signature"`
}

// SigningHash returns the deterministic pre-signature hash that
// AdminSignature covers (all fields except AdminSignature itself).
func (t *ClaimIssuerTransaction) SigningHash() []byte {
	cp := *t
	cp.AdminSignature = nil
	data, _ := json.Marshal(cp)
	hash := sha3.Sum256(data)
	return hash[:]
}

// ---------------------------------------------------------------------------
// Backward-compatible adapter
// ---------------------------------------------------------------------------

// legacyClaimIssuer is the sentinel Issuer value on claims synthesized from a
// legacy CredentialAttestation, so callers can distinguish real, independently
// verifiable claims from ones derived for backward compatibility.
const legacyClaimIssuer = "legacy:credential_attestation"

// synthesizedClaimSignature is a non-empty placeholder so IsValid()'s
// signature-presence check passes for synthesized claims. Synthesized claims
// are not independently signed — their validity rests entirely on the
// legacy CredentialAttestation.IsValid() check performed before synthesis.
var synthesizedClaimSignature = []byte("synthesized")

// SynthesizeClaimsFromAttestation derives the set of topic claims implied by
// a legacy CredentialAttestation, without requiring the wallet to have any
// real on-chain Claim. This lets EvaluateComplianceRequirements treat every
// existing credential holder as already satisfying the equivalent claim
// topics, so introducing the Phase 2 claims model does not break eligibility
// for any wallet onboarded before this feature existed. Returns nil if att is
// nil or not currently valid.
func SynthesizeClaimsFromAttestation(att *CredentialAttestation) []*Claim {
	if att == nil || !att.IsValid() {
		return nil
	}
	base := Claim{
		Subject:   att.WalletPublicKey,
		Issuer:    legacyClaimIssuer,
		ExpiresAt: att.ExpiresAt,
		Signature: synthesizedClaimSignature,
	}

	kyc := base
	kyc.Topic = ClaimTopicKYC
	claims := []*Claim{&kyc}

	jur := base
	jur.Topic = ClaimTopicJurisdictionResident
	jur.Data = att.Jurisdiction
	claims = append(claims, &jur)

	if att.IsAccredited() {
		acc := base
		acc.Topic = ClaimTopicAccredited
		acc.Data = string(att.InvestorClass)
		claims = append(claims, &acc)
	}

	return claims
}

// ---------------------------------------------------------------------------
// Unified compliance entry point
// ---------------------------------------------------------------------------

// EffectiveClaims returns the union of real on-chain claims for walletKey
// (bc.Claims) and claims synthesized from the legacy CredentialAttestation
// (bc.Credentials) for topics not already covered by a real claim. Real
// claims take precedence over synthesized ones for the same topic.
func EffectiveClaims(bc *Blockchain, walletKey string) []*Claim {
	if bc == nil {
		return nil
	}
	var out []*Claim
	covered := make(map[ClaimTopic]bool)
	for _, c := range bc.Claims[walletKey] {
		if c.IsValid() {
			out = append(out, c)
			covered[c.Topic] = true
		}
	}
	if att, ok := bc.Credentials[walletKey]; ok && att != nil {
		for _, c := range SynthesizeClaimsFromAttestation(att) {
			if !covered[c.Topic] {
				out = append(out, c)
			}
		}
	}
	return out
}

// EffectiveCredentialView resolves an InvestorClass+Jurisdiction pair for
// walletKey from the legacy CredentialAttestation if present, else
// synthesizes an equivalent view from EffectiveClaims (ClaimTopicAccredited /
// ClaimTopicJurisdictionResident) — so claims-only-onboarded wallets are
// correctly counted and correctly gated instead of being silently skipped
// (see PRIVACY_LAYER_IMPLEMENTATION_PLAN.md Phase B0). The legacy attestation
// always takes precedence when present. Returns nil if walletKey has neither
// a legacy attestation nor a jurisdiction/accredited claim.
func EffectiveCredentialView(bc *Blockchain, walletKey string) *CredentialAttestation {
	if bc == nil || walletKey == "" {
		return nil
	}
	if att, ok := bc.Credentials[walletKey]; ok && att != nil {
		return att
	}

	investorClass := InvestorClassRetail
	jurisdiction := ""
	var expiresAt int64
	haveJurisdictionOrClass := false

	for _, c := range EffectiveClaims(bc, walletKey) {
		if !c.IsValid() {
			continue
		}
		switch c.Topic {
		case ClaimTopicJurisdictionResident:
			jurisdiction = c.Data
			haveJurisdictionOrClass = true
		case ClaimTopicAccredited:
			investorClass = InvestorClass(c.Data)
			haveJurisdictionOrClass = true
		default:
			continue
		}
		if expiresAt == 0 || c.ExpiresAt < expiresAt {
			expiresAt = c.ExpiresAt
		}
	}

	if !haveJurisdictionOrClass {
		return nil
	}

	return &CredentialAttestation{
		WalletPublicKey: walletKey,
		InvestorClass:   investorClass,
		KYCStatus:       KYCStatusVerified,
		Jurisdiction:    jurisdiction,
		ExpiresAt:       expiresAt,
	}
}

// EffectiveCredentialsMap merges base (typically bc.Credentials, or a
// caller-supplied credentials map) with synthesized views — via
// EffectiveCredentialView — for every wallet holding a positive balance in
// bc.Holdings but missing an entry in base. Used at call sites that pass a
// full credentials map to CountJurisdictionRetailHolders/UpdateRetailCounts,
// both of which key exclusively off *CredentialAttestation and are
// deliberately left unmodified (see PRIVACY_LAYER_IMPLEMENTATION_PLAN.md
// Phase B0), so claims-only-onboarded retail holders are correctly counted
// instead of silently skipped.
func EffectiveCredentialsMap(bc *Blockchain, base map[string]*CredentialAttestation) map[string]*CredentialAttestation {
	if bc == nil {
		return base
	}
	merged := make(map[string]*CredentialAttestation, len(base))
	for k, v := range base {
		merged[k] = v
	}
	for _, h := range bc.Holdings {
		if h == nil || h.Balance <= 0 {
			continue
		}
		if _, ok := merged[h.HolderID]; ok {
			continue
		}
		if view := EffectiveCredentialView(bc, h.HolderID); view != nil {
			merged[h.HolderID] = view
		}
	}
	return merged
}

// hasValidClaimForTopic returns true if claims contains a valid claim (or
// custom claim matching customTopic, when topic == ClaimTopicCustom) for
// topic. Commitment-only claims (CommitmentHash set, Data empty — issued via
// NewClaimWithCommitment) are deliberately excluded here: the whole point of
// hiding the attribute behind a commitment is that mere possession of the
// signed claim record is NOT itself sufficient evidence of eligibility —
// unlike a Data-disclosing claim, whose issuer signature alone is the trust
// anchor. A commitment-only claim can only be redeemed by presenting a
// matching, cryptographically-verified ZKClaimProof (see
// hasVerifiedProofForTopic / claimCommitmentBelongsToWallet below); if it
// were also accepted here, that ZK proof requirement would be bypassable
// simply by omitting the proof and relying on claim presence alone.
func hasValidClaimForTopic(claims []*Claim, topic ClaimTopic, customTopic string) bool {
	for _, c := range claims {
		if !c.IsValid() || c.Topic != topic {
			continue
		}
		if c.CommitmentHash != "" && c.Data == "" {
			continue
		}
		if topic == ClaimTopicCustom && c.CustomTopic != customTopic {
			continue
		}
		return true
	}
	return false
}

// hasVerifiedProofForTopic returns true when proofs contains at least one
// proof for topic that (a) verifier cryptographically accepts, AND (b) whose
// CommitmentHash matches a real, valid, on-chain Claim.CommitmentHash issued
// to walletKey for topic (via NewClaimWithCommitment).
//
// Check (b) is essential: without it, any wallet presenting any
// structurally-valid PLONK proof for a topic — even one whose commitment was
// never issued to them — would satisfy the topic requirement, since PLONK
// verification alone only proves "the prover knows *some* (attribute, salt)
// preimage of *some* commitment," not that the commitment belongs to
// walletKey. Binding the proof to a specific on-chain commitment for this
// wallet closes that gap.
//
// verifier nil => false (fail closed).
func hasVerifiedProofForTopic(bc *Blockchain, walletKey string, verifier ZKClaimVerifier, topic ClaimTopic, proofs []ZKClaimProof) bool {
	if verifier == nil {
		return false
	}
	for _, p := range proofs {
		if p.ClaimTopic != topic {
			continue
		}
		if !claimCommitmentBelongsToWallet(bc, walletKey, topic, p.CommitmentHash) {
			continue
		}
		ok, err := verifier.VerifyProof(p, topic)
		if err != nil {
			continue
		}
		if ok {
			return true
		}
	}
	return false
}

// claimCommitmentBelongsToWallet returns true if bc.Claims[walletKey]
// contains a currently-valid Claim for topic whose CommitmentHash equals
// commitmentHash. Used by hasVerifiedProofForTopic to bind a ZK proof to a
// specific wallet's on-chain commitment rather than accepting any proof that
// merely verifies for the topic.
func claimCommitmentBelongsToWallet(bc *Blockchain, walletKey string, topic ClaimTopic, commitmentHash string) bool {
	if bc == nil || commitmentHash == "" {
		return false
	}
	for _, c := range bc.Claims[walletKey] {
		if c.Topic == topic && c.CommitmentHash == commitmentHash && c.IsValid() {
			return true
		}
	}
	return false
}

// EvaluateComplianceRequirements checks that walletKey satisfies every topic
// in requiredTopics, consulting EffectiveClaims (real claims first, falling
// back to claims synthesized from the legacy CredentialAttestation).
//
// When proofs is non-empty and bc.ZKVerifier is configured, the ZK-proof path
// (hasVerifiedProofForTopic) is checked before falling back to
// hasValidClaimForTopic for each topic (Phase B5) — this lets a caller who
// presents a ZK proof satisfy a topic requirement even if it also happens to
// hold a legacy/synthesized claim for the same topic, without needing to
// reconcile the two. Existing callers that never pass proofs are unaffected,
// since hasVerifiedProofForTopic already returns false when proofs is empty.
//
// This is the canonical, claim-topic-based compliance check introduced in
// Phase 2. It is additive: CheckTransferEligibility, ApplyJurisdictionRule,
// CheckSuitability, and CheckProspectusLimits remain the primary enforcement
// path for existing callers (their signatures take narrower parameters than
// bc and are unchanged); new integrations should prefer this function.
func EvaluateComplianceRequirements(bc *Blockchain, walletKey string, requiredTopics []ClaimTopic, proofs ...ZKClaimProof) error {
	claims := EffectiveClaims(bc, walletKey)
	for _, topic := range requiredTopics {
		if bc != nil && hasVerifiedProofForTopic(bc, walletKey, bc.ZKVerifier, topic, proofs) {
			continue
		}
		if hasValidClaimForTopic(claims, topic, "") {
			continue
		}
		return fmt.Errorf("wallet %s is missing a valid claim for required topic %q", walletKey, topic)
	}
	return nil
}
