package gonetwork

import (
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test/unsafekzg"
	"golang.org/x/crypto/sha3"

	"gonetwork/zk"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStubZKVerifier_FailClosedByDefault(t *testing.T) {
	v := NewStubZKVerifier()
	ok, err := v.VerifyProof(ZKClaimProof{ProofSystem: "stub", ClaimTopic: ClaimTopicKYC}, ClaimTopicKYC)
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestStubZKVerifier_AllowedTopicPasses(t *testing.T) {
	v := NewStubZKVerifier()
	v.AllowedTopics[ClaimTopicSuitability] = true

	ok, err := v.VerifyProof(ZKClaimProof{ProofSystem: "stub", ClaimTopic: ClaimTopicSuitability}, ClaimTopicSuitability)
	require.NoError(t, err)
	assert.True(t, ok)
}

// seedZKCommitmentClaim creates a signed, valid on-chain Claim for walletKey
// binding topic to commitmentHash (mirroring NewClaimWithCommitment's
// output shape), so hasVerifiedProofForTopic's wallet-binding check finds a
// match. Signature is a non-empty placeholder — IsValid() only checks
// presence/expiry, not cryptographic validity (see synthesizedClaimSignature).
func seedZKCommitmentClaim(bc *Blockchain, walletKey string, topic ClaimTopic, commitmentHash string) {
	bc.Claims[walletKey] = append(bc.Claims[walletKey], &Claim{
		Topic:          topic,
		Subject:        walletKey,
		CommitmentHash: commitmentHash,
		IssuedAt:       time.Now().Unix(),
		ExpiresAt:      time.Now().Unix() + 86400,
		Signature:      []byte("test-signature"),
	})
}

func TestEvaluateComplianceRequirements_ZKHook_NoVerifierConfigured(t *testing.T) {
	bc := newClaimsTestBlockchain(t)
	err := EvaluateComplianceRequirements(
		bc,
		"wallet-zk-no-verifier",
		[]ClaimTopic{ClaimTopicSuitability},
		ZKClaimProof{ProofSystem: "stub", ClaimTopic: ClaimTopicSuitability},
	)
	assert.Error(t, err, "proofs must be ignored when no verifier is configured")
}

func TestEvaluateComplianceRequirements_ZKHook_VerifierAllowsTopic(t *testing.T) {
	bc := newClaimsTestBlockchain(t)
	verifier := NewStubZKVerifier()
	verifier.AllowedTopics[ClaimTopicSuitability] = true
	bc.ZKVerifier = verifier

	walletKey := "wallet-zk-allowed"
	seedZKCommitmentClaim(bc, walletKey, ClaimTopicSuitability, "commitment-abc")

	err := EvaluateComplianceRequirements(
		bc,
		walletKey,
		[]ClaimTopic{ClaimTopicSuitability},
		ZKClaimProof{ProofSystem: "stub", ClaimTopic: ClaimTopicSuitability, CommitmentHash: "commitment-abc"},
	)
	assert.NoError(t, err)
}

// TestEvaluateComplianceRequirements_ZKProof_RejectsProofNotBoundToWallet is a
// regression test for the wallet-binding gap identified during the Phase B
// final review: a verifier that structurally accepts a proof must still be
// rejected by EvaluateComplianceRequirements when the proof's CommitmentHash
// does not match any on-chain Claim.CommitmentHash issued to this specific
// wallet — otherwise any wallet could reuse any valid proof for the topic.
func TestEvaluateComplianceRequirements_ZKProof_RejectsProofNotBoundToWallet(t *testing.T) {
	bc := newClaimsTestBlockchain(t)
	verifier := NewStubZKVerifier()
	verifier.AllowedTopics[ClaimTopicSuitability] = true
	bc.ZKVerifier = verifier

	// No on-chain claim seeded for this wallet/topic/commitment at all.
	err := EvaluateComplianceRequirements(
		bc,
		"wallet-zk-unbound",
		[]ClaimTopic{ClaimTopicSuitability},
		ZKClaimProof{ProofSystem: "stub", ClaimTopic: ClaimTopicSuitability, CommitmentHash: "commitment-not-on-chain"},
	)
	assert.Error(t, err, "a structurally-valid proof must still be rejected when its commitment isn't bound to this wallet on-chain")
}

func TestEvaluateComplianceRequirements_ZKHook_FailClosedWhenVerifierRejects(t *testing.T) {
	bc := newClaimsTestBlockchain(t)
	bc.ZKVerifier = NewStubZKVerifier() // no allowed topics

	walletKey := "wallet-zk-rejected"
	seedZKCommitmentClaim(bc, walletKey, ClaimTopicSuitability, "commitment-abc")

	err := EvaluateComplianceRequirements(
		bc,
		walletKey,
		[]ClaimTopic{ClaimTopicSuitability},
		ZKClaimProof{ProofSystem: "stub", ClaimTopic: ClaimTopicSuitability, CommitmentHash: "commitment-abc"},
	)
	assert.Error(t, err)
}

type erroringZKVerifier struct{}

func (erroringZKVerifier) VerifyProof(ZKClaimProof, ClaimTopic) (bool, error) {
	return false, errors.New("verifier backend unavailable")
}

func TestEvaluateComplianceRequirements_ZKHook_FailClosedOnVerifierError(t *testing.T) {
	bc := newClaimsTestBlockchain(t)
	bc.ZKVerifier = erroringZKVerifier{}

	walletKey := "wallet-zk-error"
	seedZKCommitmentClaim(bc, walletKey, ClaimTopicSuitability, "commitment-abc")

	err := EvaluateComplianceRequirements(
		bc,
		walletKey,
		[]ClaimTopic{ClaimTopicSuitability},
		ZKClaimProof{ProofSystem: "stub", ClaimTopic: ClaimTopicSuitability, CommitmentHash: "commitment-abc"},
	)
	assert.Error(t, err)
}

// ---------------------------------------------------------------------------
// PlonkClaimVerifier
// ---------------------------------------------------------------------------

// buildAccreditedInvestorProof compiles AccreditedInvestorCircuit, runs a
// real (ephemeral, test-only) PLONK setup + prove, and returns a ready-to-
// verify ZKClaimProof plus the corresponding verifying key. classCommitment
// is derived internally from investorClass/salt via the same MiMC
// construction the circuit checks, so the witness is self-consistent.
func buildAccreditedInvestorProof(t *testing.T, investorClass, salt int64) (ZKClaimProof, zk.VerifyingKey) {
	t.Helper()
	classCommitment := zk.CommitmentHash(big.NewInt(investorClass), big.NewInt(salt))

	circuit := &zk.AccreditedInvestorCircuit{}
	ccs, err := zk.Compile(circuit)
	require.NoError(t, err)

	srs, srsLagrange, err := unsafekzg.NewSRS(ccs)
	require.NoError(t, err)

	pk, vk, err := zk.Setup(ccs, srs, srsLagrange)
	require.NoError(t, err)

	assignment := &zk.AccreditedInvestorCircuit{
		ClassCommitment: classCommitment,
		InvestorClass:   investorClass,
		Salt:            salt,
	}
	fullWitness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	require.NoError(t, err)
	publicWitness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField(), frontend.PublicOnly())
	require.NoError(t, err)

	proofBytes, err := zk.Prove(ccs, pk, fullWitness)
	require.NoError(t, err)

	publicBytes, err := publicWitness.MarshalBinary()
	require.NoError(t, err)

	proof := ZKClaimProof{
		ProofSystem:    "plonk",
		ClaimTopic:     ClaimTopicAccredited,
		PublicInputs:   publicBytes,
		ProofBytes:     proofBytes,
		CommitmentHash: hex.EncodeToString(classCommitment.Bytes()),
	}
	return proof, vk
}

func TestPlonkClaimVerifier_ValidProof_Passes(t *testing.T) {
	proof, vk := buildAccreditedInvestorProof(t, zk.InvestorClassCodeAccredited, 424242)
	verifier := &PlonkClaimVerifier{VerifyingKeys: map[ClaimTopic]zk.VerifyingKey{ClaimTopicAccredited: vk}}

	ok, err := verifier.VerifyProof(proof, ClaimTopicAccredited)
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestPlonkClaimVerifier_TamperedPublicInput_FailsClosed(t *testing.T) {
	proof, vk := buildAccreditedInvestorProof(t, zk.InvestorClassCodeAccredited, 424242)
	verifier := &PlonkClaimVerifier{VerifyingKeys: map[ClaimTopic]zk.VerifyingKey{ClaimTopicAccredited: vk}}

	// Tamper with a byte deep in the serialized field-element payload
	// (leaving the nbPublic/nbSecret header intact) without updating
	// CommitmentHash — this changes the extracted public commitment value,
	// so the binding check must reject it before ever reaching plonk.Verify.
	tampered := proof
	tamperedInputs := append([]byte(nil), proof.PublicInputs...)
	last := len(tamperedInputs) - 1
	tamperedInputs[last] ^= 0xFF
	tampered.PublicInputs = tamperedInputs

	ok, err := verifier.VerifyProof(tampered, ClaimTopicAccredited)
	require.Error(t, err)
	assert.False(t, ok)
}

func TestPlonkClaimVerifier_WrongTopic_FailsClosed(t *testing.T) {
	proof, vk := buildAccreditedInvestorProof(t, zk.InvestorClassCodeAccredited, 424242)
	verifier := &PlonkClaimVerifier{VerifyingKeys: map[ClaimTopic]zk.VerifyingKey{
		ClaimTopicAccredited: vk,
		ClaimTopicKYC:        vk,
	}}

	ok, err := verifier.VerifyProof(proof, ClaimTopicKYC)
	require.Error(t, err)
	assert.False(t, ok)
}

func TestPlonkClaimVerifier_MissingVerifyingKey_FailsClosed(t *testing.T) {
	proof, _ := buildAccreditedInvestorProof(t, zk.InvestorClassCodeAccredited, 424242)
	verifier := &PlonkClaimVerifier{VerifyingKeys: map[ClaimTopic]zk.VerifyingKey{}}

	ok, err := verifier.VerifyProof(proof, ClaimTopicAccredited)
	require.Error(t, err)
	assert.False(t, ok)
}

func TestPlonkClaimVerifier_NilVerifier_FailsClosed(t *testing.T) {
	var verifier *PlonkClaimVerifier
	ok, err := verifier.VerifyProof(ZKClaimProof{ClaimTopic: ClaimTopicAccredited}, ClaimTopicAccredited)
	require.Error(t, err)
	assert.False(t, ok)
}

// TestZKEligibilityCommitment_EndToEnd_KYC exercises the full real ZK-KYC
// pipeline for a fully-hidden binary topic (Phase B4/B5/B2/B3 wired
// together): a registry issues a commitment for a wallet's raw KYC
// attribute (IssueZKEligibilityCommitment), the commitment is stored
// on-chain via NewClaimWithCommitment, the wallet holder proves knowledge of
// the (attribute, salt) preimage via a real EligibilityCommitmentCircuit
// PLONK proof, and EvaluateComplianceRequirements accepts it — including the
// wallet-binding check added during the Phase B final review.
func TestZKEligibilityCommitment_EndToEnd_KYC(t *testing.T) {
	bc := newClaimsTestBlockchain(t)
	reg, err := NewMockIdentityRegistry()
	require.NoError(t, err)
	walletKey := "wallet-real-zk-kyc"

	// 1. Registry issues a commitment after an (out-of-band) successful KYC
	// check, returning the raw attribute/salt to the wallet holder only.
	commitmentHash, salt, err := reg.IssueZKEligibilityCommitment(walletKey, ClaimTopicKYC, "verified")
	require.NoError(t, err)

	issuerKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	claim, err := NewClaimWithCommitment(ClaimTopicKYC, walletKey, commitmentHash, 30, issuerKey)
	require.NoError(t, err)
	bc.Claims[walletKey] = []*Claim{claim}

	// 2. Wallet holder builds a real PLONK proof of knowledge of the
	// (attribute, salt) preimage of commitmentHash, using the same encoding
	// computeZKEligibilityCommitment used (SHA3-256(rawAttribute) as a field
	// element, salt as a field element).
	attrDigest := sha3.Sum256([]byte("verified"))
	attributeInt := new(big.Int).SetBytes(attrDigest[:])
	saltInt := new(big.Int).SetBytes(salt)

	circuit := &zk.EligibilityCommitmentCircuit{}
	ccs, err := zk.Compile(circuit)
	require.NoError(t, err)
	srs, srsLagrange, err := unsafekzg.NewSRS(ccs)
	require.NoError(t, err)
	pk, vk, err := zk.Setup(ccs, srs, srsLagrange)
	require.NoError(t, err)

	assignment := &zk.EligibilityCommitmentCircuit{
		Commitment: zk.CommitmentHash(attributeInt, saltInt),
		Attribute:  attributeInt,
		Salt:       saltInt,
	}
	fullWitness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	require.NoError(t, err)
	publicWitness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField(), frontend.PublicOnly())
	require.NoError(t, err)
	proofBytes, err := zk.Prove(ccs, pk, fullWitness)
	require.NoError(t, err)
	publicBytes, err := publicWitness.MarshalBinary()
	require.NoError(t, err)

	proof := ZKClaimProof{
		ProofSystem:    "plonk",
		ClaimTopic:     ClaimTopicKYC,
		PublicInputs:   publicBytes,
		ProofBytes:     proofBytes,
		CommitmentHash: commitmentHash,
	}

	bc.ZKVerifier = &PlonkClaimVerifier{VerifyingKeys: map[ClaimTopic]zk.VerifyingKey{ClaimTopicKYC: vk}}

	// 3. The wallet presents the proof; compliance evaluation must accept it.
	err = EvaluateComplianceRequirements(bc, walletKey, []ClaimTopic{ClaimTopicKYC}, proof)
	assert.NoError(t, err)

	// A different wallet presenting the exact same proof must be rejected —
	// the commitment was never bound to them on-chain.
	err = EvaluateComplianceRequirements(bc, "wallet-someone-else", []ClaimTopic{ClaimTopicKYC}, proof)
	assert.Error(t, err, "a proof bound to one wallet's on-chain commitment must not satisfy a different wallet's compliance check")
}

// ---------------------------------------------------------------------------
// IssueClaimWithZKProvenance
// ---------------------------------------------------------------------------

func TestIssueClaimWithZKProvenance_StoresDisclosedValuePlusProof(t *testing.T) {
	issuerKey, err := GeneratePrivateKey()
	require.NoError(t, err)

	proof := ZKClaimProof{
		ProofSystem:  "plonk",
		ClaimTopic:   ClaimTopicJurisdictionResident,
		PublicInputs: []byte("merkle-root"),
		ProofBytes:   []byte("proof-bytes"),
	}

	claim, err := IssueClaimWithZKProvenance("wallet-1", ClaimTopicJurisdictionResident, "DE", proof, 30, issuerKey)
	require.NoError(t, err)

	// Data remains the disclosed plaintext value, exactly as NewClaim would
	// store it — the ZK proof only attests to its provenance.
	assert.Equal(t, "DE", claim.Data)
	require.NotNil(t, claim.ProvenanceProof)
	assert.Equal(t, "plonk", claim.ProvenanceProof.ProofSystem)
	assert.Equal(t, ClaimTopicJurisdictionResident, claim.ProvenanceProof.ClaimTopic)
	assert.True(t, claim.VerifySignature(issuerKey.Public()), "signature must cover ProvenanceProof (no tamper detected on the as-issued claim)")
	assert.True(t, claim.IsValid())
}

func TestIssueClaimWithZKProvenance_RejectsUnsupportedTopic(t *testing.T) {
	issuerKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	proof := ZKClaimProof{ProofSystem: "plonk", ClaimTopic: ClaimTopicKYC}
	_, err = IssueClaimWithZKProvenance("wallet-1", ClaimTopicKYC, "verified", proof, 30, issuerKey)
	assert.Error(t, err, "only jurisdiction_resident/accredited topics are supported")
}

func TestIssueClaimWithZKProvenance_RejectsMismatchedProofTopic(t *testing.T) {
	issuerKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	proof := ZKClaimProof{ProofSystem: "plonk", ClaimTopic: ClaimTopicAccredited}
	_, err = IssueClaimWithZKProvenance("wallet-1", ClaimTopicJurisdictionResident, "DE", proof, 30, issuerKey)
	assert.Error(t, err, "proof topic must match the claim topic being issued")
}
