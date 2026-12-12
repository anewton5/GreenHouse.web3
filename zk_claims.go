package gonetwork

// ---------------------------------------------------------------------------
// Phase 5 — ZK-KYC interface groundwork (hooks only)
//
// This file defines additive interfaces and placeholder data structures for
// future selective-disclosure claim proofs. No production ZK system is
// implemented here: StubZKVerifier is deliberately fail-closed by default and
// only returns true for explicitly allow-listed topics in tests.
//
// Phase B3 (PRIVACY_LAYER_IMPLEMENTATION_PLAN.md) adds PlonkClaimVerifier, a
// real gnark + PLONK verifier built on the gonetwork/zk package.
// StubZKVerifier remains the dev/test default; PlonkClaimVerifier is opt-in.
// ---------------------------------------------------------------------------

import (
	"encoding/hex"
	"fmt"

	"gonetwork/zk"
)

// ZKClaimProof is a placeholder envelope for zero-knowledge attestations about
// a claim topic. It is intentionally generic so future Groth16/PLONK back-ends
// can map their wire formats into one API surface.
type ZKClaimProof struct {
	ProofSystem string `json:"proof_system"` // e.g. "groth16", "plonk", "stub"
	ClaimTopic  ClaimTopic
	// CustomTopic is required when ClaimTopic == ClaimTopicCustom.
	CustomTopic string `json:"custom_topic,omitempty"`
	// PublicInputs are verifier-visible commitments/inputs (opaque bytes here).
	PublicInputs []byte `json:"public_inputs,omitempty"`
	// ProofBytes are the serialized proof payload (opaque bytes here).
	ProofBytes []byte `json:"proof_bytes,omitempty"`
	// CommitmentHash is an optional digest binding the proof to an external
	// commitment object (off-chain statement, merkle leaf, etc.).
	CommitmentHash string `json:"commitment_hash,omitempty"`
}

// ZKClaimVerifier verifies whether proof satisfies topic without revealing the
// underlying sensitive claim payload.
type ZKClaimVerifier interface {
	VerifyProof(proof ZKClaimProof, topic ClaimTopic) (bool, error)
}

// StubZKVerifier is a test/development verifier that fails closed by default.
// It only approves proofs for topics explicitly enabled via AllowedTopics.
type StubZKVerifier struct {
	AllowedTopics map[ClaimTopic]bool
}

// NewStubZKVerifier returns a fail-closed verifier (nothing allowed).
func NewStubZKVerifier() *StubZKVerifier {
	return &StubZKVerifier{AllowedTopics: make(map[ClaimTopic]bool)}
}

// VerifyProof implements ZKClaimVerifier. Returns true only when all of these
// hold:
//  1. proof.ClaimTopic matches topic
//  2. topic is explicitly allow-listed in AllowedTopics
//
// Otherwise it returns false with no error (fail closed).
func (v *StubZKVerifier) VerifyProof(proof ZKClaimProof, topic ClaimTopic) (bool, error) {
	if v == nil {
		return false, nil
	}
	if proof.ClaimTopic != topic {
		return false, nil
	}
	return v.AllowedTopics[topic], nil
}

// ---------------------------------------------------------------------------
// PlonkClaimVerifier — real gnark + PLONK verifier (Phase B3)
// ---------------------------------------------------------------------------

// PlonkClaimVerifier verifies ZKClaimProof values against real gnark PLONK
// verifying keys, one per supported ClaimTopic. SRS is retained for
// provenance/tooling parity with the setup pipeline; PLONK verification
// itself only requires the per-circuit VerifyingKey (the necessary SRS
// elements are baked into it during Setup).
type PlonkClaimVerifier struct {
	VerifyingKeys map[ClaimTopic]zk.VerifyingKey
	SRS           zk.SRS
}

// NewPlonkClaimVerifier loads the universal SRS from srsPath and a
// per-ClaimTopic PLONK verifying key from vkPaths, returning a ready-to-use
// PlonkClaimVerifier. Fails if any file cannot be loaded.
func NewPlonkClaimVerifier(srsPath string, vkPaths map[ClaimTopic]string) (*PlonkClaimVerifier, error) {
	srs, err := zk.LoadSRS(srsPath)
	if err != nil {
		return nil, fmt.Errorf("PlonkClaimVerifier: failed to load SRS: %w", err)
	}
	vks := make(map[ClaimTopic]zk.VerifyingKey, len(vkPaths))
	for topic, path := range vkPaths {
		vk, err := zk.LoadVerifyingKey(path)
		if err != nil {
			return nil, fmt.Errorf("PlonkClaimVerifier: failed to load verifying key for topic %q: %w", topic, err)
		}
		vks[topic] = vk
	}
	return &PlonkClaimVerifier{VerifyingKeys: vks, SRS: srs}, nil
}

// commitmentHashFromPublicWitness extracts the single public-input scalar
// from publicWitness (see zk.PublicCommitment) and hex-encodes it in the
// same format computeZKEligibilityCommitment uses for the on-chain
// Claim.CommitmentHash, so the two are directly comparable.
func commitmentHashFromPublicWitness(publicWitness zk.Witness) (string, error) {
	commitment, err := zk.PublicCommitment(publicWitness)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(commitment.Bytes()), nil
}

// VerifyProof implements ZKClaimVerifier. It fails closed (returns an error)
// when:
//  1. v is nil.
//  2. proof.ClaimTopic does not match the requested topic.
//  3. No verifying key is registered for topic.
//  4. proof.PublicInputs cannot be parsed into a witness, or does not encode
//     exactly one public variable.
//  5. proof.CommitmentHash does not equal the hex encoding of that public
//     variable (binding check — ties the proof to a specific on-chain
//     commitment rather than accepting any structurally-valid proof for the
//     topic; see hasVerifiedProofForTopic in claims.go for the companion
//     check that this CommitmentHash also belongs to the claiming wallet).
//  6. The underlying plonk.Verify call fails/errors.
func (v *PlonkClaimVerifier) VerifyProof(proof ZKClaimProof, topic ClaimTopic) (bool, error) {
	if v == nil {
		return false, fmt.Errorf("PlonkClaimVerifier: verifier is nil")
	}
	if proof.ClaimTopic != topic {
		return false, fmt.Errorf("PlonkClaimVerifier: proof topic %q does not match requested topic %q", proof.ClaimTopic, topic)
	}
	vk, ok := v.VerifyingKeys[topic]
	if !ok {
		return false, fmt.Errorf("PlonkClaimVerifier: no verifying key registered for topic %q", topic)
	}

	publicWitness, err := zk.DeserializePublicWitness(proof.PublicInputs)
	if err != nil {
		return false, fmt.Errorf("PlonkClaimVerifier: failed to parse public inputs: %w", err)
	}

	actualCommitment, err := commitmentHashFromPublicWitness(publicWitness)
	if err != nil {
		return false, fmt.Errorf("PlonkClaimVerifier: failed to extract public commitment: %w", err)
	}
	if proof.CommitmentHash == "" || proof.CommitmentHash != actualCommitment {
		return false, fmt.Errorf("PlonkClaimVerifier: commitment hash does not match the proof's public commitment (possible replay against a different claim)")
	}

	ok, err = zk.Verify(vk, proof.ProofBytes, publicWitness)
	if err != nil {
		return false, fmt.Errorf("PlonkClaimVerifier: verification failed: %w", err)
	}
	if !ok {
		return false, fmt.Errorf("PlonkClaimVerifier: proof rejected")
	}
	return true, nil
}
