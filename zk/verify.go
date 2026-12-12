package zk

import (
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/backend/witness"
)

// Verify deserializes proofBytes (as produced by Prove) and checks it against
// vk and the public witness. Returns (false, err) for both a structurally
// invalid proof and a well-formed-but-rejected proof — callers that need to
// fail closed on any non-nil error (see PlonkClaimVerifier) can treat both
// cases identically.
func Verify(vk plonk.VerifyingKey, proofBytes []byte, publicWitness witness.Witness) (bool, error) {
	proof, err := deserializeProof(proofBytes)
	if err != nil {
		return false, err
	}
	if err := plonk.Verify(proof, vk, publicWitness); err != nil {
		return false, err
	}
	return true, nil
}
