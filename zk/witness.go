package zk

import (
	"fmt"
	"math/big"
	"os"

	"github.com/consensys/gnark-crypto/ecc"
	bn254fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/backend/witness"
)

// VerifyingKey is a type alias for gnark's plonk.VerifyingKey, re-exported so
// callers only need to import this package rather than gnark's backend/plonk
// package directly.
type VerifyingKey = plonk.VerifyingKey

// LoadVerifyingKey loads a BN254 PLONK verifying key from disk, as produced
// by Setup and serialized via its WriteTo method.
func LoadVerifyingKey(path string) (VerifyingKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("zk: failed to open verifying key file %q: %w", path, err)
	}
	defer f.Close()

	vk := plonk.NewVerifyingKey(ecc.BN254)
	if _, err := vk.ReadFrom(f); err != nil {
		return nil, fmt.Errorf("zk: failed to read verifying key from %q: %w", path, err)
	}
	return vk, nil
}

// Witness is a type alias for gnark's witness.Witness, re-exported so callers
// only need to import this package rather than gnark's backend/witness
// package directly.
type Witness = witness.Witness

// DeserializePublicWitness reconstructs a BN254 public witness.Witness from
// its serialized bytes (as produced by calling MarshalBinary on the
// public-only witness derived from frontend.NewWitness(..., PublicOnly())).
func DeserializePublicWitness(publicInputs []byte) (witness.Witness, error) {
	w, err := witness.New(ecc.BN254.ScalarField())
	if err != nil {
		return nil, fmt.Errorf("zk: failed to allocate witness: %w", err)
	}
	if err := w.UnmarshalBinary(publicInputs); err != nil {
		return nil, fmt.Errorf("zk: failed to parse public witness bytes: %w", err)
	}
	return w, nil
}

// PublicCommitment extracts the single public-input scalar from publicWitness
// as a big.Int. Intended for single-public-variable eligibility circuits
// (e.g. EligibilityCommitmentCircuit, AccreditedInvestorCircuit) whose one
// public variable IS the on-chain commitment/value being proven — callers can
// compare the result (hex-encoded via .Bytes()) directly against an
// on-chain-stored commitment hash computed the same way (see
// gonetwork.PlonkClaimVerifier.VerifyProof). Returns an error if the witness
// does not have exactly one public variable.
func PublicCommitment(publicWitness witness.Witness) (*big.Int, error) {
	vec, ok := publicWitness.Vector().(bn254fr.Vector)
	if !ok {
		return nil, fmt.Errorf("zk: unexpected public witness vector type %T", publicWitness.Vector())
	}
	if len(vec) != 1 {
		return nil, fmt.Errorf("zk: expected exactly 1 public variable, got %d", len(vec))
	}
	out := new(big.Int)
	vec[0].BigInt(out)
	return out, nil
}
