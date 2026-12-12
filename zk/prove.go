package zk

import (
	"bytes"
	"fmt"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
)

// Prove runs the PLONK prover for ccs/pk against the full (private+public)
// witness and returns the serialized proof bytes.
func Prove(ccs constraint.ConstraintSystem, pk plonk.ProvingKey, fullWitness witness.Witness) ([]byte, error) {
	proof, err := plonk.Prove(ccs, pk, fullWitness)
	if err != nil {
		return nil, fmt.Errorf("zk: prove failed: %w", err)
	}
	var buf bytes.Buffer
	if _, err := proof.WriteTo(&buf); err != nil {
		return nil, fmt.Errorf("zk: failed to serialize proof: %w", err)
	}
	return buf.Bytes(), nil
}

// deserializeProof reconstructs a plonk.Proof (BN254) from its serialized
// bytes, as produced by Prove.
func deserializeProof(proofBytes []byte) (plonk.Proof, error) {
	proof := plonk.NewProof(ecc.BN254)
	if _, err := proof.ReadFrom(bytes.NewReader(proofBytes)); err != nil {
		return nil, fmt.Errorf("zk: failed to deserialize proof: %w", err)
	}
	return proof, nil
}
