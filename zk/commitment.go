package zk

import (
	"math/big"

	bn254fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	mimcbn254 "github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
)

// CommitmentHash computes mimc(a, b) over the BN254 scalar field,
// out-of-circuit, matching the in-circuit mimc(...) constraint used by
// AccreditedInvestorCircuit (and any future eligibility-commitment circuit
// following the same ClassCommitment == mimc(value, salt) binding pattern).
// Callers building a commitment for later on-chain storage (see
// gonetwork.IdentityRegistry.IssueZKEligibilityCommitment) use this so the
// stored commitment can later be satisfied by a real circuit witness.
func CommitmentHash(a, b *big.Int) *big.Int {
	h := mimcbn254.NewFieldHasher()
	var feA, feB bn254fr.Element
	feA.SetBigInt(a)
	feB.SetBigInt(b)
	h.WriteElement(feA)
	h.WriteElement(feB)
	sum := h.SumElement()
	out := new(big.Int)
	sum.BigInt(out)
	return out
}
