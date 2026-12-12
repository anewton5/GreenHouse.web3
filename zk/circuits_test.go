package zk

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	bn254fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	mimcbn254 "github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"
)

// bn254Only restricts test.Assert.ProverSucceeded/ProverFailed to the BN254
// curve, matching Compile/Setup's hard BN254 restriction — the mimc/merkle
// witness fixtures built by this test file are computed specifically over
// BN254 field arithmetic and are not meaningful on gnark's other supported
// curves (which the test helper otherwise exercises by default).
var bn254Only = test.WithCurves(ecc.BN254)

// ---------------------------------------------------------------------------
// Merkle tree test fixture helpers
//
// These replicate, out-of-circuit, the exact hash construction used by
// github.com/consensys/gnark/std/accumulator/merkle's MerkleProof.VerifyProof:
// leafSum(v) = mimc(v), nodeSum(a,b) = mimc(a,b). gnark-crypto's MiMC
// implementation is the documented out-of-circuit counterpart of
// std/hash/mimc, so hashes computed here match the in-circuit computation.
// ---------------------------------------------------------------------------

func mimcHash(elems ...*big.Int) *big.Int {
	h := mimcbn254.NewFieldHasher()
	for _, e := range elems {
		var fe bn254fr.Element
		fe.SetBigInt(e)
		h.WriteElement(fe)
	}
	sum := h.SumElement()
	out := new(big.Int)
	sum.BigInt(out)
	return out
}

// merkleFixture holds a full MerkleDepth-deep tree (2^MerkleDepth leaves) and
// exposes RootHash/PathFor to build valid circuit witnesses.
type merkleFixture struct {
	levels [][]*big.Int // levels[0] = leaf hashes; levels[MerkleDepth] = [root]
	raw    []*big.Int   // raw (unhashed) leaf values
}

func newMerkleFixture(rawLeaves []*big.Int) *merkleFixture {
	nbLeaves := 1 << MerkleDepth
	if len(rawLeaves) != nbLeaves {
		panic("newMerkleFixture: expected exactly 2^MerkleDepth raw leaves")
	}
	levels := make([][]*big.Int, MerkleDepth+1)
	leafHashes := make([]*big.Int, nbLeaves)
	for i, v := range rawLeaves {
		leafHashes[i] = mimcHash(v)
	}
	levels[0] = leafHashes
	for lvl := 1; lvl <= MerkleDepth; lvl++ {
		prev := levels[lvl-1]
		cur := make([]*big.Int, len(prev)/2)
		for j := range cur {
			cur[j] = mimcHash(prev[2*j], prev[2*j+1])
		}
		levels[lvl] = cur
	}
	return &merkleFixture{levels: levels, raw: rawLeaves}
}

func (f *merkleFixture) RootHash() *big.Int {
	return f.levels[MerkleDepth][0]
}

// PathFor returns the MerkleDepth+1-length authentication path for leaf
// index idx, matching JurisdictionResidentCircuit/NotSanctionedCircuit's
// Path field layout: Path[0] is the raw leaf value, Path[1:] are sibling
// hashes from the bottom level upward.
func (f *merkleFixture) PathFor(idx int) []*big.Int {
	path := make([]*big.Int, MerkleDepth+1)
	path[0] = f.raw[idx]
	cur := idx
	for lvl := 0; lvl < MerkleDepth; lvl++ {
		sibling := cur ^ 1
		path[lvl+1] = f.levels[lvl][sibling]
		cur /= 2
	}
	return path
}

func pathAssignment(path []*big.Int) (out [MerkleDepth + 1]frontend.Variable) {
	for i, v := range path {
		out[i] = v
	}
	return out
}

// ---------------------------------------------------------------------------
// AccreditedInvestorCircuit
// ---------------------------------------------------------------------------

func TestAccreditedInvestorCircuit_ValidWitness_Proves(t *testing.T) {
	assert := test.NewAssert(t)
	salt := big.NewInt(424242)
	class := big.NewInt(InvestorClassCodeProfessional)
	commitment := mimcHash(class, salt)

	circuit := &AccreditedInvestorCircuit{}
	witness := &AccreditedInvestorCircuit{
		ClassCommitment: commitment,
		InvestorClass:   class,
		Salt:            salt,
	}
	assert.ProverSucceeded(circuit, witness, bn254Only)
}

func TestAccreditedInvestorCircuit_RetailClass_Fails(t *testing.T) {
	assert := test.NewAssert(t)
	salt := big.NewInt(424242)
	class := big.NewInt(InvestorClassCodeRetail)
	commitment := mimcHash(class, salt)

	circuit := &AccreditedInvestorCircuit{}
	witness := &AccreditedInvestorCircuit{
		ClassCommitment: commitment,
		InvestorClass:   class,
		Salt:            salt,
	}
	assert.ProverFailed(circuit, witness, bn254Only)
}

func TestAccreditedInvestorCircuit_WrongCommitment_Fails(t *testing.T) {
	assert := test.NewAssert(t)
	salt := big.NewInt(424242)
	class := big.NewInt(InvestorClassCodeAccredited)

	circuit := &AccreditedInvestorCircuit{}
	witness := &AccreditedInvestorCircuit{
		ClassCommitment: big.NewInt(999999), // does not match mimc(class, salt)
		InvestorClass:   class,
		Salt:            salt,
	}
	assert.ProverFailed(circuit, witness, bn254Only)
}

// ---------------------------------------------------------------------------
// EligibilityCommitmentCircuit
// ---------------------------------------------------------------------------

func TestEligibilityCommitmentCircuit_ValidWitness_Proves(t *testing.T) {
	assert := test.NewAssert(t)
	salt := big.NewInt(13579)
	attribute := big.NewInt(1) // e.g. "verified"/"clear" encoded as 1
	commitment := mimcHash(attribute, salt)

	circuit := &EligibilityCommitmentCircuit{}
	witness := &EligibilityCommitmentCircuit{
		Commitment: commitment,
		Attribute:  attribute,
		Salt:       salt,
	}
	assert.ProverSucceeded(circuit, witness, bn254Only)
}

func TestEligibilityCommitmentCircuit_WrongCommitment_Fails(t *testing.T) {
	assert := test.NewAssert(t)
	salt := big.NewInt(13579)
	attribute := big.NewInt(1)

	circuit := &EligibilityCommitmentCircuit{}
	witness := &EligibilityCommitmentCircuit{
		Commitment: big.NewInt(999999), // does not match mimc(attribute, salt)
		Attribute:  attribute,
		Salt:       salt,
	}
	assert.ProverFailed(circuit, witness, bn254Only)
}

func TestEligibilityCommitmentCircuit_WrongSalt_Fails(t *testing.T) {
	assert := test.NewAssert(t)
	salt := big.NewInt(13579)
	attribute := big.NewInt(1)
	commitment := mimcHash(attribute, salt)

	circuit := &EligibilityCommitmentCircuit{}
	witness := &EligibilityCommitmentCircuit{
		Commitment: commitment,
		Attribute:  attribute,
		Salt:       big.NewInt(99999), // wrong salt — prover doesn't know the real preimage
	}
	assert.ProverFailed(circuit, witness, bn254Only)
}

// ---------------------------------------------------------------------------
// AgeOverThresholdCircuit
// ---------------------------------------------------------------------------

func dateInt(year, month, day int) *big.Int {
	return big.NewInt(int64(year*10000 + month*100 + day))
}

func TestAgeOverThresholdCircuit_BornBeforeThreshold_Proves(t *testing.T) {
	assert := test.NewAssert(t)
	thresholdDate := dateInt(2008, 1, 1) // must be >= DOB for an 18-year-old cutoff scenario
	dob := dateInt(1990, 6, 15)

	circuit := &AgeOverThresholdCircuit{}
	witness := &AgeOverThresholdCircuit{ThresholdDate: thresholdDate, DateOfBirth: dob}
	assert.ProverSucceeded(circuit, witness, bn254Only)
}

func TestAgeOverThresholdCircuit_BornAfterThreshold_Fails(t *testing.T) {
	assert := test.NewAssert(t)
	thresholdDate := dateInt(2008, 1, 1)
	dob := dateInt(2015, 6, 15) // too young: DOB > threshold

	circuit := &AgeOverThresholdCircuit{}
	witness := &AgeOverThresholdCircuit{ThresholdDate: thresholdDate, DateOfBirth: dob}
	assert.ProverFailed(circuit, witness, bn254Only)
}

// ---------------------------------------------------------------------------
// JurisdictionResidentCircuit
// ---------------------------------------------------------------------------

func rawLeafValues(n int, seed int64) []*big.Int {
	out := make([]*big.Int, n)
	for i := 0; i < n; i++ {
		out[i] = big.NewInt(seed + int64(i))
	}
	return out
}

func TestJurisdictionResidentCircuit_ValidMembership_Proves(t *testing.T) {
	assert := test.NewAssert(t)
	leaves := rawLeafValues(1<<MerkleDepth, 1000)
	fixture := newMerkleFixture(leaves)

	const idx = 5
	path := fixture.PathFor(idx)

	circuit := &JurisdictionResidentCircuit{}
	witness := &JurisdictionResidentCircuit{
		MerkleRoot:   fixture.RootHash(),
		Jurisdiction: leaves[idx],
		Path:         pathAssignment(path),
		LeafIndex:    big.NewInt(idx),
	}
	assert.ProverSucceeded(circuit, witness, bn254Only)
}

func TestJurisdictionResidentCircuit_NotInSet_Fails(t *testing.T) {
	assert := test.NewAssert(t)
	leaves := rawLeafValues(1<<MerkleDepth, 1000)
	fixture := newMerkleFixture(leaves)

	const idx = 5
	path := fixture.PathFor(idx)

	circuit := &JurisdictionResidentCircuit{}
	witness := &JurisdictionResidentCircuit{
		MerkleRoot:   fixture.RootHash(),
		Jurisdiction: big.NewInt(9999999), // not the leaf at idx, and Path[0] won't match
		Path:         pathAssignment(path),
		LeafIndex:    big.NewInt(idx),
	}
	assert.ProverFailed(circuit, witness, bn254Only)
}

// ---------------------------------------------------------------------------
// NotSanctionedCircuit
// ---------------------------------------------------------------------------

func TestNotSanctionedCircuit_IdentifierBetweenNeighbors_Proves(t *testing.T) {
	assert := test.NewAssert(t)
	// Sorted, adjacent-by-construction leaf values.
	leaves := make([]*big.Int, 1<<MerkleDepth)
	for i := range leaves {
		leaves[i] = big.NewInt(int64(i * 10)) // 0,10,20,...
	}
	fixture := newMerkleFixture(leaves)

	const leftIdx = 3
	const rightIdx = 4
	leftPath := fixture.PathFor(leftIdx)
	rightPath := fixture.PathFor(rightIdx)

	circuit := &NotSanctionedCircuit{}
	witness := &NotSanctionedCircuit{
		SanctionsRoot: fixture.RootHash(),
		Identifier:    big.NewInt(35), // strictly between 30 (idx 3) and 40 (idx 4)
		LeftNeighbor:  leaves[leftIdx],
		LeftPath:      pathAssignment(leftPath),
		LeftIndex:     big.NewInt(leftIdx),
		RightNeighbor: leaves[rightIdx],
		RightPath:     pathAssignment(rightPath),
		RightIndex:    big.NewInt(rightIdx),
	}
	assert.ProverSucceeded(circuit, witness, bn254Only)
}

func TestNotSanctionedCircuit_IdentifierMatchesSanctionedEntry_Fails(t *testing.T) {
	assert := test.NewAssert(t)
	leaves := make([]*big.Int, 1<<MerkleDepth)
	for i := range leaves {
		leaves[i] = big.NewInt(int64(i * 10))
	}
	fixture := newMerkleFixture(leaves)

	const leftIdx = 3
	const rightIdx = 4
	leftPath := fixture.PathFor(leftIdx)
	rightPath := fixture.PathFor(rightIdx)

	circuit := &NotSanctionedCircuit{}
	witness := &NotSanctionedCircuit{
		SanctionsRoot: fixture.RootHash(),
		Identifier:    big.NewInt(30), // == LeftNeighbor itself: not strictly greater
		LeftNeighbor:  leaves[leftIdx],
		LeftPath:      pathAssignment(leftPath),
		LeftIndex:     big.NewInt(leftIdx),
		RightNeighbor: leaves[rightIdx],
		RightPath:     pathAssignment(rightPath),
		RightIndex:    big.NewInt(rightIdx),
	}
	assert.ProverFailed(circuit, witness, bn254Only)
}

func TestNotSanctionedCircuit_NonAdjacentNeighbors_Fails(t *testing.T) {
	assert := test.NewAssert(t)
	leaves := make([]*big.Int, 1<<MerkleDepth)
	for i := range leaves {
		leaves[i] = big.NewInt(int64(i * 10))
	}
	fixture := newMerkleFixture(leaves)

	const leftIdx = 3
	const rightIdx = 6 // not adjacent (leftIdx+1 != rightIdx)
	leftPath := fixture.PathFor(leftIdx)
	rightPath := fixture.PathFor(rightIdx)

	circuit := &NotSanctionedCircuit{}
	witness := &NotSanctionedCircuit{
		SanctionsRoot: fixture.RootHash(),
		Identifier:    big.NewInt(35),
		LeftNeighbor:  leaves[leftIdx],
		LeftPath:      pathAssignment(leftPath),
		LeftIndex:     big.NewInt(leftIdx),
		RightNeighbor: leaves[rightIdx],
		RightPath:     pathAssignment(rightPath),
		RightIndex:    big.NewInt(rightIdx),
	}
	assert.ProverFailed(circuit, witness, bn254Only)
}
