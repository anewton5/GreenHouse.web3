// Package zk implements the gnark + PLONK (KZG commitment, universal SRS)
// zero-knowledge circuits backing the platform's real ZK-KYC proof engine
// (see PRIVACY_LAYER_IMPLEMENTATION_PLAN.md Phase B). Each circuit proves a
// single eligibility predicate without revealing the underlying sensitive
// attribute to the platform.
//
// AgeOverThresholdCircuit, NotSanctionedCircuit, and
// EligibilityCommitmentCircuit fully hide their private inputs (date of
// birth / sanctions-list identifier / (attribute, salt) commitment preimage)
// from the verifier — only a binary "predicate holds" fact is ever learned.
// EligibilityCommitmentCircuit is the circuit actually used end-to-end by
// gonetwork's IdentityRegistry.IssueZKEligibilityCommitment +
// NewClaimWithCommitment + PlonkClaimVerifier pipeline for the fully-hidden
// topics (ClaimTopicKYC / ClaimTopicAMLClear / ClaimTopicPEPClear).
//
// KNOWN GAP (see PRIVACY_LAYER_IMPLEMENTATION_PLAN.md "Phase B Final Review
// Findings"): AccreditedInvestorCircuit and JurisdictionResidentCircuit, AS
// CURRENTLY IMPLEMENTED, also fully hide their attribute behind a public
// commitment/Merkle-root — they do NOT yet implement Phase B0's corrected
// design, which requires the investor class / jurisdiction value to remain
// a DISCLOSED value (visible in Claim.Data, consumed directly by
// CheckProspectusLimits / ApplyJurisdictionRule / UpdateRetailCounts /
// CountJurisdictionRetailHolders) with the ZK proof instead attesting only
// to that disclosed value's *provenance*. No circuit implementing "prove
// provenance of a disclosed value" (as opposed to "hide the value") exists
// yet, and Claim.ProvenanceProof (see IssueClaimWithZKProvenance in
// claims.go) is consequently never cryptographically re-verified anywhere —
// trust for jurisdiction/accredited claims currently rests entirely on the
// issuer's Ed25519 signature over the claim, identical to a legacy claim.
// Do not wire AccreditedInvestorCircuit/JurisdictionResidentCircuit into
// PlonkClaimVerifier for ClaimTopicAccredited/ClaimTopicJurisdictionResident
// without first resolving this design gap.
package zk

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/accumulator/merkle"
	"github.com/consensys/gnark/std/hash/mimc"
)

// MerkleDepth is the fixed authentication-path depth used by
// JurisdictionResidentCircuit and NotSanctionedCircuit. Depth 4 supports up
// to 16 leaves, which comfortably covers the small, curated jurisdiction /
// sanctions-list leaf sets these circuits operate over; a larger deployment
// can raise this constant (circuits must be recompiled and re-setup after
// any change, since it changes the constraint system).
const MerkleDepth = 4

// Investor-class integer encodings used by AccreditedInvestorCircuit. These
// are a zk-package-local convention — the gonetwork package's IdentityRegistry
// implementations translate InvestorClass string values to/from these codes
// when building/verifying witnesses.
const (
	InvestorClassCodeRetail       = 0
	InvestorClassCodeProfessional = 1
	InvestorClassCodeEligibleCP   = 2
	InvestorClassCodeAccredited   = 3
)

// AccreditedInvestorCircuit proves that a committed investor-class value
// (bound to ClassCommitment via mimc(InvestorClass, Salt)) is one of the
// accredited-class encodings (professional / eligible counterparty /
// accredited), rejecting retail — without revealing InvestorClass or Salt
// to the verifier. ClassCommitment is the only public input.
//
// KNOWN GAP: this fully hides InvestorClass, which does NOT match Phase
// B0's corrected design for ClaimTopicAccredited (disclosed Data + a
// provenance-only proof — see the package doc comment above and
// PRIVACY_LAYER_IMPLEMENTATION_PLAN.md "Phase B Final Review Findings").
// Not currently wired into any production issuance/verification path; used
// only as a standalone-tested reference implementation of the
// commitment-hiding pattern (mirrored by EligibilityCommitmentCircuit, which
// IS used in production for the KYC/AML/PEP-clear topics).
type AccreditedInvestorCircuit struct {
	ClassCommitment frontend.Variable `gnark:",public"`
	InvestorClass   frontend.Variable
	Salt            frontend.Variable
}

// Define implements frontend.Circuit.
func (c *AccreditedInvestorCircuit) Define(api frontend.API) error {
	h, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}
	h.Write(c.InvestorClass, c.Salt)
	api.AssertIsEqual(h.Sum(), c.ClassCommitment)

	isProfessional := api.IsZero(api.Sub(c.InvestorClass, InvestorClassCodeProfessional))
	isEligibleCP := api.IsZero(api.Sub(c.InvestorClass, InvestorClassCodeEligibleCP))
	isAccredited := api.IsZero(api.Sub(c.InvestorClass, InvestorClassCodeAccredited))
	api.AssertIsEqual(api.Or(api.Or(isProfessional, isEligibleCP), isAccredited), 1)
	return nil
}

// JurisdictionResidentCircuit proves that Jurisdiction is a leaf under
// MerkleRoot (a Merkle tree of eligible/attested jurisdiction codes) at
// position LeafIndex, using gnark's std/accumulator/merkle verifier. Only
// MerkleRoot is public; Jurisdiction, the authentication Path, and LeafIndex
// remain hidden from the verifier.
//
// Path[0] must equal Jurisdiction (the raw leaf value); Path[1:] is the
// sibling-hash authentication path, matching
// github.com/consensys/gnark/std/accumulator/merkle's MerkleProof shape.
//
// KNOWN GAP: this fully hides Jurisdiction, which does NOT match Phase B0's
// corrected design for ClaimTopicJurisdictionResident (disclosed Data + a
// provenance-only proof — see the package doc comment above and
// PRIVACY_LAYER_IMPLEMENTATION_PLAN.md "Phase B Final Review Findings").
// Not currently wired into any production issuance/verification path.
type JurisdictionResidentCircuit struct {
	MerkleRoot   frontend.Variable `gnark:",public"`
	Jurisdiction frontend.Variable
	Path         [MerkleDepth + 1]frontend.Variable
	LeafIndex    frontend.Variable
}

// Define implements frontend.Circuit.
func (c *JurisdictionResidentCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(c.Jurisdiction, c.Path[0])

	h, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}
	proof := merkle.MerkleProof{RootHash: c.MerkleRoot, Path: c.Path[:]}
	proof.VerifyProof(api, &h, c.LeafIndex)
	return nil
}

// NotSanctionedCircuit proves Identifier is NOT present in the sorted Merkle
// tree rooted at SanctionsRoot, by exhibiting two adjacent leaves
// (LeftNeighbor at LeftIndex, RightNeighbor at LeftIndex+1) that are both
// verified members of the tree and that strictly bracket Identifier
// (LeftNeighbor < Identifier < RightNeighbor). Only SanctionsRoot is public;
// Identifier, the neighbor values, and their authentication paths/indices
// remain hidden from the verifier.
//
// This assumes the off-circuit sanctions-list Merkle tree is built over
// sorted, distinct identifier values — the caller constructing the witness
// is responsible for that invariant; the circuit only checks that the two
// supplied leaves are (a) genuinely adjacent (RightIndex == LeftIndex+1) and
// (b) both valid Merkle-tree members.
type NotSanctionedCircuit struct {
	SanctionsRoot frontend.Variable `gnark:",public"`
	Identifier    frontend.Variable

	LeftNeighbor frontend.Variable
	LeftPath     [MerkleDepth + 1]frontend.Variable
	LeftIndex    frontend.Variable

	RightNeighbor frontend.Variable
	RightPath     [MerkleDepth + 1]frontend.Variable
	RightIndex    frontend.Variable
}

// Define implements frontend.Circuit.
func (c *NotSanctionedCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(c.LeftNeighbor, c.LeftPath[0])
	api.AssertIsEqual(c.RightNeighbor, c.RightPath[0])
	api.AssertIsEqual(api.Add(c.LeftIndex, 1), c.RightIndex)

	leftHasher, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}
	leftProof := merkle.MerkleProof{RootHash: c.SanctionsRoot, Path: c.LeftPath[:]}
	leftProof.VerifyProof(api, &leftHasher, c.LeftIndex)

	rightHasher, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}
	rightProof := merkle.MerkleProof{RootHash: c.SanctionsRoot, Path: c.RightPath[:]}
	rightProof.VerifyProof(api, &rightHasher, c.RightIndex)

	// Strict ordering: LeftNeighbor < Identifier < RightNeighbor.
	api.AssertIsLessOrEqual(api.Add(c.LeftNeighbor, 1), c.Identifier)
	api.AssertIsLessOrEqual(api.Add(c.Identifier, 1), c.RightNeighbor)
	return nil
}

// AgeOverThresholdCircuit proves DateOfBirth <= ThresholdDate (both encoded
// as YYYYMMDD-style integers, or any consistent monotonic date encoding)
// without revealing DateOfBirth to the verifier. Only ThresholdDate is
// public.
type AgeOverThresholdCircuit struct {
	ThresholdDate frontend.Variable `gnark:",public"`
	DateOfBirth   frontend.Variable
}

// Define implements frontend.Circuit.
func (c *AgeOverThresholdCircuit) Define(api frontend.API) error {
	api.AssertIsLessOrEqual(c.DateOfBirth, c.ThresholdDate)
	return nil
}

// EligibilityCommitmentCircuit proves knowledge of (Attribute, Salt) such
// that mimc(Attribute, Salt) == Commitment, without revealing Attribute or
// Salt to the verifier. Only Commitment is public.
//
// This is the circuit backing the fully-hidden, binary eligibility topics
// (ClaimTopicKYC / ClaimTopicAMLClear / ClaimTopicPEPClear) issued via
// gonetwork's IdentityRegistry.IssueZKEligibilityCommitment and stored
// on-chain via NewClaimWithCommitment (see
// PRIVACY_LAYER_IMPLEMENTATION_PLAN.md Phase B4/B5). Unlike
// AccreditedInvestorCircuit, it asserts nothing about the semantic value of
// Attribute — the issuing registry is trusted to have only produced a
// commitment for a wallet that genuinely passed the corresponding off-chain
// check before the commitment was minted, so proving knowledge of the
// (Attribute, Salt) preimage is itself sufficient evidence of eligibility.
type EligibilityCommitmentCircuit struct {
	Commitment frontend.Variable `gnark:",public"`
	Attribute  frontend.Variable
	Salt       frontend.Variable
}

// Define implements frontend.Circuit.
func (c *EligibilityCommitmentCircuit) Define(api frontend.API) error {
	h, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}
	h.Write(c.Attribute, c.Salt)
	api.AssertIsEqual(h.Sum(), c.Commitment)
	return nil
}
