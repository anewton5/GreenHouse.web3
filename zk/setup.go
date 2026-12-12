package zk

import (
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/kzg"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
)

// Compile compiles circuit into a sparse-R1CS constraint system over the
// BN254 scalar field, ready for PLONK setup.
func Compile(circuit frontend.Circuit) (constraint.ConstraintSystem, error) {
	return frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, circuit)
}

// Setup runs the PLONK setup phase for ccs given a canonical KZG SRS and its
// Lagrange-basis counterpart (see LoadSRS / DeriveLagrangeSRS), producing the
// proving and verifying keys.
func Setup(ccs constraint.ConstraintSystem, srs, srsLagrange kzg.SRS) (plonk.ProvingKey, plonk.VerifyingKey, error) {
	return plonk.Setup(ccs, srs, srsLagrange)
}
