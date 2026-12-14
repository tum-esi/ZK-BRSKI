// Package snark proves, in Groth16 over BLS12-381, "I know u whose leaf is in
// the tree with this root", bound to one onboarding run by a public Ctx.
// BLS12-381 is the curve cpsnarks-set uses, so both ZK modes compare on one curve.
//
// Operational flow:
//
//  1. Setup    manufacturer, once per tree depth (offline, at manufacture time).
//     Compiles the circuit and runs the Groth16 trusted setup.
//     Output: ccs + pk go to every pledge, vk goes to the MASA.
//  2. Prove    pledge, once per onboarding.
//     Inputs: its secret u, its leaf index i and siblings (mtree.Path(i)),
//     the public root, and ctx = Ctx(nonce, registrar cert).
//     Output: a proof, sent as the membership token in the PVR.
//  3. Verify   MASA, once per onboarding.
//     Inputs: vk, the proof, the root it holds, and ctx recomputed from the
//     RVR nonce and the registrar cert it verified. Learns membership only.
package snark

import (
	"crypto/sha256"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/accumulator/merkle"
	"github.com/consensys/gnark/std/hash/mimc"

	"github.com/tum-esi/ZK-BRSKI/mtree"
)

// Circuit. Public: Root, Ctx. Private: Path, Index.
type Circuit struct {
	Root  frontend.Variable   `gnark:",public"` // acc(S): the Merkle root the MASA holds
	Ctx   frontend.Variable   `gnark:",public"` // Ctx(nonce, registrar cert): binds the proof to this run
	Path  []frontend.Variable // private. Path[0] = u, Path[1:] = mtree.Path(i)
	Index frontend.Variable   // private. Leaf index i
}

// Define states the relation: hashing Path[0] up the path, left/right given
// by the bits of Index, yields Root.
func (c *Circuit) Define(api frontend.API) error {
	h, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}
	mp := merkle.MerkleProof{RootHash: c.Root, Path: c.Path}
	mp.VerifyProof(api, &h, c.Index)

	// A public input in no constraint is not bound by Groth16: without this
	// the proof verifies for any Ctx.
	api.Mul(c.Ctx, c.Ctx)
	return nil
}

// Setup compiles the circuit for one tree depth and runs the Groth16 setup.
func Setup(depth int) (constraint.ConstraintSystem, groth16.ProvingKey, groth16.VerifyingKey, error) {
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &Circuit{Path: make([]frontend.Variable, depth+1)})
	if err != nil {
		return nil, nil, nil, err
	}
	pk, vk, err := groth16.Setup(ccs)
	return ccs, pk, vk, err
}

// Prove: u is leaf i under root (sibs = mtree.Path(i)), bound to ctx.
func Prove(ccs constraint.ConstraintSystem, pk groth16.ProvingKey, root, ctx, u fr.Element, i int, sibs []fr.Element) (groth16.Proof, error) {
	path := []frontend.Variable{u}
	for _, s := range sibs {
		path = append(path, s)
	}
	w, err := frontend.NewWitness(&Circuit{Root: root, Ctx: ctx, Path: path, Index: i}, ecc.BLS12_381.ScalarField())
	if err != nil {
		return nil, err
	}
	return groth16.Prove(ccs, pk, w)
}

// Verify checks proof against the public inputs root and ctx.
func Verify(vk groth16.VerifyingKey, proof groth16.Proof, root, ctx fr.Element) error {
	w, err := frontend.NewWitness(&Circuit{Root: root, Ctx: ctx}, ecc.BLS12_381.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return err
	}
	return groth16.Verify(proof, vk, w)
}

// Ctx = mtree.Hash(nonce, SHA-256(registrar cert)), both as field elements
// (fr.Element.SetBytes). Pledge and MASA both compute it.
func Ctx(nonce, registrarCertDER []byte) fr.Element {
	var n, c fr.Element
	n.SetBytes(nonce)
	sum := sha256.Sum256(registrarCertDER)
	c.SetBytes(sum[:])
	return mtree.Hash(n, c)
}
