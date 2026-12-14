package snark

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/logger"

	"github.com/tum-esi/ZK-BRSKI/mtree"
)

func TestProof(t *testing.T) {
	logger.Disable()
	us := make([]fr.Element, 10)
	for i := range us {
		us[i].SetRandom()
	}
	tree := mtree.Build(us)
	root := tree.Root()
	ccs, pk, vk, err := Setup(tree.Depth())
	if err != nil {
		t.Fatal(err)
	}
	i := 7
	ctx := Ctx([]byte("nonce-1"), []byte("registrar cert"))

	// Honest proof verifies: also shows native mtree.Hash == in-circuit MiMC.
	proof, err := Prove(ccs, pk, root, ctx, us[i], i, tree.Path(i))
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(vk, proof, root, ctx); err != nil {
		t.Fatal("honest proof rejected:", err)
	}

	// Replay: same proof, other nonce or other registrar.
	if Verify(vk, proof, root, Ctx([]byte("nonce-2"), []byte("registrar cert"))) == nil {
		t.Fatal("proof accepted with another nonce")
	}
	if Verify(vk, proof, root, Ctx([]byte("nonce-1"), []byte("other registrar"))) == nil {
		t.Fatal("proof accepted for another registrar")
	}

	// Non-member cannot prove.
	var stranger fr.Element
	stranger.SetRandom()
	if _, err := Prove(ccs, pk, root, ctx, stranger, i, tree.Path(i)); err == nil {
		t.Fatal("non-member produced a proof")
	}
}
