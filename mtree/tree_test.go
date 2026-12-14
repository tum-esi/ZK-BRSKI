package mtree

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestPaths(t *testing.T) {
	for _, n := range []int{1, 10, 1000} {
		us := make([]fr.Element, n)
		for i := range us {
			us[i].SetRandom()
		}
		tree := Build(us)
		root := tree.Root()
		for i, u := range us {
			if !VerifyPath(root, u, i, tree.Path(i)) {
				t.Fatalf("n=%d: honest path %d rejected", n, i)
			}
		}

		if n == 1 {
			continue
		}
		i := n / 3
		sibs := tree.Path(i)
		var one fr.Element
		one.SetOne()
		sibs[0].Add(&sibs[0], &one)
		if VerifyPath(root, us[i], i, sibs) {
			t.Fatalf("n=%d: flipped sibling accepted", n)
		}
		if VerifyPath(root, us[i], i^1, tree.Path(i)) {
			t.Fatalf("n=%d: wrong index accepted", n)
		}
		var stranger fr.Element
		stranger.SetRandom()
		if VerifyPath(root, stranger, i, tree.Path(i)) {
			t.Fatalf("n=%d: non-member accepted", n)
		}
	}
}
