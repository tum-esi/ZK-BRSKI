// Package mtree is a Merkle tree over BLS12-381 with MiMC, the same hash the
// gnark circuit uses, so a native path and an in-circuit path agree.
// leaf = Hash(u), node = Hash(left, right).
package mtree

import (
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/mimc"
)

// Hash is MiMC over field elements, matching gnark's std/hash/mimc.
func Hash(xs ...fr.Element) fr.Element {
	h := mimc.NewMiMC()
	for _, x := range xs {
		b := x.Bytes()
		h.Write(b[:])
	}
	var r fr.Element
	r.SetBytes(h.Sum(nil))
	return r
}

// Tree keeps every level: levels[0] are the leaves, the last level is the root.
type Tree struct {
	levels [][]fr.Element
}

// Build makes a tree over the device secrets us, padded to a power of two.
func Build(us []fr.Element) *Tree {
	n := 1
	for n < len(us) {
		n <<= 1
	}
	// Padding leaves stay 0: proving one needs a u with Hash(u) = 0, a MiMC preimage.
	lvl := make([]fr.Element, n)
	for i, u := range us {
		lvl[i] = Hash(u)
	}
	t := &Tree{levels: [][]fr.Element{lvl}}
	for len(lvl) > 1 {
		next := make([]fr.Element, len(lvl)/2)
		for i := range next {
			next[i] = Hash(lvl[2*i], lvl[2*i+1])
		}
		t.levels = append(t.levels, next)
		lvl = next
	}
	return t
}

func (t *Tree) Root() fr.Element { return t.levels[len(t.levels)-1][0] }

func (t *Tree) Depth() int { return len(t.levels) - 1 }

// Path returns the siblings of leaf i, bottom up. The left/right bits are the
// bits of i: bit d = 1 means the node at level d is a right child.
func (t *Tree) Path(i int) []fr.Element {
	sibs := make([]fr.Element, t.Depth())
	for d := range sibs {
		sibs[d] = t.levels[d][i^1]
		i >>= 1
	}
	return sibs
}

// VerifyPath recomputes the root from u, its index and its siblings.
func VerifyPath(root, u fr.Element, i int, sibs []fr.Element) bool {
	cur := Hash(u)
	for _, s := range sibs {
		if i&1 == 0 {
			cur = Hash(cur, s)
		} else {
			cur = Hash(s, cur)
		}
		i >>= 1
	}
	return i == 0 && cur.Equal(&root)
}
