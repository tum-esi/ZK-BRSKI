package rsaacc

import (
	"os"
	"testing"
)

const bin = "../zkrsa/target/release/zkrsa"

func TestRoles(t *testing.T) {
	if _, err := os.Stat(bin); err != nil {
		t.Skip("zkrsa not built: cd zkrsa && cargo build --release")
	}
	h, err := Start(bin)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Manufacturer.
	set, err := h.Provision(8, 0)
	if err != nil || len(set.Devices) != 8 {
		t.Fatal("provision:", err)
	}
	// Pledge.
	p, err := h.Prove(set.Seed, set.Acc, set.Devices[3], "nonce-1")
	if err != nil {
		t.Fatal("prove:", err)
	}
	// MASA.
	if v, err := h.Verify(set.Seed, set.Acc, p.Proof, "nonce-1"); err != nil || !v.Valid {
		t.Fatal("honest proof rejected:", err)
	}
	if v, err := h.Verify(set.Seed, set.Acc, p.Proof, "nonce-2"); err != nil || v.Valid {
		t.Fatal("replay with another nonce accepted:", err)
	}
	other, err := h.Provision(8, 0)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := h.Verify(set.Seed, other.Acc, p.Proof, "nonce-1"); err != nil || v.Valid {
		t.Fatal("proof accepted for a set the pledge is not in:", err)
	}

	// A bad request is an error, and the helper keeps running.
	if _, err := h.Verify("zz", set.Acc, p.Proof, "nonce-1"); err == nil {
		t.Fatal("bad seed accepted")
	}
	if _, err := h.Provision(1, 0); err != nil {
		t.Fatal("helper died after a bad request:", err)
	}
	t.Logf("prove %.1f ms, proof %d bytes", p.Ms, p.Bytes)
}
