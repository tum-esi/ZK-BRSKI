package pki

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
)

// root -> delegate -> leaf, for one side (manufacturer or domain).
func hierarchy(t *testing.T, name string) (root, delegate *Identity) {
	t.Helper()
	root, err := NewRootCA(name + " Root CA")
	if err != nil {
		t.Fatal(err)
	}
	delegate, err = root.IssueCA(name + " Delegate CA")
	if err != nil {
		t.Fatal(err)
	}
	return root, delegate
}

func TestChain(t *testing.T) {
	mroot, mdel := hierarchy(t, "Manufacturer")
	droot, _ := hierarchy(t, "Domain")

	pledge, err := mdel.Issue(pkix.Name{CommonName: "pledge", SerialNumber: "0001"})
	if err != nil {
		t.Fatal(err)
	}
	if len(pledge.Chain) != 1 || !pledge.Chain[0].Equal(mdel.Cert) {
		t.Fatal("leaf chain should be exactly its delegate CA")
	}
	if err := VerifyChain(pledge.Cert, pledge.Chain, mroot.Cert); err != nil {
		t.Fatal("pledge -> delegate -> manufacturer root:", err)
	}
	if VerifyChain(pledge.Cert, nil, mroot.Cert) == nil {
		t.Fatal("verified without the delegate CA")
	}
	if VerifyChain(pledge.Cert, pledge.Chain, droot.Cert) == nil {
		t.Fatal("pledge verified under the domain root")
	}
	if _, err := mroot.Issue(pkix.Name{CommonName: "x"}); err == nil {
		t.Fatal("root CA issued a leaf directly")
	}
	if pledge.Cert.Subject.SerialNumber != "0001" {
		t.Fatal("serial lost")
	}
}

func TestKeystore(t *testing.T) {
	mroot, mdel := hierarchy(t, "Manufacturer")
	droot, _ := hierarchy(t, "Domain")
	masa, err := mdel.Issue(pkix.Name{CommonName: "MASA"})
	if err != nil {
		t.Fatal(err)
	}
	path, pw := t.TempDir()+"/masa.jks", []byte("changeit")
	trusted := map[string]*x509.Certificate{"manufacturer-ca": mroot.Cert, "domain-ca": droot.Cert}
	if err := SaveKeystore(path, pw, masa, trusted); err != nil {
		t.Fatal(err)
	}

	id, got, err := LoadKeystore(path, pw)
	if err != nil {
		t.Fatal(err)
	}
	if !id.Cert.Equal(masa.Cert) || !id.Key.Equal(masa.Key) || len(id.Chain) != 1 || len(got) != 2 {
		t.Fatal("keystore round trip changed its content")
	}
	if err := VerifyChain(id.Cert, id.Chain, got["manufacturer-ca"]); err != nil {
		t.Fatal("loaded MASA does not chain to loaded root:", err)
	}
	if _, _, err := LoadKeystore(path, []byte("wrong-pw")); err == nil {
		t.Fatal("wrong password accepted")
	}
}
