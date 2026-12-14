package voucher

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tum-esi/ZK-BRSKI/pki"
)

func TestJWS(t *testing.T) {
	mca, err := pki.NewRootCA("Manufacturer CA")
	if err != nil {
		t.Fatal(err)
	}
	dca, err := pki.NewRootCA("Domain CA")
	if err != nil {
		t.Fatal(err)
	}
	mdel, err := mca.IssueCA("Manufacturer Delegate CA")
	if err != nil {
		t.Fatal(err)
	}
	// MASA -> delegate -> root: the verifier holds only the root, so the
	// delegate must travel in x5c.
	masa, err := mdel.Issue(pkix.Name{CommonName: "MASA"})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(VoucherRequest{Voucher{SerialNumber: "0001"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "-on") {
		t.Fatal("unset time serialized:", string(payload))
	}
	jws, err := SignJWS(masa, payload)
	if err != nil {
		t.Fatal(err)
	}

	got, signer, err := VerifyJWS(jws, mca.Cert)
	if err != nil || !bytes.Equal(got, payload) || !signer.Equal(masa.Cert) {
		t.Fatal("honest JWS rejected:", err)
	}
	if _, _, err := VerifyJWS(jws, dca.Cert); err == nil {
		t.Fatal("JWS accepted under the wrong CA")
	}
	var m map[string]any
	if err := json.Unmarshal(jws, &m); err != nil {
		t.Fatal(err)
	}
	m["payload"] = base64.RawURLEncoding.EncodeToString([]byte("evil"))
	tampered, _ := json.Marshal(m)
	if _, _, err := VerifyJWS(tampered, mca.Cert); err == nil {
		t.Fatal("tampered payload accepted")
	}
}
