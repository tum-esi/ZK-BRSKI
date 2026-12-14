package roles

import (
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/tum-esi/ZK-BRSKI/pki"
	"github.com/tum-esi/ZK-BRSKI/voucher"
)

// world is the same hierarchy `zkbrski pki` writes, in memory.
type world struct {
	mroot, droot                *pki.Identity
	masa, registrar, pledge, p2 *pki.Identity
}

func newWorld(t *testing.T) world {
	t.Helper()
	must := func(id *pki.Identity, err error) *pki.Identity {
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	var w world
	w.mroot = must(pki.NewRootCA("Manufacturer Root CA"))
	mdel := must(w.mroot.IssueCA("Manufacturer Delegate CA"))
	w.droot = must(pki.NewRootCA("Domain Root CA"))
	ddel := must(w.droot.IssueCA("Domain Delegate CA"))
	w.masa = must(mdel.Issue(pkix.Name{CommonName: "MASA"}))
	w.registrar = must(ddel.Issue(pkix.Name{CommonName: "Registrar"}))
	w.pledge = must(mdel.Issue(pkix.Name{CommonName: "pledge-0001", SerialNumber: "0001"}))
	w.p2 = must(mdel.Issue(pkix.Name{CommonName: "MASA-impostor", SerialNumber: "0002"}))
	return w
}

func (w world) newPledge() *Pledge {
	return &Pledge{SerialNumber: "0001", Credentials: w.pledge, ManufacturerCA: w.mroot.Cert}
}

// sign makes a voucher as the MASA would, signed by `by`.
func (w world) sign(t *testing.T, by *pki.Identity, serial string, nonce []byte) []byte {
	t.Helper()
	v := voucher.VoucherResponse{Voucher: voucher.Voucher{
		Assertion:        "proximity",
		SerialNumber:     serial,
		Nonce:            nonce,
		PinnedDomainCert: base64.StdEncoding.EncodeToString(w.droot.Cert.Raw),
	}}
	payload, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := voucher.SignJWS(by, payload)
	if err != nil {
		t.Fatal(err)
	}
	return jws
}

func TestPledge(t *testing.T) {
	w := newWorld(t)
	p := w.newPledge()

	pvr, err := p.ProducePVR(w.registrar.Cert)
	if err != nil {
		t.Fatal(err)
	}
	// What the registrar will do: the PVR must verify from the manufacturer root alone.
	if _, signer, err := voucher.VerifyJWS(pvr, w.mroot.Cert); err != nil || signer.Subject.SerialNumber != "0001" {
		t.Fatal("PVR does not verify under the manufacturer root:", err)
	}

	if err := p.VerifyVoucher(w.sign(t, w.masa, "0001", p.Nonce)); err != nil {
		t.Fatal("honest voucher rejected:", err)
	}
	if !p.DomainCA.Equal(w.droot.Cert) {
		t.Fatal("pinned domain CA not kept")
	}

	bad := map[string][]byte{
		"wrong nonce":             w.sign(t, w.masa, "0001", []byte("another nonce...")),
		"wrong serial":            w.sign(t, w.masa, "0002", p.Nonce),
		"signed by a pledge":      w.sign(t, w.p2, "0001", p.Nonce),
		"signed under the domain": w.sign(t, w.registrar, "0001", p.Nonce),
	}
	for name, v := range bad {
		if err := p.VerifyVoucher(v); err == nil {
			t.Errorf("%s: voucher accepted", name)
		}
	}
}
