package roles

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/tum-esi/ZK-BRSKI/pki"
	"github.com/tum-esi/ZK-BRSKI/voucher"
)

// signPVR makes a PVR by hand, so the test can put wrong values in it.
func signPVR(t *testing.T, by *pki.Identity, serial string, registrarRaw []byte) []byte {
	t.Helper()
	payload, err := json.Marshal(voucher.VoucherRequest{Voucher: voucher.Voucher{
		Assertion:              "proximity",
		SerialNumber:           serial,
		Nonce:                  []byte("0123456789abcdef"),
		ProximityRegistrarCert: base64.StdEncoding.EncodeToString(registrarRaw),
	}})
	if err != nil {
		t.Fatal(err)
	}
	jws, err := voucher.SignJWS(by, payload)
	if err != nil {
		t.Fatal(err)
	}
	return jws
}

func TestRegistrar(t *testing.T) {
	w := newWorld(t)
	r := &Registrar{Credentials: w.registrar, ManufacturerCA: w.mroot.Cert}
	p := w.newPledge()

	pvr, err := p.ProducePVR(w.registrar.Cert)
	if err != nil {
		t.Fatal(err)
	}
	rvr, err := r.ProduceRVR(pvr)
	if err != nil {
		t.Fatal("honest PVR rejected:", err)
	}
	// What the MASA will do: the RVR verifies from the domain root alone.
	payload, signer, err := voucher.VerifyJWS(rvr, w.droot.Cert)
	if err != nil || signer.Subject.CommonName != "Registrar" {
		t.Fatal("RVR does not verify under the domain root:", err)
	}
	var got voucher.VoucherRequest
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	prior, _ := base64.StdEncoding.DecodeString(got.Voucher.PriorSignedVoucherRequest)
	if !bytes.Equal(got.Voucher.Nonce, p.Nonce) || got.Voucher.SerialNumber != "0001" || !bytes.Equal(prior, pvr) {
		t.Fatal("RVR does not carry the pledge's nonce, serial and PVR")
	}

	bad := map[string][]byte{
		"PVR for another registrar": signPVR(t, w.pledge, "0001", w.masa.Cert.Raw),
		"serial not in the IDevID":  signPVR(t, w.pledge, "0002", w.registrar.Cert.Raw),
		"signed under the domain":   signPVR(t, w.registrar, "0001", w.registrar.Cert.Raw),
	}
	for name, pvr := range bad {
		if _, err := r.ProduceRVR(pvr); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
