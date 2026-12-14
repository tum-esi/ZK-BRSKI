package roles

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/tum-esi/ZK-BRSKI/pki"
	"github.com/tum-esi/ZK-BRSKI/voucher"
)

func (w world) newMASA() *MASA {
	return &MASA{
		Credentials:    w.masa,
		ManufacturerCA: w.mroot.Cert,
		DomainCA:       w.droot.Cert,
		KnownSerials:   map[string]bool{"0001": true},
	}
}

// signRVR makes an RVR by hand around a given PVR, so the test can put wrong values in it.
func signRVR(t *testing.T, by *pki.Identity, serial string, nonce, pvr []byte) []byte {
	t.Helper()
	payload, err := json.Marshal(voucher.VoucherRequest{Voucher: voucher.Voucher{
		SerialNumber:              serial,
		Nonce:                     nonce,
		PriorSignedVoucherRequest: base64.StdEncoding.EncodeToString(pvr),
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

// The whole brski run over HTTP: pledge -> registrar -> MASA -> back.
func TestBRSKIEndToEnd(t *testing.T) {
	w := newWorld(t)
	masaSrv := httptest.NewServer(w.newMASA().Handler())
	defer masaSrv.Close()
	r := &Registrar{Credentials: w.registrar, ManufacturerCA: w.mroot.Cert, MASAURL: masaSrv.URL}
	regSrv := httptest.NewServer(r.Handler())
	defer regSrv.Close()

	p := w.newPledge()
	if err := p.RequestVoucher(regSrv.URL, w.registrar.Cert); err != nil {
		t.Fatal("voucher not accepted:", err)
	}
	if !p.DomainCA.Equal(w.droot.Cert) {
		t.Fatal("pledge did not pin the domain CA")
	}

	// A device the manufacturer did not build (serial 0002 is not in KnownSerials).
	stranger := &Pledge{SerialNumber: "0002", Credentials: w.p2, ManufacturerCA: w.mroot.Cert}
	if err := stranger.RequestVoucher(regSrv.URL, w.registrar.Cert); err == nil {
		t.Fatal("unknown device got a voucher")
	}
}

// ZK modes: the brski flow, but the registrar swaps serial + PVR for π and the
// voucher carries no serial. The stand-in π is bound to nonce and registrar.
func TestZKFlow(t *testing.T) {
	w := newWorld(t)
	b64 := base64.StdEncoding.EncodeToString
	pi := func(nonce, reg []byte) string { return b64(nonce) + "." + b64(reg) }
	p := w.newPledge()
	p.Prove = func(nonce, reg []byte) ([]string, error) { return []string{pi(nonce, reg)}, nil }
	m := w.newMASA()
	m.KnownSerials = nil // the MASA needs no device list
	m.CheckProof = func(proof []string, nonce, reg []byte) error {
		if proof[0] != pi(nonce, reg) {
			return errors.New("bad proof")
		}
		return nil
	}
	r := &Registrar{Credentials: w.registrar, ManufacturerCA: w.mroot.Cert}
	decode := func(jws []byte, root *pki.Identity) voucher.Voucher {
		t.Helper()
		payload, _, err := voucher.VerifyJWS(jws, root.Cert)
		if err != nil {
			t.Fatal(err)
		}
		var v voucher.VoucherRequest // same JSON shape as a voucher, other root key
		if err := json.Unmarshal(payload, &v); err != nil {
			t.Fatal(err)
		}
		return v.Voucher
	}

	pvr, err := p.ProducePVR(w.registrar.Cert)
	if err != nil {
		t.Fatal(err)
	}
	rvr, err := r.ProduceRVR(pvr)
	if err != nil {
		t.Fatal("registrar rejected a ZK PVR:", err)
	}
	if v := decode(rvr, w.droot); v.SerialNumber != "" || v.PriorSignedVoucherRequest != "" || len(v.MembershipProof) == 0 || len(v.Nonce) == 0 {
		t.Fatal("ZK RVR still carries the serial or the PVR, or lacks π or the nonce")
	}
	vjws, err := m.ProduceVoucher(rvr)
	if err != nil {
		t.Fatal("honest ZK RVR rejected:", err)
	}
	var resp voucher.VoucherResponse
	payload, _, _ := voucher.VerifyJWS(vjws, w.mroot.Cert)
	if json.Unmarshal(payload, &resp); resp.Voucher.SerialNumber != "" || len(resp.Voucher.MembershipProof) == 0 ||
		resp.Voucher.ProximityRegistrarCert != b64(w.registrar.Cert.Raw) {
		t.Fatal("ZK voucher names a serial, or lacks the membership token")
	}
	if err := p.VerifyVoucher(vjws); err != nil {
		t.Fatal("pledge rejected its ZK voucher:", err)
	}

	p.Prove = func(nonce, reg []byte) ([]string, error) { return []string{"forged"}, nil }
	if pvr, err = p.ProducePVR(w.registrar.Cert); err == nil {
		rvr, err = r.ProduceRVR(pvr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.ProduceVoucher(rvr); err == nil {
		t.Fatal("forged proof got a voucher")
	}
}

func TestMASARejects(t *testing.T) {
	w := newWorld(t)
	m := w.newMASA()
	nonce := []byte("0123456789abcdef") // the nonce signPVR puts in
	pvr := signPVR(t, w.pledge, "0001", w.registrar.Cert.Raw)

	if _, err := m.ProduceVoucher(signRVR(t, w.registrar, "0001", nonce, pvr)); err != nil {
		t.Fatal("honest RVR rejected:", err)
	}
	bad := map[string][]byte{
		"RVR nonce differs from PVR": signRVR(t, w.registrar, "0001", []byte("other nonce....."), pvr),
		"RVR serial differs":         signRVR(t, w.registrar, "0002", nonce, pvr),
		"RVR not under the domain":   signRVR(t, w.masa, "0001", nonce, pvr),
		"PVR named another registrar": signRVR(t, w.registrar, "0001", nonce,
			signPVR(t, w.pledge, "0001", w.masa.Cert.Raw)),
	}
	for name, rvr := range bad {
		if _, err := m.ProduceVoucher(rvr); err == nil {
			t.Errorf("%s: voucher issued", name)
		}
	}
}
