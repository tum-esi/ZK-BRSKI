package roles

// Registrar: the domain's gateway. It checks the pledge's PVR under the
// manufacturer root, wraps it in its own signed request (RVR), forwards that to
// the MASA, and hands the MASA's voucher back to the pledge (RFC 8995 §5.5).

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/tum-esi/ZK-BRSKI/pki"
	"github.com/tum-esi/ZK-BRSKI/voucher"
)

const maxBody = 1 << 20 // 1 MiB: PVRs, RVRs and vouchers are a few KB

type Registrar struct {
	Credentials    *pki.Identity     // registrar cert, under the domain delegate CA
	ManufacturerCA *x509.Certificate // trust anchor: checks the pledge's IDevID
	MASAURL        string            // e.g. http://127.0.0.1:8080
}

// Init loads the registrar's existing keystore (made by `zkbrski pki`).
func (r *Registrar) Init(path string, password []byte, masaURL string) error {
	id, trusted, err := pki.LoadKeystore(path, password)
	if err != nil {
		return err
	}
	ca, ok := trusted["manufacturer-ca"]
	if !ok {
		return errors.New(path + ": no manufacturer-ca entry")
	}
	r.Credentials, r.ManufacturerCA, r.MASAURL = id, ca, masaURL
	return nil
}

// Handler serves the pledge-facing endpoint.
func (r *Registrar) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+PathRequestVoucher, r.requestVoucher)
	return mux
}

func (r *Registrar) requestVoucher(w http.ResponseWriter, req *http.Request) {
	pvr, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxBody))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rvr, err := r.ProduceRVR(pvr)
	if err != nil {
		slog.Warn("registrar: PVR rejected", "err", err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	resp, err := http.Post(r.MASAURL+PathRequestVoucher, ContentTypeJWS, bytes.NewReader(rvr))
	if err != nil {
		http.Error(w, "MASA unreachable: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	voucherJWS, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	// Passed through as is: the pledge checks the voucher itself.
	w.Header().Set("Content-Type", ContentTypeJWS)
	w.WriteHeader(resp.StatusCode)
	w.Write(voucherJWS)
}

// ProduceRVR checks the pledge's PVR and builds the registrar's signed request
// for the MASA. Checks (RFC 8995 §5.5):
//  1. the PVR is signed by an IDevID under the manufacturer root,
//  2. its serial number is the one in that IDevID,
//  3. it names this registrar (proximity-registrar-cert),
//  4. it carries a nonce.
func (r *Registrar) ProduceRVR(pvr []byte) ([]byte, error) {
	payload, idevid, err := voucher.VerifyJWS(pvr, r.ManufacturerCA)
	if err != nil {
		return nil, fmt.Errorf("PVR signature: %w", err)
	}
	var req voucher.VoucherRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return nil, err
	}
	v := req.Voucher
	if v.SerialNumber == "" || v.SerialNumber != idevid.Subject.SerialNumber {
		return nil, errors.New("PVR serial number does not match the IDevID")
	}
	if v.ProximityRegistrarCert != base64.StdEncoding.EncodeToString(r.Credentials.Cert.Raw) {
		return nil, errors.New("PVR is for another registrar")
	}
	if len(v.Nonce) == 0 {
		return nil, errors.New("PVR has no nonce")
	}

	// brski mode: serial + the pledge's own signed PVR go to the MASA.
	// ZK modes (the PVR carries π): the usual RVR fields, without the serial and
	// the PVR; from the PVR only π goes on.
	now := time.Now()
	rvr := voucher.VoucherRequest{Voucher: voucher.Voucher{
		CreatedOn:                 &now,
		Assertion:                 v.Assertion,
		SerialNumber:              v.SerialNumber,
		IdevidIssuer:              v.IdevidIssuer,
		Nonce:                     v.Nonce,
		PriorSignedVoucherRequest: base64.StdEncoding.EncodeToString(pvr),
	}}
	if len(v.MembershipProof) > 0 {
		rvr.Voucher.SerialNumber, rvr.Voucher.PriorSignedVoucherRequest = "", ""
		rvr.Voucher.MembershipProof = v.MembershipProof
	}
	out, err := json.Marshal(rvr)
	if err != nil {
		return nil, err
	}
	slog.Info("registrar: PVR accepted", "serial", v.SerialNumber)
	return voucher.SignJWS(r.Credentials, out)
}
