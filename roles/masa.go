package roles

// MASA: the manufacturer's authorization service. It checks the registrar's
// request (RVR) and the pledge's request inside it (PVR), looks the pledge up
// among the devices the manufacturer built, and signs a voucher that pins the
// domain CA (RFC 8995 §5.5-5.6).
//
// brski mode: the MASA learns the pledge's serial number and logs it. That is
// exactly what the ZK modes remove: they replace the serial lookup with a
// membership proof.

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

type MASA struct {
	Credentials    *pki.Identity     // MASA cert, under the manufacturer delegate CA
	ManufacturerCA *x509.Certificate // trust anchor: checks the pledge's PVR
	DomainCA       *x509.Certificate // trust anchor: checks the registrar's RVR; pinned in the voucher
	KnownSerials   map[string]bool   // devices the manufacturer built (brski mode)

	// ZK modes: checks π against acc(S) and Ctx(nonce, registrar cert), the
	// MASA's own recomputation from the RVR. nil = brski only.
	CheckProof func(proof []string, nonce, registrarCertDER []byte) error
}

// Init loads the MASA's existing keystore (made by `zkbrski pki`).
func (m *MASA) Init(path string, password []byte, serials []string) error {
	id, trusted, err := pki.LoadKeystore(path, password)
	if err != nil {
		return err
	}
	mca, ok1 := trusted["manufacturer-ca"]
	dca, ok2 := trusted["domain-ca"]
	if !ok1 || !ok2 {
		return errors.New(path + ": needs manufacturer-ca and domain-ca entries")
	}
	m.Credentials, m.ManufacturerCA, m.DomainCA = id, mca, dca
	m.KnownSerials = map[string]bool{}
	for _, s := range serials {
		m.KnownSerials[s] = true
	}
	return nil
}

// Handler serves the registrar-facing endpoint.
func (m *MASA) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+PathRequestVoucher, m.requestVoucher)
	return mux
}

func (m *MASA) requestVoucher(w http.ResponseWriter, req *http.Request) {
	rvr, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxBody))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	v, err := m.ProduceVoucher(rvr)
	if err != nil {
		slog.Warn("MASA: request rejected", "err", err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", ContentTypeJWS)
	w.Write(v)
}

// ProduceVoucher checks the RVR and signs a voucher. Checks:
//  1. the RVR is signed by a registrar under the domain root,
//  2. the PVR inside it is signed by an IDevID under the manufacturer root,
//  3. the PVR named this registrar (proximity-registrar-cert),
//  4. serial and nonce agree across IDevID, PVR and RVR,
//  5. the serial belongs to a device the manufacturer built.
//
// ZK modes (the RVR carries π): checks 2-5 become one, π verifies for this
// nonce and registrar. The voucher leaves the serial empty and is enriched with
// the membership token the MASA checked, π and the registrar cert (as in the
// Tamarin model; paper §5).
func (m *MASA) ProduceVoucher(rvr []byte) ([]byte, error) {
	payload, registrar, err := voucher.VerifyJWS(rvr, m.DomainCA)
	if err != nil {
		return nil, fmt.Errorf("RVR signature: %w", err)
	}
	var r voucher.VoucherRequest
	if err := json.Unmarshal(payload, &r); err != nil {
		return nil, err
	}
	if len(r.Voucher.MembershipProof) > 0 {
		if m.CheckProof == nil {
			return nil, errors.New("RVR carries a membership proof, but this MASA has no checker")
		}
		if len(r.Voucher.Nonce) == 0 {
			return nil, errors.New("RVR has no nonce")
		}
		if err := m.CheckProof(r.Voucher.MembershipProof, r.Voucher.Nonce, registrar.Raw); err != nil {
			return nil, fmt.Errorf("membership proof: %w", err)
		}
		// What the MASA learns in the ZK modes: some device, onboarding where.
		slog.Info("MASA: voucher issued", "registrar", registrar.Subject.CommonName)
		return m.issue(voucher.Voucher{
			Nonce:                  r.Voucher.Nonce,
			ProximityRegistrarCert: base64.StdEncoding.EncodeToString(registrar.Raw),
			MembershipProof:        r.Voucher.MembershipProof,
		})
	}
	pvrJWS, err := base64.StdEncoding.DecodeString(r.Voucher.PriorSignedVoucherRequest)
	if err != nil {
		return nil, fmt.Errorf("prior-signed-voucher-request: %w", err)
	}
	pvrPayload, idevid, err := voucher.VerifyJWS(pvrJWS, m.ManufacturerCA)
	if err != nil {
		return nil, fmt.Errorf("PVR signature: %w", err)
	}
	var p voucher.VoucherRequest
	if err := json.Unmarshal(pvrPayload, &p); err != nil {
		return nil, err
	}

	if p.Voucher.ProximityRegistrarCert != base64.StdEncoding.EncodeToString(registrar.Raw) {
		return nil, errors.New("the pledge asked for another registrar")
	}
	serial := idevid.Subject.SerialNumber
	if serial == "" || p.Voucher.SerialNumber != serial || r.Voucher.SerialNumber != serial {
		return nil, errors.New("serial numbers of IDevID, PVR and RVR differ")
	}
	if len(p.Voucher.Nonce) == 0 || !bytes.Equal(p.Voucher.Nonce, r.Voucher.Nonce) {
		return nil, errors.New("nonces of PVR and RVR differ")
	}
	if !m.KnownSerials[serial] {
		return nil, fmt.Errorf("unknown device %q", serial)
	}

	// What the MASA learns in brski mode: which device, onboarding where.
	slog.Info("MASA: voucher issued", "serial", serial, "registrar", registrar.Subject.CommonName)
	return m.issue(voucher.Voucher{
		Assertion:    p.Voucher.Assertion,
		SerialNumber: serial,
		IdevidIssuer: p.Voucher.IdevidIssuer,
		Nonce:        p.Voucher.Nonce,
	})
}

// issue signs v as the voucher, with its creation time and the pinned domain CA.
func (m *MASA) issue(v voucher.Voucher) ([]byte, error) {
	now := time.Now()
	v.CreatedOn, v.PinnedDomainCert = &now, base64.StdEncoding.EncodeToString(m.DomainCA.Raw)
	out, err := json.Marshal(voucher.VoucherResponse{Voucher: v})
	if err != nil {
		return nil, err
	}
	return voucher.SignJWS(m.Credentials, out)
}
