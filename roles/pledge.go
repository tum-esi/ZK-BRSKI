package roles

// Pledge: the new device. It holds its IDevID (from its keystore), sends a
// signed voucher request (PVR) to the registrar, and accepts the voucher only
// if the MASA signed it under the manufacturer root and it carries the PVR's nonce.

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/tum-esi/ZK-BRSKI/pki"
	"github.com/tum-esi/ZK-BRSKI/voucher"
)

const (
	PathRequestVoucher = "/.well-known/brski/requestvoucher" // RFC 8995 §5.2
	ContentTypeJWS     = "application/voucher-jws+json"
)

type Pledge struct {
	SerialNumber   string
	Credentials    *pki.Identity     // IDevID: key + cert + its delegate CA
	ManufacturerCA *x509.Certificate // trust anchor: checks the MASA's voucher
	Nonce          []byte            // nonce of the last PVR; the voucher must carry it back
	registrar      []byte            // registrar cert of the last PVR; a ZK voucher must name it
	DomainCA       *x509.Certificate // pinned-domain-cert of the accepted voucher

	// ZK modes: computes the membership proof π for this run's nonce and
	// registrar, which goes into the PVR. nil = brski.
	Prove func(nonce, registrarCertDER []byte) ([]string, error)
}

// Init loads the pledge's existing keystore (made by `zkbrski pki`).
func (p *Pledge) Init(path string, password []byte) error {
	id, trusted, err := pki.LoadKeystore(path, password)
	if err != nil {
		return err
	}
	ca, ok := trusted["manufacturer-ca"]
	if !ok {
		return errors.New(path + ": no manufacturer-ca entry")
	}
	p.Credentials = id
	p.SerialNumber = id.Cert.Subject.SerialNumber // the serial, not the CN
	p.ManufacturerCA = ca
	return nil
}

// RequestVoucher is the pledge's whole BRSKI run: PVR to the registrar, voucher back.
// registrarCert: without TLS, the pledge reads it from a file.
func (p *Pledge) RequestVoucher(registrarURL string, registrarCert *x509.Certificate) error {
	pvr, err := p.ProducePVR(registrarCert)
	if err != nil {
		return err
	}
	resp, err := http.Post(registrarURL+PathRequestVoucher, ContentTypeJWS, bytes.NewReader(pvr))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("registrar: %s: %s", resp.Status, body)
	}
	return p.VerifyVoucher(body)
}

// ProducePVR builds and signs the pledge voucher request (RFC 8995 §5.2).
func (p *Pledge) ProducePVR(registrarCert *x509.Certificate) ([]byte, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	now := time.Now()
	pvr := voucher.VoucherRequest{Voucher: voucher.Voucher{
		CreatedOn:              &now,
		Assertion:              "proximity",
		SerialNumber:           p.SerialNumber,
		IdevidIssuer:           p.Credentials.Cert.AuthorityKeyId, // RFC 8995 §5.2: AKI of the IDevID
		Nonce:                  nonce,
		ProximityRegistrarCert: base64.StdEncoding.EncodeToString(registrarCert.Raw),
	}}
	if p.Prove != nil {
		proof, err := p.Prove(nonce, registrarCert.Raw)
		if err != nil {
			return nil, fmt.Errorf("membership proof: %w", err)
		}
		pvr.Voucher.MembershipProof = proof
	}
	payload, err := json.Marshal(pvr)
	if err != nil {
		return nil, err
	}
	// Pass Credentials whole: its Chain puts the delegate CA in x5c.
	jws, err := voucher.SignJWS(p.Credentials, payload)
	if err != nil {
		return nil, err
	}
	p.Nonce, p.registrar = nonce, registrarCert.Raw
	return jws, nil
}

// VerifyVoucher accepts the voucher only if
//  1. the MASA signed it, under the manufacturer root,
//  2. it carries the nonce of this pledge's PVR,
//  3. it names this pledge's serial number.
//
// On success it keeps the pinned domain CA.
func (p *Pledge) VerifyVoucher(jws []byte) error {
	payload, signer, err := voucher.VerifyJWS(jws, p.ManufacturerCA)
	if err != nil {
		return fmt.Errorf("voucher signature: %w", err)
	}
	// The MASA and the IDevIDs share the manufacturer delegate CA by design, so
	// the CN is what tells the MASA apart from another pledge.
	if signer.Subject.CommonName != "MASA" {
		return errors.New("voucher not signed by the MASA")
	}
	var v voucher.VoucherResponse
	if err := json.Unmarshal(payload, &v); err != nil {
		return err
	}
	if len(p.Nonce) == 0 || !bytes.Equal(v.Voucher.Nonce, p.Nonce) {
		return errors.New("voucher nonce does not match the PVR")
	}
	if p.Prove == nil {
		if v.Voucher.SerialNumber != p.SerialNumber {
			return errors.New("voucher is for another serial number")
		}
	} else if v.Voucher.SerialNumber != "" || v.Voucher.ProximityRegistrarCert != base64.StdEncoding.EncodeToString(p.registrar) {
		// ZK modes: no serial, since the MASA never learns it; the enriched voucher
		// names the registrar of this run instead (as in the Tamarin model).
		return errors.New("ZK voucher names a serial or another registrar")
	}
	der, err := base64.StdEncoding.DecodeString(v.Voucher.PinnedDomainCert)
	if err != nil {
		return fmt.Errorf("pinned-domain-cert: %w", err)
	}
	domainCA, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("pinned-domain-cert: %w", err)
	}
	p.DomainCA = domainCA
	return nil
}
