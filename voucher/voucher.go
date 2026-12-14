package voucher

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/tum-esi/ZK-BRSKI/pki"
)

type Voucher struct {
	CreatedOn                  *time.Time `json:"created-on,omitempty"` // pointer: omitempty ignores a zero time.Time
	ExpiresOn                  *time.Time `json:"expires-on,omitempty"`
	Assertion                  string     `json:"assertion,omitempty"`
	SerialNumber               string     `json:"serial-number,omitempty"`
	IdevidIssuer               []byte     `json:"idevid-issuer,omitempty"`
	PinnedDomainCert           string     `json:"pinned-domain-cert,omitempty"`
	DomainCertRevocationChecks bool       `json:"domain-cert-revocation-checks,omitempty"`
	Nonce                      []byte     `json:"nonce,omitempty"`
	LastRenewalDate            *time.Time `json:"last-renewal-date,omitempty"`
	PriorSignedVoucherRequest  string     `json:"prior-signed-voucher-request,omitempty"`
	ProximityRegistrarCert     string     `json:"proximity-registrar-cert,omitempty"`
	// ZK modes (paper §5): the membership proof π, in the PVR and the RVR. An
	// array of strings, because its structure depends on the proof system.
	MembershipProof []string `json:"membership-proof,omitempty"`
}

// VoucherRequest is the top-level struct that includes Voucher as a nested struct.
type VoucherRequest struct {
	Voucher Voucher `json:"ietf-voucher-request:voucher"`
}

// VoucherResponse is the voucher the MASA signs (RFC 8366).
type VoucherResponse struct {
	Voucher Voucher `json:"ietf-voucher:voucher"`
}

// SignJWS signs payload with id's key (ES256) and puts id's certificate in the x5c header.
func SignJWS(id *pki.Identity, payload []byte) ([]byte, error) {
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: id.Key},
		&jose.SignerOptions{ExtraHeaders: map[jose.HeaderKey]any{
			"x5c": x5c(id),
		}},
	)
	if err != nil {
		return nil, err
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		return nil, err
	}
	return []byte(obj.FullSerialize()), nil
}

// x5c is the signer's certificate followed by its delegate CA(s), so the
// verifier can build leaf -> delegate -> root from the root alone.
func x5c(id *pki.Identity) []string {
	certs := []string{base64.StdEncoding.EncodeToString(id.Cert.Raw)}
	for _, c := range id.Chain {
		certs = append(certs, base64.StdEncoding.EncodeToString(c.Raw))
	}
	return certs
}

// VerifyJWS checks that the x5c signer cert chains to root, then that the
// signature is by that cert's key. Returns the payload and the signer.
func VerifyJWS(jws []byte, root *x509.Certificate) ([]byte, *x509.Certificate, error) {
	obj, err := jose.ParseSigned(string(jws), []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, nil, err
	}
	if len(obj.Signatures) != 1 {
		return nil, nil, errors.New("jws: want exactly one signature")
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	chains, err := obj.Signatures[0].Protected.Certificates(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, nil, err
	}
	signer := chains[0][0]
	payload, err := obj.Verify(signer.PublicKey) // key from the checked cert, never from the header
	if err != nil {
		return nil, nil, err
	}
	return payload, signer, nil
}
