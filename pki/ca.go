package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"time"
)

// Identity is a certificate plus its private key: a CA, the MASA, the registrar or a pledge (IDevID).
//
// Hierarchy: root CA -> delegate CA -> leaves. A root only signs delegate CAs,
// so every leaf chain is leaf -> delegate -> root.
type Identity struct {
	Cert  *x509.Certificate
	Key   *ecdsa.PrivateKey
	Chain []*x509.Certificate // intermediates above Cert, nearest first, root excluded (sent in x5c)
}

// NewRootCA returns a self-signed CA. It only issues delegate CAs (IssueCA).
func NewRootCA(cn string) (*Identity, error) {
	return issue(pkix.Name{CommonName: cn}, true, nil)
}

// IssueCA returns a delegate (intermediate) CA signed by ca.
func (ca *Identity) IssueCA(cn string) (*Identity, error) {
	return issue(pkix.Name{CommonName: cn}, true, ca)
}

// Issue returns a leaf signed by ca, which must be a delegate CA, not a root.
// For a pledge IDevID set subject.SerialNumber (RFC 8995 §2.3.1).
func (ca *Identity) Issue(subject pkix.Name) (*Identity, error) {
	if ca.isRoot() {
		return nil, errors.New("pki: a root CA only issues delegate CAs; IssueCA first")
	}
	return issue(subject, false, ca)
}

func (id *Identity) isRoot() bool {
	return bytes.Equal(id.Cert.RawIssuer, id.Cert.RawSubject)
}

// issue is the only place a certificate is made. parent == nil means self-signed.
func issue(subject pkix.Name, isCA bool, parent *Identity) (*Identity, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
		NotBefore:             time.Now().Add(-time.Hour), // ponytail: 1h slack for Pi clock skew
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	signer := &Identity{Cert: tmpl, Key: key}
	if parent != nil {
		signer = parent
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer.Cert, &key.PublicKey, signer.Key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	var chain []*x509.Certificate
	if parent != nil && !parent.isRoot() {
		chain = append([]*x509.Certificate{parent.Cert}, parent.Chain...)
	}
	return &Identity{Cert: cert, Key: key, Chain: chain}, nil
}

// VerifyChain checks leaf up to root through the intermediates in chain.
func VerifyChain(leaf *x509.Certificate, chain []*x509.Certificate, root *x509.Certificate) error {
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	for _, c := range chain {
		inter.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err
}
