package pki

// One Java keystore (.jks) per role, the format the old PoC used:
//   - its own identity: the single private-key entry (key + certificate)
//   - the CA certificates it trusts: trusted-certificate entries, by alias
//
// Roles assume the keystore exists; `zkbrski pki` (or keytool) creates it.

import (
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"os"
	"time"

	"github.com/pavlo-v-chernykh/keystore-go/v4"
)

const identityAlias = "identity"

// SaveKeystore writes id and the trusted CA certificates (alias -> cert) to path.
func SaveKeystore(path string, password []byte, id *Identity, trusted map[string]*x509.Certificate) error {
	ks := keystore.New()
	now := time.Now()
	key, err := x509.MarshalPKCS8PrivateKey(id.Key)
	if err != nil {
		return err
	}
	chain := []keystore.Certificate{{Type: "X509", Content: id.Cert.Raw}}
	for _, c := range id.Chain {
		chain = append(chain, keystore.Certificate{Type: "X509", Content: c.Raw})
	}
	err = ks.SetPrivateKeyEntry(identityAlias, keystore.PrivateKeyEntry{
		CreationTime:     now,
		PrivateKey:       key,
		CertificateChain: chain, // leaf first, then its delegate CA(s), as in Java keystores
	}, password)
	if err != nil {
		return err
	}
	for alias, c := range trusted {
		err := ks.SetTrustedCertificateEntry(alias, keystore.TrustedCertificateEntry{
			CreationTime: now,
			Certificate:  keystore.Certificate{Type: "X509", Content: c.Raw},
		})
		if err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if err := ks.Store(f, password); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// LoadKeystore reads a role's keystore: its identity (the one private-key
// entry, whatever its alias) and its trusted CA certificates by alias.
func LoadKeystore(path string, password []byte) (*Identity, map[string]*x509.Certificate, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	ks := keystore.New()
	if err := ks.Load(f, password); err != nil {
		return nil, nil, err
	}

	var id *Identity
	trusted := map[string]*x509.Certificate{}
	for _, alias := range ks.Aliases() {
		switch {
		case ks.IsPrivateKeyEntry(alias):
			if id != nil {
				return nil, nil, errors.New(path + ": more than one private key")
			}
			e, err := ks.GetPrivateKeyEntry(alias, password)
			if err != nil {
				return nil, nil, err
			}
			if len(e.CertificateChain) == 0 {
				return nil, nil, errors.New(path + ": private key without certificate")
			}
			cert, err := x509.ParseCertificate(e.CertificateChain[0].Content)
			if err != nil {
				return nil, nil, err
			}
			key, err := ecKey(e.PrivateKey)
			if err != nil {
				return nil, nil, err
			}
			id = &Identity{Cert: cert, Key: key}
			for _, c := range e.CertificateChain[1:] {
				ic, err := x509.ParseCertificate(c.Content)
				if err != nil {
					return nil, nil, err
				}
				id.Chain = append(id.Chain, ic)
			}
		case ks.IsTrustedCertificateEntry(alias):
			e, err := ks.GetTrustedCertificateEntry(alias)
			if err != nil {
				return nil, nil, err
			}
			c, err := x509.ParseCertificate(e.Certificate.Content)
			if err != nil {
				return nil, nil, err
			}
			trusted[alias] = c
		}
	}
	if id == nil {
		return nil, nil, errors.New(path + ": no private key")
	}
	return id, trusted, nil
}

// ecKey parses a PKCS#8 private key and requires ECDSA.
func ecKey(der []byte) (*ecdsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an ECDSA key")
	}
	return key, nil
}
