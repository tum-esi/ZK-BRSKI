package pki

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"os"
	"path/filepath"
)

// WriteKeystores creates both CAs and one keystore per role in dir:
// manufacturer side root -> delegate -> MASA + pledges (serials 0001…),
// domain side root -> delegate -> registrar, plus registrar.der (the
// registrar's public cert, which the pledge puts in its PVR). Roles then only
// load their keystore.
func WriteKeystores(dir string, pledges int, password []byte) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	save := func(name string, id *Identity, trusted map[string]*x509.Certificate) error {
		return SaveKeystore(filepath.Join(dir, name+".jks"), password, id, trusted)
	}

	// Two sides, each root -> delegate CA -> leaves. Roots never sign a leaf.
	mca, err := NewRootCA("Manufacturer Root CA")
	if err != nil {
		return err
	}
	mdel, err := mca.IssueCA("Manufacturer Delegate CA")
	if err != nil {
		return err
	}
	dca, err := NewRootCA("Domain Root CA")
	if err != nil {
		return err
	}
	ddel, err := dca.IssueCA("Domain Delegate CA")
	if err != nil {
		return err
	}
	// Trust anchors are the roots only; delegates travel with each leaf (x5c).
	both := map[string]*x509.Certificate{"manufacturer-ca": mca.Cert, "domain-ca": dca.Cert}

	// CAs keep their own key, to issue more pledges or LDevIDs later.
	for name, ca := range map[string]*Identity{
		"manufacturer-ca": mca, "manufacturer-delegate-ca": mdel,
		"domain-ca": dca, "domain-delegate-ca": ddel,
	} {
		if err := save(name, ca, nil); err != nil {
			return err
		}
	}

	masa, err := mdel.Issue(pkix.Name{CommonName: "MASA"})
	if err != nil {
		return err
	}
	if err := save("masa", masa, both); err != nil {
		return err
	}

	registrar, err := ddel.Issue(pkix.Name{CommonName: "Registrar"})
	if err != nil {
		return err
	}
	if err := save("registrar", registrar, both); err != nil {
		return err
	}
	// Public registrar cert for the pledge's PVR (proximity-registrar-cert).
	// The pledge reads the registrar certificate from a file, since there is no TLS.
	if err := os.WriteFile(filepath.Join(dir, "registrar.der"), registrar.Cert.Raw, 0644); err != nil {
		return err
	}

	for i := 1; i <= pledges; i++ {
		serial := fmt.Sprintf("%04d", i)
		// IDevID: the device serial goes in the subject (RFC 8995 §2.3.1).
		p, err := mdel.Issue(pkix.Name{CommonName: "pledge-" + serial, SerialNumber: serial})
		if err != nil {
			return err
		}
		trusted := map[string]*x509.Certificate{"manufacturer-ca": mca.Cert}
		if err := save("pledge-"+serial, p, trusted); err != nil {
			return err
		}
	}
	return nil
}
