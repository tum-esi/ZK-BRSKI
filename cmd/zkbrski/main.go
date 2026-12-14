// Command zkbrski runs one ZK-BRSKI role per process (see README.md).
//
//	zkbrski pki       [-out keystores] [-pledges 3]           once, on the PC
//	zkbrski masa      [-listen :8080] [-serials 0001,0002,0003]   PC
//	zkbrski registrar [-listen :8081] -masa http://<pc>:8080       Pi 5
//	zkbrski pledge    -registrar http://<pi5>:8081               Pi Zero
package main

import (
	"crypto/x509"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/tum-esi/ZK-BRSKI/pki"
	"github.com/tum-esi/ZK-BRSKI/roles"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: zkbrski pki|masa|registrar|pledge [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "pki":
		err = runPKI(os.Args[2:])
	case "masa":
		err = runMASA(os.Args[2:])
	case "registrar":
		err = runRegistrar(os.Args[2:])
	case "pledge":
		err = runPledge(os.Args[2:])
	default:
		err = fmt.Errorf("unknown role %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "zkbrski:", err)
		os.Exit(1)
	}
}

// runPKI writes one keystore per role (see pki.WriteKeystores). Run it once;
// the roles then only load their keystore.
func runPKI(args []string) error {
	fs := flag.NewFlagSet("pki", flag.ExitOnError)
	out := fs.String("out", "keystores", "output directory")
	pledges := fs.Int("pledges", 3, "number of pledges (IDevIDs)")
	password := fs.String("password", "changeit", "keystore password (PoC only)")
	fs.Parse(args)

	if err := pki.WriteKeystores(*out, *pledges, []byte(*password)); err != nil {
		return err
	}
	fmt.Printf("keystores for 2 CAs, 2 delegate CAs, MASA, registrar and %d pledges in %s/\n", *pledges, *out)
	return nil
}

func runMASA(args []string) error {
	fs := flag.NewFlagSet("masa", flag.ExitOnError)
	listen := fs.String("listen", ":8080", "address to serve on")
	keystore := fs.String("keystore", "keystores/masa.jks", "MASA keystore")
	password := fs.String("password", "changeit", "keystore password")
	serials := fs.String("serials", "0001,0002,0003", "serial numbers of the devices the manufacturer built")
	fs.Parse(args)

	var m roles.MASA
	if err := m.Init(*keystore, []byte(*password), strings.Split(*serials, ",")); err != nil {
		return err
	}
	slog.Info("MASA listening", "addr", *listen)
	return http.ListenAndServe(*listen, m.Handler())
}

func runRegistrar(args []string) error {
	fs := flag.NewFlagSet("registrar", flag.ExitOnError)
	listen := fs.String("listen", ":8081", "address to serve on")
	masa := fs.String("masa", "http://127.0.0.1:8080", "MASA base URL")
	keystore := fs.String("keystore", "keystores/registrar.jks", "registrar keystore")
	password := fs.String("password", "changeit", "keystore password")
	fs.Parse(args)

	var r roles.Registrar
	if err := r.Init(*keystore, []byte(*password), *masa); err != nil {
		return err
	}
	slog.Info("registrar listening", "addr", *listen, "masa", *masa)
	return http.ListenAndServe(*listen, r.Handler())
}

func runPledge(args []string) error {
	fs := flag.NewFlagSet("pledge", flag.ExitOnError)
	registrar := fs.String("registrar", "http://127.0.0.1:8081", "registrar base URL")
	registrarCert := fs.String("registrar-cert", "keystores/registrar.der", "registrar certificate (DER)")
	keystore := fs.String("keystore", "keystores/pledge-0001.jks", "pledge keystore (IDevID)")
	password := fs.String("password", "changeit", "keystore password")
	fs.Parse(args)

	var p roles.Pledge
	if err := p.Init(*keystore, []byte(*password)); err != nil {
		return err
	}
	der, err := os.ReadFile(*registrarCert)
	if err != nil {
		return err
	}
	rc, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	start := time.Now()
	if err := p.RequestVoucher(*registrar, rc); err != nil {
		return err
	}
	fmt.Printf("voucher accepted: serial %s, pinned domain CA %q, %v\n",
		p.SerialNumber, p.DomainCA.Subject.CommonName, time.Since(start).Round(time.Millisecond))
	return nil
}
