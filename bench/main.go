// Command bench measures every mode for the paper: the pledge's proving time
// and peak memory, the MASA's checking time, and the token size.
//
//	(cd zkrsa && cargo build --release)
//	go run ./bench provision            # once: the manufacturer's outputs, saved in prov/
//	go run ./bench measure              # as often as you like, e.g. also with
//	                                    # GOMAXPROCS=1 RAYON_NUM_THREADS=1 ... -out results-1core.csv
//
// provision is the one-time factory step (Merkle tree + Groth16 keys, RSA
// accumulator + witnesses, keystores). How long it takes does not matter; it is
// only logged. measure loads those files and runs every pledge sample in a
// fresh process, as on a device, recording that process's peak RSS. The MASA
// side runs in the parent.
//
// CSV: mode,n,role,rep,ms,token_bytes,peak_rss_kb,gomaxprocs,goarch,host
//
// brski, mt-snark and rsa run the same voucher flow (paper §5); the ZK modes
// carry π in the PVR and the RVR, in place of the serial and the PVR.
//
//	pledge     fresh process: build + sign the PVR; mt-snark, rsa: with π in it
//	           (Ctx and proving inside the timer). (mt has no pledge row: the
//	           pledge sends a stored path, nothing to compute)
//	registrar  check the PVR, build + sign the RVR
//	masa       the whole voucher step: check the RVR, then brski: PVR + serial
//	           lookup, ZK modes: π against Ctx recomputed; sign the voucher.
//	           mt: checking the path only
//
// Two extra modes, with n = 0 and role pledge, record the idle floor that the
// pledge's peak RSS is read against: idle-go is a fresh bench child that does
// nothing (the floor for brski and mt-snark, which run in this binary), idle-rsa
// a fresh zkrsa asked only for its RSS (the floor for rsa).
//
// ms is crypto only: loading keys from disk (rsa: rebuilding the CRS from the
// seed) is outside the timer, but inside the peak RSS (the pledge holds them in
// memory). token_bytes: brski = the PVR, the evidence the MASA identifies the
// device by; ZK modes = π.
package main

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/logger"

	"github.com/tum-esi/ZK-BRSKI/mtree"
	"github.com/tum-esi/ZK-BRSKI/pki"
	"github.com/tum-esi/ZK-BRSKI/roles"
	"github.com/tum-esi/ZK-BRSKI/rsaacc"
	"github.com/tum-esi/ZK-BRSKI/snark"
)

const password = "changeit" // PoC keystores

func main() {
	logger.Disable()                       // gnark's compile/prove logs
	slog.SetLogLoggerLevel(slog.LevelWarn) // the roles log every voucher
	if len(os.Args) < 2 {
		fail(errors.New("usage: bench provision|measure [flags]"))
	}
	var err error
	switch os.Args[1] {
	case "provision":
		err = provision(os.Args[2:])
	case "measure":
		err = measure(os.Args[2:])
	case "child":
		err = child(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fail(err)
	}
}

// zkrsaPath is $ZKRSA (set in the Docker image), else the local cargo build output.
func zkrsaPath() string {
	if p := os.Getenv("ZKRSA"); p != "" {
		return p
	}
	return "zkrsa/target/release/zkrsa"
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "bench:", err)
	os.Exit(1)
}

func since(t time.Time) float64 { return float64(time.Since(t).Nanoseconds()) / 1e6 }

func logs(s string) []int {
	var out []int
	for _, f := range strings.Split(s, ",") {
		lg, err := strconv.Atoi(f)
		if err != nil {
			fail(err)
		}
		out = append(out, lg)
	}
	return out
}

// ---------- files written by provision ----------
//
//	prov/brski/            keystores (MASA, registrar, keep pledges) + registrar.der
//	prov/<log2 n>/tree.json     Merkle root + the first keep devices (u, index, path)
//	prov/<log2 n>/snark.{ccs,pk,vk}   Groth16 keys for the tree depth
//	prov/<log2 n>/rsa.json      seed + accumulator + the first keep devices (e, w)

type treeFile struct {
	Root    fr.Element   `json:"root"`
	Depth   int          `json:"depth"`
	Devices []treeDevice `json:"devices"`
}

type treeDevice struct {
	U    fr.Element   `json:"u"`
	I    int          `json:"i"`
	Path []fr.Element `json:"path"`
}

func writeJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0600)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeTo(path string, w io.WriterTo) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if _, err := w.WriteTo(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func readFrom(path string, r io.ReaderFrom) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = r.ReadFrom(f)
	return err
}

// ---------- provision: the manufacturer, once ----------

func provision(args []string) error {
	fs := flag.NewFlagSet("provision", flag.ExitOnError)
	out := fs.String("out", "prov", "output directory")
	lgs := fs.String("logs", "4,7,10,14,20", "set sizes n as log2(n)")
	rsaMaxLog := fs.Int("rsamaxlog", 20, "largest log2(n) for rsa (2^20: ~8 min)")
	keep := fs.Int("keep", 30, "devices whose secrets are saved = pledges measured per n")
	zkrsa := fs.String("zkrsa", zkrsaPath(), "path to the zkrsa binary (default: $ZKRSA, else the cargo build output)")
	fs.Parse(args)

	step := func(what string, t time.Time) {
		fmt.Fprintf(os.Stderr, "  %-28s %v\n", what, time.Since(t).Round(time.Millisecond))
	}

	t := time.Now()
	if err := pki.WriteKeystores(filepath.Join(*out, "brski"), *keep, []byte(password)); err != nil {
		return err
	}
	step("brski keystores", t)

	h, err := rsaacc.Start(*zkrsa)
	if err != nil {
		return fmt.Errorf("start zkrsa (build it first): %w", err)
	}
	defer h.Close()

	for _, lg := range logs(*lgs) {
		n, dir := 1<<lg, filepath.Join(*out, strconv.Itoa(lg))
		fmt.Fprintf(os.Stderr, "n = 2^%d\n", lg)
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}

		// Merkle tree over n device secrets (mt and mt-snark share it).
		t := time.Now()
		us := make([]fr.Element, n)
		for i := range us {
			us[i].SetRandom()
		}
		tree := mtree.Build(us)
		tf := treeFile{Root: tree.Root(), Depth: tree.Depth()}
		for i := 0; i < min(n, *keep); i++ {
			tf.Devices = append(tf.Devices, treeDevice{U: us[i], I: i, Path: tree.Path(i)})
		}
		if err := writeJSON(filepath.Join(dir, "tree.json"), &tf); err != nil {
			return err
		}
		step("tree", t)

		// Groth16 setup for this depth: ccs + pk to the pledges, vk to the MASA.
		t = time.Now()
		ccs, pk, vk, err := snark.Setup(tree.Depth())
		if err != nil {
			return err
		}
		for name, w := range map[string]io.WriterTo{"snark.ccs": ccs, "snark.pk": pk, "snark.vk": vk} {
			if err := writeTo(filepath.Join(dir, name), w); err != nil {
				return err
			}
		}
		step("groth16 setup", t)

		// RSA accumulator: n primes, accumulator, witnesses of the first keep devices.
		if lg <= *rsaMaxLog {
			t = time.Now()
			set, err := h.Provision(n, *keep)
			if err != nil {
				return err
			}
			if err := writeJSON(filepath.Join(dir, "rsa.json"), set); err != nil {
				return err
			}
			step("rsa accumulator", t)
		}
	}
	return nil
}

// ---------- measure: pledges in fresh processes, MASA in the parent ----------

type row struct {
	mode  string
	n     int
	role  string
	rep   int
	ms    float64
	bytes int
	rss   int64 // peak RSS in KiB; 0 where not measured
}

func measure(args []string) error {
	fs := flag.NewFlagSet("measure", flag.ExitOnError)
	prov := fs.String("prov", "prov", "directory written by provision")
	out := fs.String("out", "results.csv", "CSV output")
	reps := fs.Int("reps", 30, "onboardings per (mode, n)")
	modes := fs.String("modes", "brski,mt,mt-snark,rsa", "modes to run")
	lgs := fs.String("logs", "4,7,10,14,20", "set sizes n as log2(n); must have been provisioned")
	zkrsa := fs.String("zkrsa", zkrsaPath(), "path to the zkrsa binary (default: $ZKRSA, else the cargo build output)")
	fs.Parse(args)

	f, err := os.Create(*out)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	host, _ := os.Hostname()
	procs := strconv.Itoa(runtime.GOMAXPROCS(0))
	w.Write([]string{"mode", "n", "role", "rep", "ms", "token_bytes", "peak_rss_kb", "gomaxprocs", "goarch", "host"})
	emit := func(r row) {
		w.Write([]string{r.mode, strconv.Itoa(r.n), r.role, strconv.Itoa(r.rep),
			strconv.FormatFloat(r.ms, 'f', 3, 64), strconv.Itoa(r.bytes),
			strconv.FormatInt(r.rss, 10), procs, runtime.GOARCH, host})
		w.Flush() // keep what we have if a later run crashes
	}

	self, err := os.Executable()
	if err != nil {
		return err
	}
	var masaRSA *rsaacc.Helper // the MASA's own long-lived zkrsa
	if strings.Contains(*modes, "rsa") {
		if masaRSA, err = rsaacc.Start(*zkrsa); err != nil {
			return fmt.Errorf("start zkrsa (build it first): %w", err)
		}
		defer masaRSA.Close()
	}

	fmt.Fprintln(os.Stderr, "idle floor")
	if err := measureIdle(self, *zkrsa, masaRSA != nil, *reps, emit); err != nil {
		return fmt.Errorf("idle: %w", err)
	}

	for _, mode := range strings.Split(*modes, ",") {
		for _, lg := range logs(*lgs) {
			n, dir := 1<<lg, filepath.Join(*prov, strconv.Itoa(lg))
			if mode == "rsa" {
				if _, err := os.Stat(filepath.Join(dir, "rsa.json")); err != nil {
					continue // not provisioned for this n (see provision -rsamaxlog)
				}
			}
			fmt.Fprintf(os.Stderr, "%-8s n=2^%d\n", mode, lg)
			switch mode {
			case "brski", "mt-snark", "rsa":
				err = measureFlow(self, *prov, mode, dir, *zkrsa, masaRSA, n, *reps, emit)
			case "mt":
				err = measureMT(dir, n, *reps, emit)
			default:
				err = fmt.Errorf("unknown mode %q", mode)
			}
			if err != nil {
				return fmt.Errorf("%s n=%d: %w", mode, n, err)
			}
		}
	}
	return nil
}

// childOut is what a fresh pledge process prints.
type childOut struct {
	Ms   float64 `json:"ms"`
	PVR  []byte  `json:"pvr"`
	Size int     `json:"size"`        // token_bytes: brski the PVR, ZK modes π
	RSS  int64   `json:"peak_rss_kb"` // the child's own peak, see peakRSSKB; rsa: zkrsa's
}

// peakRSSKB is this process's peak resident memory (VmHWM, Linux). Read by the
// process itself: the rusage Maxrss the parent gets also counts the parent's
// memory, because Linux carries the pre-exec peak over into the child.
func peakRSSKB() int64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "VmHWM:" {
			kb, _ := strconv.ParseInt(f[1], 10, 64)
			return kb
		}
	}
	return 0
}

// runChild runs one pledge sample in a fresh process and returns its peak RSS.
func runChild(self string, args ...string) (childOut, int64, error) {
	cmd := exec.Command(self, append([]string{"child"}, args...)...)
	cmd.Stderr = os.Stderr
	b, err := cmd.Output()
	if err != nil {
		return childOut{}, 0, err
	}
	var out childOut
	if err := json.Unmarshal(b, &out); err != nil {
		return childOut{}, 0, err
	}
	return out, out.RSS, nil
}

// idle: the floor under the pledge's peak RSS, a fresh process that does no
// work. idle-go is this binary (brski, mt-snark), idle-rsa is zkrsa (rsa).
func measureIdle(self, zkrsa string, rsa bool, reps int, emit func(row)) error {
	for r := 0; r < reps; r++ {
		_, rss, err := runChild(self, "-mode", "idle")
		if err != nil {
			return err
		}
		emit(row{"idle-go", 0, "pledge", r, 0, 0, rss})
	}
	for r := 0; rsa && r < reps; r++ {
		h, err := rsaacc.Start(zkrsa)
		if err != nil {
			return err
		}
		rss, err := h.PeakRSS()
		if cerr := h.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		emit(row{"idle-rsa", 0, "pledge", r, 0, 0, rss})
	}
	return nil
}

// brski, mt-snark, rsa: the voucher flow with the real roles and the keystores
// from provision; the pledge in a fresh child process, registrar and MASA here.
// n sizes the brski MASA's table of known serials and picks the ZK set.
func measureFlow(self, prov, mode, dir, zkrsa string, masaRSA *rsaacc.Helper, n, reps int, emit func(row)) error {
	ks := filepath.Join(prov, "brski")
	pledges, err := filepath.Glob(filepath.Join(ks, "pledge-*.jks"))
	if err != nil || len(pledges) == 0 {
		return fmt.Errorf("no pledge keystores in %s", ks)
	}
	var masa roles.MASA
	if err := masa.Init(filepath.Join(ks, "masa.jks"), []byte(password), nil); err != nil {
		return err
	}
	var registrar roles.Registrar
	if err := registrar.Init(filepath.Join(ks, "registrar.jks"), []byte(password), ""); err != nil {
		return err
	}
	devices := 1 // provisioned ZK devices, cycled through
	switch mode {
	case "brski":
		for _, p := range pledges {
			masa.KnownSerials[strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "pledge-"), ".jks")] = true
		}
		for i := len(pledges); i < n; i++ {
			masa.KnownSerials[fmt.Sprintf("x%07d", i)] = true // the rest of the manufacturer's devices
		}
	case "mt-snark":
		var tf treeFile
		if err := readJSON(filepath.Join(dir, "tree.json"), &tf); err != nil {
			return err
		}
		vk := groth16.NewVerifyingKey(ecc.BLS12_381)
		if err := readFrom(filepath.Join(dir, "snark.vk"), vk); err != nil {
			return err
		}
		devices = len(tf.Devices)
		masa.CheckProof = func(pi []string, nonce, reg []byte) error {
			b, err := base64.StdEncoding.DecodeString(pi[0])
			if err != nil {
				return err
			}
			proof := groth16.NewProof(ecc.BLS12_381)
			if _, err := proof.ReadFrom(bytes.NewReader(b)); err != nil {
				return err
			}
			return snark.Verify(vk, proof, tf.Root, snark.Ctx(nonce, reg))
		}
	case "rsa":
		var set rsaacc.Set
		if err := readJSON(filepath.Join(dir, "rsa.json"), &set); err != nil {
			return err
		}
		if err := masaRSA.Setup(set.Seed); err != nil { // the CRS rebuild stays out of the first sample
			return err
		}
		devices = len(set.Devices)
		masa.CheckProof = func(pi []string, nonce, reg []byte) error {
			ctx := snark.Ctx(nonce, reg)
			v, err := masaRSA.Verify(set.Seed, set.Acc, json.RawMessage(pi[0]), ctx.String())
			if err == nil && !v.Valid {
				err = errors.New("invalid")
			}
			return err
		}
	}

	for r := 0; r < reps; r++ {
		out, rss, err := runChild(self, "-mode", mode, "-dir", dir, "-dev", strconv.Itoa(r%devices),
			"-zkrsa", zkrsa, "-keystore", pledges[r%len(pledges)], "-registrar-cert", filepath.Join(ks, "registrar.der"))
		if err != nil {
			return err
		}
		emit(row{mode, n, "pledge", r, out.Ms, out.Size, rss})

		t := time.Now()
		rvr, err := registrar.ProduceRVR(out.PVR)
		if err != nil {
			return err
		}
		emit(row{mode, n, "registrar", r, since(t), out.Size, 0})

		t = time.Now()
		_, err = masa.ProduceVoucher(rvr)
		emit(row{mode, n, "masa", r, since(t), out.Size, 0})
		if err != nil {
			return fmt.Errorf("honest run rejected: %w", err)
		}
	}
	return nil
}

// mt: the pledge sends u, its index and its path in the clear (not ZK).
func measureMT(dir string, n, reps int, emit func(row)) error {
	var tf treeFile
	if err := readJSON(filepath.Join(dir, "tree.json"), &tf); err != nil {
		return err
	}
	for r := 0; r < reps; r++ {
		d := tf.Devices[r%len(tf.Devices)]
		t := time.Now()
		ok := mtree.VerifyPath(tf.Root, d.U, d.I, d.Path)
		emit(row{"mt", n, "masa", r, since(t), 32*(len(d.Path)+1) + 8, 0}) // u + siblings + index
		if !ok {
			return errors.New("honest path rejected")
		}
	}
	return nil
}

// ---------- child: one pledge sample, in its own process ----------

func child(args []string) error {
	fs := flag.NewFlagSet("child", flag.ExitOnError)
	mode := fs.String("mode", "", "brski | mt-snark | rsa | idle")
	dir := fs.String("dir", "", "mt-snark, rsa: provision directory for this n")
	dev := fs.Int("dev", 0, "mt-snark, rsa: which provisioned device")
	zkrsa := fs.String("zkrsa", zkrsaPath(), "rsa: path to the zkrsa binary")
	keystore := fs.String("keystore", "", "pledge keystore (IDevID)")
	regCert := fs.String("registrar-cert", "", "registrar certificate (DER)")
	fs.Parse(args)

	var out childOut
	switch *mode {
	case "idle": // no work: only the peak RSS below, the floor for this binary
	case "brski", "mt-snark", "rsa":
		var p roles.Pledge
		if err := p.Init(*keystore, []byte(password)); err != nil {
			return err
		}
		der, err := os.ReadFile(*regCert)
		if err != nil {
			return err
		}
		rc, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		switch *mode { // ZK modes: load the keys, then π goes into the PVR
		case "mt-snark":
			var tf treeFile
			if err := readJSON(filepath.Join(*dir, "tree.json"), &tf); err != nil {
				return err
			}
			ccs := groth16.NewCS(ecc.BLS12_381)
			if err := readFrom(filepath.Join(*dir, "snark.ccs"), ccs); err != nil {
				return err
			}
			pk := groth16.NewProvingKey(ecc.BLS12_381)
			if err := readFrom(filepath.Join(*dir, "snark.pk"), pk); err != nil {
				return err
			}
			d := tf.Devices[*dev]
			p.Prove = func(nonce, reg []byte) ([]string, error) {
				proof, err := snark.Prove(ccs, pk, tf.Root, snark.Ctx(nonce, reg), d.U, d.I, d.Path)
				if err != nil {
					return nil, err
				}
				var buf bytes.Buffer
				if _, err := proof.WriteTo(&buf); err != nil {
					return nil, err
				}
				out.Size = buf.Len()
				return []string{base64.StdEncoding.EncodeToString(buf.Bytes())}, nil
			}
		case "rsa":
			var set rsaacc.Set
			if err := readJSON(filepath.Join(*dir, "rsa.json"), &set); err != nil {
				return err
			}
			h, err := rsaacc.Start(*zkrsa)
			if err != nil {
				return err
			}
			defer h.Close()
			if err := h.Setup(set.Seed); err != nil { // the CRS: outside the timer, inside zkrsa's RSS
				return err
			}
			p.Prove = func(nonce, reg []byte) ([]string, error) {
				ctx := snark.Ctx(nonce, reg) // the same Ctx as mt-snark, absorbed into the transcript
				pr, err := h.Prove(set.Seed, set.Acc, set.Devices[*dev], ctx.String())
				out.Size, out.RSS = pr.Bytes, pr.PeakRSSKB
				return []string{string(pr.Proof)}, err
			}
		}
		t := time.Now()
		pvr, err := p.ProducePVR(rc)
		if err != nil {
			return err
		}
		out.Ms, out.PVR = since(t), pvr
		if out.Size == 0 {
			out.Size = len(pvr) // brski
		}

	default:
		return fmt.Errorf("child: unknown mode %q", *mode)
	}
	if out.RSS == 0 { // rsa: zkrsa's peak, set above
		out.RSS = peakRSSKB()
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
