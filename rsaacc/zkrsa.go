// Package rsaacc drives zkrsa, the Rust helper that makes and checks the
// RSA-accumulator membership proof (cpsnarks-set, range variant).
//
// Each role starts one zkrsa process and sends it one JSON line per request:
//
//	manufacturer  Provision(n)                  -> Set: seed + acc to the MASA, one Device to each pledge
//	pledge        Prove(seed, acc, dev, nonce)  -> Proved: Proof goes into the PVR as membership-token
//	MASA          Verify(seed, acc, proof, nonce) -> Verified: Valid decides the voucher
//
// Build the helper first: cd zkrsa && cargo build --release.
package rsaacc

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
)

// Helper is one running zkrsa process.
type Helper struct {
	mu  sync.Mutex // one request at a time: the MASA serves HTTP concurrently
	cmd *exec.Cmd
	in  io.WriteCloser
	enc *json.Encoder // -> zkrsa stdin
	dec *json.Decoder // <- zkrsa stdout
}

// Device is what the manufacturer provisions into one pledge. Secret.
type Device struct {
	E string `json:"e"` // the device's prime
	W string `json:"w"` // its witness: W^E = Acc
}

// Set is the manufacturer's output. Seed and Acc go to the MASA and to every pledge.
type Set struct {
	Seed    string   `json:"seed"` // rebuilds the CRS; whoever holds it can forge (PoC limitation)
	Acc     string   `json:"acc"`  // the RSA accumulator: the public set representation
	Devices []Device `json:"devices"`
	Ms      float64  `json:"ms"`
}

// Proved is the pledge's output.
type Proved struct {
	Proof json.RawMessage `json:"proof"`       // opaque: goes into the PVR as is
	Bytes int             `json:"proof_bytes"` // size if packed as bytes
	Ms    float64         `json:"ms"`          // crypto only, measured inside zkrsa
	// zkrsa's peak resident memory so far (VmHWM, KiB), incl. the CRS rebuild.
	// Per proof only when each proof runs in a fresh zkrsa process.
	PeakRSSKB int64 `json:"peak_rss_kb"`
}

// Verified is the MASA's output.
type Verified struct {
	Valid bool    `json:"valid"`
	Ms    float64 `json:"ms"` // crypto only, measured inside zkrsa
}

// Start runs the zkrsa binary at path.
func Start(path string) (*Helper, error) {
	cmd := exec.Command(path)
	cmd.Stderr = os.Stderr // panics inside zkrsa show up here
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &Helper{cmd: cmd, in: in, enc: json.NewEncoder(in), dec: json.NewDecoder(out)}, nil
}

// Close ends the process: zkrsa stops when its stdin closes.
func (h *Helper) Close() error {
	h.in.Close()
	return h.cmd.Wait()
}

// Provision builds the set of n devices; keep > 0 returns only the first keep
// devices' secrets (at large n the full list is hundreds of MB).
func (h *Helper) Provision(n, keep int) (Set, error) {
	var s Set
	err := h.call(map[string]any{"op": "provision", "n": n, "keep": keep}, &s)
	return s, err
}

// Prove: ctx is the voucher nonce, so the proof is only valid for this run.
func (h *Helper) Prove(seed, acc string, d Device, ctx string) (Proved, error) {
	var p Proved
	err := h.call(map[string]any{"op": "prove", "seed": seed, "acc": acc, "e": d.E, "w": d.W, "ctx": ctx}, &p)
	return p, err
}

// Verify: ctx must be the nonce the MASA received with this request.
func (h *Helper) Verify(seed, acc string, proof json.RawMessage, ctx string) (Verified, error) {
	var v Verified
	err := h.call(map[string]any{"op": "verify", "seed": seed, "acc": acc, "proof": proof, "ctx": ctx}, &v)
	return v, err
}

// Setup rebuilds the CRS from the seed now (~80 ms), so the next Prove or
// Verify with this seed does not include it.
func (h *Helper) Setup(seed string) error {
	return h.call(map[string]any{"op": "setup", "seed": seed}, &struct{}{})
}

// PeakRSS is zkrsa's peak resident memory so far (VmHWM, KiB). Asked of a
// fresh process before any other request, it is the helper's idle floor.
func (h *Helper) PeakRSS() (int64, error) {
	var r struct {
		KB int64 `json:"peak_rss_kb"`
	}
	err := h.call(map[string]any{"op": "rss"}, &r)
	return r.KB, err
}

// call sends one request line and reads one reply line.
// Encode writes compact JSON plus "\n", which is exactly one line.
func (h *Helper) call(req, resp any) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.enc.Encode(req); err != nil {
		return err
	}
	var raw json.RawMessage
	if err := h.dec.Decode(&raw); err != nil {
		return err
	}
	var status struct {
		OK  bool   `json:"ok"`
		Err string `json:"err"`
	}
	if err := json.Unmarshal(raw, &status); err != nil {
		return err
	}
	if !status.OK {
		return errors.New("zkrsa: " + status.Err)
	}
	return json.Unmarshal(raw, resp)
}
