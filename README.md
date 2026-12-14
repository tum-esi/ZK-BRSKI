# ZK-BRSKI

Artifact for the paper *Privacy Enhancements in Zero-Touch Onboarding Protocols
using Zero-Knowledge Proofs* (IFIP SEC 2027).

ZK-BRSKI is BRSKI (RFC 8995) in which the MASA checks a zero-knowledge proof of
membership in the manufacturer's device set instead of the pledge's serial
number. The repository contains:

| Path | Content | Paper |
|---|---|---|
| `bench/`, `roles/`, `voucher/`, `pki/` | Go implementation of BRSKI and ZK-BRSKI, and the benchmark | Sec. 8, Table 2, Fig. 3 |
| `mtree/`, `snark/` | Merkle-tree instantiation, MiMC tree proven in Groth16 (gnark, BLS12-381) | Sec. 7 |
| `rsaacc/`, `zkrsa/` | RSA-accumulator instantiation, cpsnarks-set through a Rust helper | Sec. 7 |
| `tamarin/` | Tamarin models and logs | Sec. 6, Table 1 |

Modes: `brski` (unmodified baseline), `mt-snark` (Merkle path proven in Groth16),
`rsa` (RSA accumulator). `mt` sends the Merkle path in the clear; it is not
zero-knowledge and only separates the cost of the proof from that of the path.

## Benchmark (Table 2, Fig. 3)

Requirements: Docker, or Go 1.26 and Rust (cargo).

```sh
docker build -t zkbrski .                  # first build ~5-10 min (GMP compiles)
mkdir -p out
docker run --rm -v "$PWD/out:/work" --user "$(id -u):$(id -g)" zkbrski bench provision
docker run --rm -v "$PWD/out:/work" --user "$(id -u):$(id -g)" \
    --cpuset-cpus=2 -e GOMAXPROCS=1 -e RAYON_NUM_THREADS=1 \
    zkbrski bench measure -out results-1core.csv
python3 bench/figdata.py out/results-1core.csv > bench-data.tex
```

Without Docker:

```sh
(cd zkrsa && cargo build --release)
go run ./bench provision
GOMAXPROCS=1 RAYON_NUM_THREADS=1 taskset -c 2 go run ./bench measure -out results-1core.csv
```

`provision` is the one-time manufacturer step: Merkle tree and Groth16 keys, RSA
accumulator and witnesses, and keystores, for n = 2^4, 2^7, 2^10, 2^14 and 2^20
(about 10 minutes, dominated by the 2^20 accumulator). `measure` runs 30
onboardings per mode and set size; each pledge runs in a fresh process and reports
its own peak RSS, and the MASA runs in the parent. The CSV columns are explained at
the top of `bench/main.go`. `figdata.py` computes the medians and the min/max
whiskers of Table 2 and Fig. 3 (plain Python, no packages). The paper numbers were
measured on one pinned core of an AMD EPYC 9555P.

## Tests

```sh
(cd zkrsa && cargo build --release)
go test ./...
```

## Tamarin (Table 1, unlinkability)

See [`tamarin/README.md`](tamarin/README.md).
