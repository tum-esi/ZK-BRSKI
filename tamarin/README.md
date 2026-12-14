# Tamarin models

| File | Paper | Result (Tamarin 1.12.0) |
|---|---|---|
| `BRSKI.spthy` | Sec. 6.1, Table 1, BRSKI column | `logs/BRSKI.log` |
| `ZK_BRSKI.spthy` | Sec. 6.1, Table 1, ZK-BRSKI column | `logs/ZK_BRSKI.log` |
| `ZK_BRSKI_unlink.spthy` | Sec. 6.2, pledge unlinkability | `logs/ZK_BRSKI_unlink.log`, `logs/ZK_BRSKI_unlink_LEAK.log` |

The `.spthy` files are the exact inputs of the logged runs.

## Authentication (Table 1)

```sh
./run.sh                 # both models; or ./run.sh ZK_BRSKI
```

`run.sh` proves the injective-agreement lemmas with
`--prove=injective* -s=3 --derivcheck-timeout=300` and writes `logs/<model>.log`.
The `SecChannel` lemma is a `[sources]` lemma and is not proved separately.
Expected:

| Lemma | BRSKI | ZK-BRSKI |
|---|---|---|
| `injectiveagreementClientWithProvisionalAccept` | verified (5426 steps) | verified (5578 steps) |
| `injectiveagreementClientWithoutProvisionalAccept` | falsified (8 steps) | falsified (8 steps) |
| `injectiveagreementServerWithoutProvvisionalAccept` | verified (7 steps) | verified (7 steps) |

The proofs are memory-intensive; the logged runs took 6 min (BRSKI) and 9 min
(ZK-BRSKI) on a 32-core machine with 1.5 TB of RAM.

## Pledge unlinkability

```sh
tamarin-prover --diff --prove ZK_BRSKI_unlink.spthy           # verified (1359 steps)
tamarin-prover --diff --prove -D=LEAK ZK_BRSKI_unlink.spthy   # falsified (13 steps)
```

`-D=LEAK` sends the membership token in place of the proof, as a sanity check that
the model finds the link. Both take seconds on a laptop.

## Docker

```sh
docker build -t zkbrski-tamarin .
docker run --rm -v "$PWD:/workspace" zkbrski-tamarin                # ./run.sh
docker run --rm -v "$PWD:/workspace" zkbrski-tamarin \
    tamarin-prover --diff --prove ZK_BRSKI_unlink.spthy
```

The authentication logs were produced with Maude 3.4 and the unlinkability logs
with Maude 2.7.1; Tamarin is 1.12.0 in all four.
