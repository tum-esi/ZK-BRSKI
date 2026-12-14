// zkrsa: the RSA-accumulator membership proof (cpsnarks-set), driven by Go.
// Go writes one JSON request per line on stdin; zkrsa answers one JSON line on stdout.
//
//   manufacturer  {"op":"provision","n":10,"keep":3}
//                 -> {"seed","acc","devices":[{"e","w"},...]}   acc to the MASA, (e, w) to each pledge
//                    ("keep": return only the first k devices; 0 = all)
//   pledge        {"op":"prove","seed","acc","e","w","ctx"}  -> {"proof", "proof_bytes", "ms"}
//   MASA          {"op":"verify","seed","acc","proof","ctx"} -> {"valid", "ms"}
//   check         {"op":"demo"}  runs all three in-process, with a replay and a wrong-set check
//   bench         {"op":"rss"}   -> {"peak_rss_kb"}  sent first to a fresh process: its idle floor
//                 {"op":"setup","seed"} -> {}  rebuilds the CRS now, so a timed prove/verify excludes it
//
// Every reply has "ok": true, or "ok": false with "err". Numbers travel as hex strings.
//
// Variant: "range" (Benarroch et al., MemberRange). The manufacturer gives each
// device a random prime e of exactly `hash_to_prime_bits` bits. The proof is
// Root (W^e = Acc, the membership part) + modEq (links the two commitments)
// + a LegoGroth16 range proof (e has the right size). Adapted from
// cpsnarks-set src/protocols/membership/mod.rs, test_e2e_prime_rsa.
use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use accumulator::group::{ElemFrom, ElemToBytes, Group, Rsa2048};
use accumulator::{Accumulator, AccumulatorWithoutHashToPrime, Witness as AccWitness};
use ark_bls12_381::{Bls12_381, Fr, G1Projective};
use ark_ff::UniformRand;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use cpsnarks_set::commitments::Commitment;
use cpsnarks_set::parameters::Parameters;
use cpsnarks_set::protocols::hash_to_prime::snark_range::Protocol as HPProtocol;
use cpsnarks_set::protocols::membership::transcript::{
    TranscriptProverChannel, TranscriptVerifierChannel,
};
use cpsnarks_set::protocols::membership::{Proof, Protocol, Statement, Witness};
use cpsnarks_set::protocols::{modeq, root};
use cpsnarks_set::utils::bigint_to_integer;
use merlin::Transcript;
use rand::rngs::{OsRng, StdRng};
use rand::{thread_rng, RngCore, SeedableRng};
use rug::integer::Order;
use rug::rand::{RandGen, RandState};
use rug::Integer;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

type Membership = Protocol<Rsa2048, G1Projective, HPProtocol<Bls12_381>>;
type MembershipProof = Proof<Rsa2048, G1Projective, HPProtocol<Bls12_381>>;
type Acc = Accumulator<Rsa2048, Integer, AccumulatorWithoutHashToPrime>;
type Elem = <Rsa2048 as Group>::Elem;
type R<T> = Result<T, String>;

fn err<E: std::fmt::Debug>(e: E) -> String {
    format!("{e:?}")
}

// ---------- randomness ----------

// rug's RandState::new() has a fixed seed: proofs would repeat and become
// linkable. This feeds rug from the OS random source instead.
struct OsGen;
impl RandGen for OsGen {
    fn gen(&mut self) -> u32 {
        OsRng.next_u32()
    }
}

// A random prime of exactly `bits` bits: the range the range proof accepts.
fn random_prime(bits: u32, rng: &mut RandState) -> Integer {
    loop {
        let low = Integer::from(Integer::u_pow_u(2, bits - 1));
        let p = (low.clone() + low.random_below(rng)).next_prime();
        if p.significant_bits() == bits {
            return p;
        }
    }
}

// n random primes on all cores, one OS-fed RNG per thread.
fn random_primes(n: usize, bits: u32) -> Vec<Integer> {
    let threads = std::thread::available_parallelism().map_or(1, |t| t.get());
    let chunk = n.div_ceil(threads);
    std::thread::scope(|s| {
        let hs: Vec<_> = (0..n)
            .step_by(chunk)
            .map(|lo| {
                s.spawn(move || {
                    let mut os = OsGen;
                    let mut rng = RandState::new_custom(&mut os);
                    (lo..n.min(lo + chunk))
                        .map(|_| random_prime(bits, &mut rng))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    })
}

// ---------- CRS ----------

// ponytail: the CRS is rebuilt from a seed the manufacturer hands to pledge and
// MASA. Whoever holds the seed knows the trapdoors and can forge proofs: fine for
// the PoC, must be disclosed in the paper. Upgrade: serialize the CRS instead.
fn setup_from_seed(seed_hex: &str) -> R<Membership> {
    let seed: [u8; 32] = hex_bytes(seed_hex)?
        .try_into()
        .map_err(|_| "seed must be 32 bytes".to_string())?;
    let params = Parameters::from_curve::<Fr>().map_err(err)?.0;
    let mut rng1 = RandState::new();
    rng1.seed(&Integer::from_digits(&seed, Order::MsfBe));
    let mut rng2 = StdRng::from_seed(seed);
    Membership::setup(&params, &mut rng1, &mut rng2).map_err(err)
}

// Setup costs ~80 ms, so the last CRS is kept for the next request with the same seed.
fn protocol<'a>(cache: &'a mut Option<(String, Membership)>, seed: &str) -> R<&'a Membership> {
    if cache.as_ref().map_or(true, |(s, _)| s != seed) {
        *cache = Some((seed.to_string(), setup_from_seed(seed)?));
    }
    Ok(&cache.as_ref().unwrap().1)
}

// Binds a proof to one onboarding run: prover and verifier both absorb ctx first,
// so a proof replayed with another ctx (nonce) fails.
fn transcript(ctx: &str) -> RefCell<Transcript> {
    let mut t = Transcript::new(b"membership");
    t.append_message(b"ctx", ctx.as_bytes());
    RefCell::new(t)
}

// ---------- the three operations ----------

fn provision(n: usize, keep: usize) -> R<Value> {
    if n == 0 {
        return Err("n must be > 0".into());
    }
    let t = Instant::now();
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let bits = Parameters::from_curve::<Fr>().map_err(err)?.0.hash_to_prime_bits as u32;
    let primes = random_primes(n, bits);
    // Only the first k devices get a witness. All of them share
    // base = g^(product of the other n-k primes), so that part is paid once.
    // One exp per prime, in sequence: Acc::add would first multiply all n primes
    // into one integer, quadratic at n = 2^20. Serial by nature: the order of
    // RSA-2048 is unknown, so the exps cannot be split across cores.
    let k = if keep == 0 { n } else { keep.min(n) };
    let (kept, rest) = primes.split_at(k);
    let mut base = Acc::empty();
    base.value = rest.iter().fold(base.value.clone(), |v, e| Rsa2048::exp(&v, e));
    let acc = base.clone().add(kept);
    // Witness of kept device j = base^(product of the other kept primes).
    let devices: Vec<Value> = AccWitness(base)
        .compute_individual_witnesses(kept)
        .iter()
        .map(|(e, w)| json!({"e": int_hex(e), "w": elem_hex(&w.0.value)}))
        .collect();
    Ok(json!({"seed": bytes_hex(&seed), "acc": elem_hex(&acc.value), "devices": devices, "ms": ms(t)}))
}

fn prove(p: &Membership, acc: &str, e: &str, w: &str, ctx: &str) -> R<Value> {
    let (acc, e, w) = (hex_elem(acc)?, hex_int(e)?, hex_elem(w)?);
    let mut os = OsGen;
    let mut rng1 = RandState::new_custom(&mut os); // rug side (RSA group)
    let mut rng2 = thread_rng(); // arkworks side (curve)
    let t = Instant::now();
    // Fresh commitment randomness per proof: two proofs of one device look unrelated.
    let r = bigint_to_integer::<G1Projective>(&Fr::rand(&mut rng2));
    let c_e_q = p.crs.crs_modeq.pedersen_commitment_parameters.commit(&e, &r).map_err(err)?;
    let statement = Statement { c_e_q, c_p: acc };
    let tr = transcript(ctx);
    let mut channel = TranscriptVerifierChannel::new(&p.crs, &tr);
    p.prove(&mut channel, &mut rng1, &mut rng2, &statement, &Witness { e, r_q: r, w })
        .map_err(err)?;
    let proof = channel.proof().map_err(err)?;
    let ms = ms(t);
    let wire = WireProof::encode(&statement.c_e_q, &proof);
    Ok(json!({"proof_bytes": wire.raw_bytes(), "proof": wire, "ms": ms, "peak_rss_kb": peak_rss_kb()}))
}

fn verify(p: &Membership, acc: &str, proof: &WireProof, ctx: &str) -> R<Value> {
    let acc = hex_elem(acc)?;
    let (c_e_q, proof) = proof.decode()?;
    let t = Instant::now();
    let statement = Statement { c_e_q, c_p: acc };
    let tr = transcript(ctx);
    let mut channel = TranscriptProverChannel::new(&p.crs, &tr, &proof);
    let valid = p.verify(&mut channel, &statement).is_ok();
    Ok(json!({"valid": valid, "ms": ms(t)}))
}

// provision -> prove -> verify in one process, plus two checks that must fail.
fn demo(cache: &mut Option<(String, Membership)>) -> R<Value> {
    let prov = provision(10, 0)?;
    let (seed, acc) = (prov["seed"].as_str().unwrap(), prov["acc"].as_str().unwrap());
    let dev = &prov["devices"][9];
    let (e, w) = (dev["e"].as_str().unwrap(), dev["w"].as_str().unwrap());
    let proved = prove(protocol(cache, seed)?, acc, e, w, "nonce-1")?;
    let wire: WireProof = serde_json::from_value(proved["proof"].clone()).map_err(err)?;
    let other = provision(10, 0)?; // another set: the pledge is not in it
    let p = protocol(cache, seed)?;
    let honest = verify(p, acc, &wire, "nonce-1")?;
    let replay = verify(p, acc, &wire, "nonce-2")?;
    let wrong_set = verify(p, other["acc"].as_str().unwrap(), &wire, "nonce-1")?;
    Ok(json!({
        "valid": honest["valid"] == true && replay["valid"] == false && wrong_set["valid"] == false,
        "honest_accepted": honest["valid"],
        "replay_rejected": replay["valid"] == false,
        "wrong_set_rejected": wrong_set["valid"] == false,
        "prove_ms": proved["ms"],
        "verify_ms": honest["ms"],
        "proof_bytes": proved["proof_bytes"],
    }))
}

// ---------- wire format of a proof ----------

// cpsnarks-set has no serialization, so the proof is taken apart field by field.
// RSA-group elements and integers as hex, curve objects via arkworks.
#[derive(Serialize, Deserialize)]
struct WireProof {
    c_e_q: String,      // Pedersen commitment to e (part of the statement)
    c_e: String,        // commitment to e in the RSA group
    root: [String; 12], // c_w c_r | alpha1..4 | s_e s_r s_r_2 s_r_3 s_beta s_delta
    modeq: [String; 5], // alpha1 alpha2 | s_e s_r s_r_q
    range: String,      // LegoGroth16 range proof
}

impl WireProof {
    fn encode(c_e_q: &G1Projective, p: &MembershipProof) -> WireProof {
        let (r1, r2, r3) = (&p.proof_root.message1, &p.proof_root.message2, &p.proof_root.message3);
        let (m1, m2) = (&p.proof_modeq.message1, &p.proof_modeq.message2);
        WireProof {
            c_e_q: ark_hex(c_e_q),
            c_e: elem_hex(&p.c_e),
            root: [
                elem_hex(&r1.c_w), elem_hex(&r1.c_r),
                elem_hex(&r2.alpha1), elem_hex(&r2.alpha2), elem_hex(&r2.alpha3), elem_hex(&r2.alpha4),
                int_hex(&r3.s_e), int_hex(&r3.s_r), int_hex(&r3.s_r_2),
                int_hex(&r3.s_r_3), int_hex(&r3.s_beta), int_hex(&r3.s_delta),
            ],
            modeq: [
                elem_hex(&m1.alpha1), ark_hex(&m1.alpha2),
                int_hex(&m2.s_e), int_hex(&m2.s_r), ark_hex(&m2.s_r_q),
            ],
            range: ark_hex(&p.proof_hash_to_prime),
        }
    }

    fn decode(&self) -> R<(G1Projective, MembershipProof)> {
        let [c_w, c_r, a1, a2, a3, a4, s_e, s_r, s_r_2, s_r_3, s_beta, s_delta] = &self.root;
        let [m_a1, m_a2, m_s_e, m_s_r, m_s_r_q] = &self.modeq;
        let proof = MembershipProof {
            c_e: hex_elem(&self.c_e)?,
            proof_root: root::Proof {
                message1: root::Message1 { c_w: hex_elem(c_w)?, c_r: hex_elem(c_r)? },
                message2: root::Message2 {
                    alpha1: hex_elem(a1)?, alpha2: hex_elem(a2)?,
                    alpha3: hex_elem(a3)?, alpha4: hex_elem(a4)?,
                },
                message3: root::Message3 {
                    s_e: hex_int(s_e)?, s_r: hex_int(s_r)?, s_r_2: hex_int(s_r_2)?,
                    s_r_3: hex_int(s_r_3)?, s_beta: hex_int(s_beta)?, s_delta: hex_int(s_delta)?,
                },
            },
            proof_modeq: modeq::Proof {
                message1: modeq::Message1 { alpha1: hex_elem(m_a1)?, alpha2: hex_ark(m_a2)? },
                message2: modeq::Message2 { s_e: hex_int(m_s_e)?, s_r: hex_int(m_s_r)?, s_r_q: hex_ark(m_s_r_q)? },
            },
            proof_hash_to_prime: hex_ark(&self.range)?,
        };
        Ok((hex_ark(&self.c_e_q)?, proof))
    }

    // ponytail: size if packed as bytes (hex length / 2); the JSON on the wire is ~2x this.
    fn raw_bytes(&self) -> usize {
        let all = [&self.c_e_q, &self.c_e, &self.range].into_iter().chain(&self.root).chain(&self.modeq);
        all.map(|s| (s.len() + 1) / 2).sum()
    }
}

// ---------- hex helpers ----------

fn bytes_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn hex_bytes(s: &str) -> R<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return Err("bad hex".into());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(err)).collect()
}
fn int_hex(i: &Integer) -> String {
    i.to_string_radix(16) // may start with '-': responses can be negative
}
fn hex_int(s: &str) -> R<Integer> {
    Integer::from_str_radix(s, 16).map_err(err)
}
fn elem_hex(e: &Elem) -> String {
    int_hex(&Integer::from_digits(&Rsa2048::elem_to_bytes(e), Order::MsfBe))
}
fn hex_elem(s: &str) -> R<Elem> {
    Ok(Rsa2048::elem(hex_int(s)?))
}
fn ark_hex<T: CanonicalSerialize>(t: &T) -> String {
    let mut b = Vec::new();
    t.serialize(&mut b).expect("serialize to Vec cannot fail");
    bytes_hex(&b)
}
fn hex_ark<T: CanonicalDeserialize>(s: &str) -> R<T> {
    T::deserialize(&hex_bytes(s)?[..]).map_err(err)
}

// This process's peak resident memory in KiB (VmHWM, Linux; 0 elsewhere).
fn peak_rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        })
        .unwrap_or(0)
}

// Milliseconds with microsecond resolution (whole ms is too coarse for ~30 ms verifies).
fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

// ---------- main loop ----------

#[derive(Deserialize, Default)]
#[serde(default)]
struct Req {
    op: String,
    n: usize,
    keep: usize,
    seed: String,
    acc: String,
    e: String,
    w: String,
    ctx: String,
    proof: Option<WireProof>,
}

fn handle(line: &str, cache: &mut Option<(String, Membership)>) -> R<Value> {
    let req: Req = serde_json::from_str(line).map_err(|e| format!("bad json: {e}"))?;
    match req.op.as_str() {
        "provision" => provision(req.n, req.keep),
        "prove" => prove(protocol(cache, &req.seed)?, &req.acc, &req.e, &req.w, &req.ctx),
        "verify" => {
            let proof = req.proof.as_ref().ok_or("missing proof")?;
            verify(protocol(cache, &req.seed)?, &req.acc, proof, &req.ctx)
        }
        "demo" => demo(cache),
        "rss" => Ok(json!({"peak_rss_kb": peak_rss_kb()})),
        "setup" => protocol(cache, &req.seed).map(|_| json!({})),
        op => Err(format!("unknown op {op:?}")),
    }
}

fn main() {
    let mut cache = None;
    for line in std::io::stdin().lines() {
        let line = line.expect("stdin closed");
        // A bad request gets an error answer, never a dead helper: Go must always get a reply.
        let reply = match catch_unwind(AssertUnwindSafe(|| handle(&line, &mut cache))) {
            Ok(Ok(mut v)) => {
                v["ok"] = json!(true);
                v
            }
            Ok(Err(e)) => json!({"ok": false, "err": e}),
            Err(_) => json!({"ok": false, "err": "panic, see stderr"}),
        };
        println!("{reply}");
    }
}
