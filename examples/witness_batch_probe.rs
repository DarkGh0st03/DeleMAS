//! Isolated probe (NOT used by any verifier): cost of verifying k membership
//! witnesses of ONE accumulator individually, as DeleMAS does today
//! (`AccumulatorVerifier::verify_accumulator_witnesses`, one two-pairing
//! check and one G2 scalar multiplication per witness), versus a randomized
//! batch check of the same equations (small-exponent batching).
//!
//! Individual check (vb_accumulator, positive.rs): for each i
//!     e(w_i, y_i*P~ + Q~) == e(V, P~)
//! Batch with independent random 128-bit r_i:
//!     e( sum r_i*y_i*w_i - (sum r_i)*V , P~ ) * e( sum r_i*w_i , Q~ ) == 1
//! If any single equation fails, the batch accepts with probability at most
//! 2^-128 over the choice of the r_i (Bellare, Garay, Rabin, EUROCRYPT 1998).
//! Witnesses are deserialized (with the library's subgroup validation) in
//! both arms; the probe reports that cost separately.
//!
//!   cargo run --release --example witness_batch_probe -- --out OUT.csv [--reps 30] [--ks 1,2,4,8,16,32,64,130]
//!
//! It also asserts, for every k, that the batch rejects a wrong element and
//! a wrong witness, and accepts the valid set.

use std::fs::File;
use std::io::Write;
use std::time::Instant;

use ark_bn254::{Bn254, Fr, G1Affine, G1Projective};
use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup, VariableBaseMSM};
use ark_std::Zero;
use ark_std::rand::rngs::StdRng;
use ark_std::rand::{RngCore, SeedableRng};
use vb_accumulator::prelude::{Accumulator, Keypair, MembershipWitness, PositiveAccumulator, SetupParams};

use delegation::delegation::accumulator::accumulator_manager::AccumulatorManager;
use delegation::delegation::accumulator::accumulator_utils::AccumulatorUtils;

type E = Bn254;

fn individual(v: &G1Affine, ys: &[Fr], ws: &[G1Affine], pk: &vb_accumulator::prelude::PublicKey<E>, params: &SetupParams<E>) -> bool {
    let acc = PositiveAccumulator::<G1Affine>::from_accumulated(*v);
    ys.iter().zip(ws).all(|(y, w)| acc.verify_membership(y, &MembershipWitness(*w), pk, params))
}

fn batch(v: &G1Affine, ys: &[Fr], ws: &[G1Affine], pk: &vb_accumulator::prelude::PublicKey<E>, params: &SetupParams<E>, rng: &mut StdRng) -> bool {
    let rs: Vec<Fr> = ys.iter().map(|_| {
        let mut b = [0u8; 16];
        rng.fill_bytes(&mut b);
        Fr::from(u128::from_le_bytes(b))
    }).collect();
    let r_sum: Fr = rs.iter().sum();
    let ry: Vec<Fr> = rs.iter().zip(ys).map(|(r, y)| *r * y).collect();
    let mut bases = ws.to_vec();
    bases.push(*v);
    let mut scalars = ry;
    scalars.push(-r_sum);
    let a = G1Projective::msm(&bases, &scalars).expect("lengths").into_affine();
    let b = G1Projective::msm(ws, &rs).expect("lengths").into_affine();
    E::multi_pairing([a, b], [params.P_tilde, pk.0]).is_zero()
}

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let arg = |n: &str| args.iter().position(|a| a == n).and_then(|i| args.get(i + 1)).cloned();
    let out = arg("--out").ok_or("--out OUT.csv")?;
    let reps: usize = arg("--reps").map(|s| s.parse().unwrap()).unwrap_or(30);
    let warmup: usize = 3;
    let ks: Vec<usize> = arg("--ks").unwrap_or_else(|| "1,2,4,8,16,32,64,130".into()).split(',').map(|s| s.parse().unwrap()).collect();
    let mut rng = StdRng::seed_from_u64(20261215);
    let params = SetupParams::<E>::generate_using_rng(&mut rng);
    let keypair = Keypair::<E>::generate_using_rng(&mut rng, &params);
    let mut csv = File::create(&out).map_err(|e| e.to_string())?;
    writeln!(csv, "k,rep,arm,us").unwrap();
    for &k in &ks {
        let elements: Vec<String> = (0..k).map(|i| format!("permission:read_file:gitea://bench/files/m{i:03}.ts")).collect();
        let scalars: Vec<Fr> = elements.iter().map(|e| AccumulatorUtils::<E>::element_scalar(e)).collect();
        let mut manager = AccumulatorManager::<E>::new(&keypair.secret_key, &params);
        manager.add_elements(scalars.clone())?;
        let encoded = manager.compute_witnesses(&scalars)?;
        let v: PositiveAccumulator<G1Affine> = AccumulatorUtils::<E>::deserialize(&manager.clone_accumulator()?)?;
        let v = *v.value();
        // correctness of the batch equation (asserted, never measured)
        let ws: Vec<G1Affine> = encoded.iter().map(|w| AccumulatorUtils::<E>::deserialize::<MembershipWitness<G1Affine>>(w).map(|x| x.0)).collect::<Result<_, _>>()?;
        assert!(individual(&v, &scalars, &ws, &keypair.public_key, &params));
        assert!(batch(&v, &scalars, &ws, &keypair.public_key, &params, &mut rng), "valid set rejected");
        let mut wrong_element = scalars.clone();
        wrong_element[k - 1] = AccumulatorUtils::<E>::element_scalar("permission:delete_file:gitea://elsewhere");
        assert!(!batch(&v, &wrong_element, &ws, &keypair.public_key, &params, &mut rng), "wrong element accepted");
        let mut wrong_witness = ws.clone();
        wrong_witness[0] = (wrong_witness[0].into_group() + G1Affine::generator()).into_affine();
        assert!(!batch(&v, &scalars, &wrong_witness, &keypair.public_key, &params, &mut rng), "wrong witness accepted");
        for rep in 0..(warmup + reps) {
            let t = Instant::now();
            let ws: Vec<G1Affine> = encoded.iter().map(|w| AccumulatorUtils::<E>::deserialize::<MembershipWitness<G1Affine>>(w).map(|x| x.0)).collect::<Result<_, _>>()?;
            let deser = t.elapsed().as_secs_f64() * 1e6;
            let t = Instant::now();
            assert!(individual(&v, &scalars, &ws, &keypair.public_key, &params));
            let ind = t.elapsed().as_secs_f64() * 1e6;
            let t = Instant::now();
            assert!(batch(&v, &scalars, &ws, &keypair.public_key, &params, &mut rng));
            let bat = t.elapsed().as_secs_f64() * 1e6;
            if rep >= warmup {
                for (arm, us) in [("deserialize", deser), ("individual", ind), ("batch", bat)] {
                    writeln!(csv, "{k},{},{arm},{us:.1}", rep - warmup).unwrap();
                }
            }
        }
        eprintln!("k={k} done");
    }
    Ok(())
}
