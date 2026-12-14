//! Membership verification of one accumulator with the implemented functions:
//! `AccumulatorVerifier::verify_accumulator_witnesses` (individual, reference)
//! and `verify_accumulator_witnesses_batch` (randomized batch, experimental).
//!
//! Measures accepted sets and the rejection path, where the batch runs the
//! individual checks after a failed batch to report the same error:
//!
//! * `valid`: every witness valid (accepted by both);
//! * `invalid-first`: the first element does not match its witness;
//! * `invalid-last`: the last element does not match its witness.
//!
//!   cargo run --release --example membership_batch_probe -- --out OUT.csv [--reps 30] [--ms 2,5,9,17,33,65,129]
//!
//! `m` counts the witnesses checked against one accumulator value (a
//! credential's metadata witness plus its permission witnesses). Outcomes are
//! asserted, never timed: valid sets must be accepted and invalid sets
//! rejected by both modes with the same error.
use std::fs::File;
use std::io::{BufWriter, Write};
use std::time::Instant;

use ark_bn254::Bn254;
use ark_std::rand::SeedableRng;
use ark_std::rand::prelude::StdRng;
use vb_accumulator::prelude::{Keypair, SetupParams};

use delegation::delegation::accumulator::accumulator_manager::AccumulatorManager;
use delegation::delegation::accumulator::accumulator_utils::AccumulatorUtils;
use delegation::delegation::accumulator::accumulator_verifier::AccumulatorVerifier;

fn arg(name: &str, default: &str) -> String {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
        .unwrap_or_else(|| default.to_string())
}

fn fixture(m: usize) -> Result<(AccumulatorVerifier<Bn254>, Vec<String>, Vec<String>), String> {
    let mut rng = StdRng::from_entropy();
    let params = SetupParams::<Bn254>::generate_using_rng(&mut rng);
    let keypair = Keypair::<Bn254>::generate_using_rng(&mut rng, &params);
    let mut manager = AccumulatorManager::<Bn254>::new(&keypair.secret_key, &params);
    let elements: Vec<String> = (0..m)
        .map(|i| format!("permission:read_file:gitea://owner/repo/main/src/m{i}.ts"))
        .collect();
    let scalars = elements
        .iter()
        .map(|e| AccumulatorUtils::<Bn254>::element_scalar(e))
        .collect::<Vec<_>>();
    manager.add_elements(scalars.clone())?;
    let witnesses = manager.compute_witnesses(&scalars)?;
    let value = manager.clone_accumulator()?;
    let verifier = AccumulatorVerifier::new(value, keypair.public_key.clone(), params)?;
    Ok((verifier, witnesses, elements))
}

fn main() -> Result<(), String> {
    let out = arg("--out", "membership_batch_probe.csv");
    let reps: usize = arg("--reps", "30").parse().map_err(|e| format!("{e}"))?;
    let ms: Vec<usize> = arg("--ms", "2,5,9,17,33,65,129")
        .split(',')
        .map(|s| s.parse().map_err(|e| format!("{e}")))
        .collect::<Result<_, String>>()?;
    let mut file = BufWriter::new(File::create(&out).map_err(|e| e.to_string())?);
    writeln!(file, "m,case,mode,rep,us").map_err(|e| e.to_string())?;
    for &m in &ms {
        let (v, w, e) = fixture(m)?;
        let mut first = e.clone();
        first[0] = String::from("permission:read_file:gitea://owner/repo/main/other.ts");
        let mut last = e.clone();
        last[m - 1] = String::from("permission:read_file:gitea://owner/repo/main/other.ts");
        for (case, elements, valid) in [("valid", &e, true), ("invalid-first", &first, false), ("invalid-last", &last, false)] {
            let wr: Vec<&String> = w.iter().collect();
            let er: Vec<&String> = elements.iter().collect();
            let ind = v.verify_accumulator_witnesses(&w, elements);
            let bat = v.verify_accumulator_witnesses_batch(&wr, &er);
            assert_eq!(ind.is_ok(), valid, "individual outcome m={m} {case}");
            assert_eq!(bat, ind, "batch outcome differs m={m} {case}");
            for rep in 0..(reps + 3) {
                // alternate the order of the two modes; 3 warm-up repetitions
                let order = if rep % 2 == 0 { ["individual", "batch"] } else { ["batch", "individual"] };
                for mode in order {
                    let t = Instant::now();
                    let r = if mode == "individual" {
                        v.verify_accumulator_witnesses(&w, elements)
                    } else {
                        v.verify_accumulator_witnesses_batch(&wr, &er)
                    };
                    let us = t.elapsed().as_secs_f64() * 1e6;
                    assert_eq!(r.is_ok(), valid);
                    if rep >= 3 {
                        writeln!(file, "{m},{case},{mode},{},{us:.3}", rep - 3).map_err(|e| e.to_string())?;
                    }
                }
            }
        }
        eprintln!("m={m} done");
    }
    Ok(())
}
