//! Measurement probe (no verifier uses it): cost of the per-verification
//! infrastructure setup of the Gateway's native verifier against an EVM RPC
//! endpoint, as done today (`EvmRegistryReader::connect`: new Tokio runtime,
//! new provider, `eth_chainId`) versus reusing one reader and repeating only
//! the chain-id check, plus the read-only artifact store opening.
//!
//!   RPC_URL=http://127.0.0.1:8545 CHAIN_ID=31337 ARTIFACT_DIR=DIR \
//!     cargo run --release --example verifier_setup_probe -- --reps 200 --out OUT.csv
use std::fs::File;
use std::io::Write;
use std::time::Instant;

use ark_bn254::Bn254;
use delegation::delegation::local::file_public_artifact_store::FilePublicArtifactStore;
use delegation::delegation::trust::evm::evm_registry_reader::EvmRegistryReader;

const ZERO: &str = "0x0000000000000000000000000000000000000001";

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let arg = |n: &str| args.iter().position(|a| a == n).and_then(|i| args.get(i + 1)).cloned();
    let reps: usize = arg("--reps").map(|s| s.parse().unwrap()).unwrap_or(200);
    let out = arg("--out").ok_or("--out OUT.csv")?;
    let rpc = std::env::var("RPC_URL").map_err(|_| "RPC_URL")?;
    let chain: u64 = std::env::var("CHAIN_ID").map_err(|_| "CHAIN_ID")?.parse().map_err(|_| "CHAIN_ID")?;
    let dir = std::env::var("ARTIFACT_DIR").map_err(|_| "ARTIFACT_DIR")?;
    let mut csv = File::create(out).map_err(|e| e.to_string())?;
    writeln!(csv, "arm,rep,us").unwrap();
    let reused = EvmRegistryReader::connect(&rpc, ZERO, ZERO, ZERO, chain)?;
    for rep in 0..(reps + 10) {
        let t = Instant::now();
        let r = EvmRegistryReader::connect(&rpc, ZERO, ZERO, ZERO, chain)?;
        drop(r);
        let connect = t.elapsed().as_secs_f64() * 1e6;
        let t = Instant::now();
        reused.verify_chain_id()?;
        let check = t.elapsed().as_secs_f64() * 1e6;
        let t = Instant::now();
        let s = FilePublicArtifactStore::<Bn254>::open_read_only(&dir)?;
        drop(s);
        let store = t.elapsed().as_secs_f64() * 1e6;
        if rep >= 10 {
            for (arm, us) in [("connect_per_verification", connect), ("reuse_chain_id_check", check), ("artifact_store_open", store)] {
                writeln!(csv, "{arm},{},{us:.1}", rep - 10).unwrap();
            }
        }
    }
    Ok(())
}
