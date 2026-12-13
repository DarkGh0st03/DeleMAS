//! Writes representative DeleMAS credentials and a presentation in the
//! VCDM-aligned profile, for the development-time JSON-LD validation in
//! tools/jsonld-validation (never used by the authorization path).
//!
//! Usage: cargo run --example w3c_profile_samples -- <out-dir>
//!
//! Output: root-vc.json, child-vc.json, grandchild-vc.json (two ancestors),
//! vp.json (payload of the holder-signed JWS: a VerifiablePresentation with
//! the selectively disclosed grandchild).

use ark_bn254::Bn254;
use delegation::delegation::authorization::operation::Operation;
use delegation::delegation::authorization::permission::Permission;
use delegation::delegation::credentials::delegation::delegation_credential::DelegationCredential;
use delegation::delegation::credentials::generic::verifiable_presentation::VerifiablePresentation;
use delegation::delegation::issuance::delegation_issuer::DelegationIssuer;
use delegation::delegation::issuance::issuer_trait::Issuer;
use delegation::delegation::status::model::bitstring_status_list_entry::BitstringStatusListEntry;
use std::path::PathBuf;
use std::time::Duration;

const BASE: &str = "gitea://gitea.local/thesis/iam-console/branches/feature%2Fw3c";

fn p(kind: &str, path: &str, op: Operation) -> Permission {
    Permission::new(format!("{BASE}/{kind}/{path}"), op).expect("permission")
}

fn status(i: u64) -> BitstringStatusListEntry {
    BitstringStatusListEntry::revocation(
        None,
        i.to_string(),
        String::from("https://status.example/lists/revocation-1"),
    )
    .expect("status")
}

fn issuer(id: &str) -> Result<DelegationIssuer<Bn254>, String> {
    let mut issuer = DelegationIssuer::<Bn254>::new(id.to_string())?;
    issuer.bind_accumulator_material_version(1)?;
    Ok(issuer)
}

fn main() -> Result<(), String> {
    let out = PathBuf::from(std::env::args().nth(1).ok_or("usage: <out-dir>")?);
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    let engineer = issuer("did:ethr:0x7a69:0x00000000000000000000000000000000000000e1")?;
    let orchestrator = issuer("did:ethr:0x7a69:0x00000000000000000000000000000000000000a1")?;
    let backend = issuer("did:ethr:0x7a69:0x00000000000000000000000000000000000000b1")?;
    let helper = issuer("did:ethr:0x7a69:0x00000000000000000000000000000000000000c1")?;
    let hour = Duration::from_secs(3600);

    let root = engineer.issue_delegation_verifiable_credential(
        "urn:delegation:sample:root".into(),
        status(21),
        orchestrator.holder_id().clone(),
        hour,
        vec![
            p("directories", "src", Operation::ReadFile),
            p("files", "src/server/users.js", Operation::UpdateFile),
            p("files", "test/suspension.test.js", Operation::CreateFile),
        ],
        None,
    )?;
    let child = orchestrator.issue_delegation_verifiable_credential(
        "urn:delegation:sample:child".into(),
        status(22),
        backend.holder_id().clone(),
        hour,
        vec![
            p("files", "src/server/users.js", Operation::ReadFile),
            p("files", "src/server/store.js", Operation::ReadFile),
            p("files", "src/server/users.js", Operation::UpdateFile),
        ],
        Some(root.clone()),
    )?;
    let grandchild = backend.issue_delegation_verifiable_credential(
        "urn:delegation:sample:grandchild".into(),
        status(23),
        helper.holder_id().clone(),
        hour,
        vec![
            p("files", "src/server/store.js", Operation::ReadFile),
            p("files", "src/server/users.js", Operation::UpdateFile),
        ],
        Some(child.clone()),
    )?;
    let vp = VerifiablePresentation::<DelegationCredential>::from_verifiable_credential(
        grandchild.clone(),
        vec![p("files", "src/server/users.js", Operation::UpdateFile)],
        helper.holder_id().clone(),
        String::from("cloud-access-gateway"),
        String::from("sample-challenge-0123456789abcdef"),
    )?;
    for (name, value) in [
        ("root-vc.json", serde_json::to_value(&root)),
        ("child-vc.json", serde_json::to_value(&child)),
        ("grandchild-vc.json", serde_json::to_value(&grandchild)),
        ("vp.json", serde_json::to_value(&vp)),
    ] {
        let value = value.map_err(|e| e.to_string())?;
        std::fs::write(out.join(name), serde_json::to_string_pretty(&value).unwrap() + "\n")
            .map_err(|e| e.to_string())?;
    }
    println!("wrote samples to {}", out.display());
    Ok(())
}
