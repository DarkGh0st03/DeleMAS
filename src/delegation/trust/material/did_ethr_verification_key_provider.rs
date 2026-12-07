use crate::delegation::trust::material::verification_key_provider::VerificationKeyProvider;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use josekit::jwk::Jwk;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashSet;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

/// Upper bound of a resolver service response (a DID Document is ~1 KiB).
const MAX_SERVICE_RESPONSE: u64 = 256 * 1024;

/// Persistent resolver service (blockchain/did-client/resolver-service.mjs):
/// the SAME did-resolver/ethr-did-resolver code, loaded once, reached over an
/// owner-private Unix socket. It caches nothing between requests.
#[derive(Clone)]
struct ResolverService {
    socket: PathBuf,
    token: String,
    timeout: Duration,
}

/// Resolves Ed25519 assertion keys from a did:ethr DID Document by invoking the
/// official JavaScript `ethr-did-resolver` adapter shipped in `blockchain/did-client`.
///
/// This keeps ERC-1056 event reconstruction out of the Rust verifier while still
/// making the DID registry the source of truth for presentation/status signatures.
pub struct DidEthrVerificationKeyProvider {
    node_executable: String,
    resolver_script: PathBuf,
    rpc_url: String,
    registry_address: String,
    chain_id: u64,
    service: Option<ResolverService>,
}

impl DidEthrVerificationKeyProvider {
    pub fn new(
        resolver_script: impl Into<PathBuf>,
        rpc_url: impl Into<String>,
        registry_address: impl Into<String>,
        chain_id: u64,
    ) -> Self {
        Self {
            node_executable: String::from("node"),
            resolver_script: resolver_script.into(),
            rpc_url: rpc_url.into(),
            registry_address: registry_address.into(),
            chain_id,
            service: None,
        }
    }

    /// Resolve through the persistent resolver service instead of starting a
    /// Node process per resolution. Selected by trusted configuration at start;
    /// there is no fallback to the one-shot script: any service error fails
    /// the resolution (and therefore the verification).
    pub fn with_resolver_service(
        mut self,
        socket: impl Into<PathBuf>,
        token: impl Into<String>,
        timeout: Duration,
    ) -> Self {
        self.service = Some(ResolverService {
            socket: socket.into(),
            token: token.into(),
            timeout,
        });
        self
    }

    /// Trusted environment selection, shared by the Gateway verifier and the
    /// wallets: `<PREFIX>_DID_RESOLVER_SOCKET` and `<PREFIX>_DID_RESOLVER_TOKEN`
    /// both set selects the service; neither set keeps the one-shot script;
    /// only one of them set is a configuration error.
    pub fn with_resolver_service_from_env(self, prefix: &str) -> Result<Self, String> {
        let socket = std::env::var(format!("{prefix}_DID_RESOLVER_SOCKET")).ok();
        let token = std::env::var(format!("{prefix}_DID_RESOLVER_TOKEN")).ok();
        match (socket, token) {
            (None, None) => Ok(self),
            (Some(socket), Some(token)) if socket.starts_with('/') && token.len() >= 16 => {
                Ok(self.with_resolver_service(socket, token, Duration::from_secs(10)))
            }
            _ => Err(format!(
                "Incomplete or invalid {prefix}_DID_RESOLVER_SOCKET/{prefix}_DID_RESOLVER_TOKEN configuration"
            )),
        }
    }

    fn resolve_document(&self, identity_id: &str) -> Result<DidDocument, String> {
        match &self.service {
            Some(service) => Self::resolve_via_service(service, identity_id),
            None => self.resolve_via_process(identity_id),
        }
    }

    fn resolve_via_service(
        service: &ResolverService,
        identity_id: &str,
    ) -> Result<DidDocument, String> {
        let fail = |what: &str| format!("did:ethr resolver service {what} for {identity_id}");
        let mut stream =
            UnixStream::connect(&service.socket).map_err(|_| fail("unavailable"))?;
        stream
            .set_read_timeout(Some(service.timeout))
            .and_then(|_| stream.set_write_timeout(Some(service.timeout)))
            .map_err(|_| fail("unavailable"))?;
        let request = serde_json::json!({"token": service.token, "did": identity_id});
        stream
            .write_all(request.to_string().as_bytes())
            .and_then(|_| stream.shutdown(std::net::Shutdown::Write))
            .map_err(|_| fail("unavailable"))?;
        let mut bytes = Vec::new();
        (&mut stream)
            .take(MAX_SERVICE_RESPONSE + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| fail("timed out or failed"))?;
        if bytes.is_empty() || bytes.len() as u64 > MAX_SERVICE_RESPONSE {
            return Err(fail("returned an empty or oversized response"));
        }
        let response: ServiceResponse =
            serde_json::from_slice(&bytes).map_err(|_| fail("returned a malformed response"))?;
        match response {
            ServiceResponse { ok: true, document: Some(document), .. } => {
                serde_json::from_value::<DidDocument>(document).map_err(|err| {
                    format!("Could not parse DID Document returned for {identity_id} [{err}]")
                })
            }
            ServiceResponse { error, .. } => Err(format!(
                "did:ethr resolver failed for {identity_id}: {}",
                error.unwrap_or_else(|| String::from("no document"))
            )),
        }
    }

    pub fn with_node_executable(mut self, node_executable: impl Into<String>) -> Self {
        self.node_executable = node_executable.into();
        self
    }

    fn resolve_via_process(&self, identity_id: &str) -> Result<DidDocument, String> {
        let output = Command::new(&self.node_executable)
            .arg(&self.resolver_script)
            .env("RPC_URL", &self.rpc_url)
            .env("REGISTRY_ADDRESS", &self.registry_address)
            .env("CHAIN_ID", self.chain_id.to_string())
            .env("DID", identity_id)
            .output()
            .map_err(|err| {
                format!(
                    "Could not launch did:ethr resolver {} [{err}]",
                    self.resolver_script.display()
                )
            })?;

        if !output.status.success() {
            return Err(format!(
                "did:ethr resolver failed for {identity_id}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }

        serde_json::from_slice::<DidDocument>(&output.stdout).map_err(|err| {
            format!(
                "Could not parse DID Document returned for {identity_id} [{err}]. stdout={}",
                String::from_utf8_lossy(&output.stdout).trim()
            )
        })
    }

    fn jwk_from_method(method: &VerificationMethod) -> Result<Jwk, String> {
        if let Some(public_jwk) = &method.public_key_jwk {
            let kty = public_jwk
                .get("kty")
                .and_then(Value::as_str)
                .ok_or_else(|| String::from("DID publicKeyJwk has no kty"))?;
            let crv = public_jwk
                .get("crv")
                .and_then(Value::as_str)
                .ok_or_else(|| String::from("DID publicKeyJwk has no crv"))?;
            let x = public_jwk
                .get("x")
                .and_then(Value::as_str)
                .ok_or_else(|| String::from("DID publicKeyJwk has no x"))?;

            if kty != "OKP" || crv != "Ed25519" {
                return Err(format!(
                    "Unsupported DID verification key type {kty}/{crv}; expected OKP/Ed25519"
                ));
            }

            return build_public_ed25519_jwk(x);
        }

        let multibase_key = method.public_key_multibase.as_ref().ok_or_else(|| {
            String::from(
                "Ed25519 DID verification method has neither publicKeyJwk nor publicKeyMultibase",
            )
        })?;

        let (_, decoded) = multibase::decode(multibase_key).map_err(|err| {
            format!("Could not decode DID publicKeyMultibase {multibase_key} [{err}]")
        })?;

        let raw_key: &[u8] = match decoded.as_slice() {
            // Ed25519 multicodec prefix 0xed 0x01.
            [0xed, 0x01, rest @ ..] if rest.len() == 32 => rest,
            bytes if bytes.len() == 32 => bytes,
            bytes => {
                return Err(format!(
                    "Resolved Ed25519 key has unexpected decoded length {}",
                    bytes.len()
                ));
            }
        };

        build_public_ed25519_jwk(&URL_SAFE_NO_PAD.encode(raw_key))
    }

    fn is_ed25519_method(method: &VerificationMethod) -> bool {
        if method.method_type == "Ed25519VerificationKey2020" {
            return true;
        }

        if method.method_type != "JsonWebKey2020" {
            return false;
        }

        method
            .public_key_jwk
            .as_ref()
            .and_then(Value::as_object)
            .is_some_and(|jwk| {
                jwk.get("kty").and_then(Value::as_str) == Some("OKP")
                    && jwk.get("crv").and_then(Value::as_str) == Some("Ed25519")
            })
    }

    fn select_assertion_key(document: &DidDocument) -> Result<Jwk, String> {
        let mut assertion_ids = HashSet::new();
        let mut candidates = Vec::new();

        for assertion in &document.assertion_method {
            match assertion {
                AssertionMethod::Reference(id) => {
                    assertion_ids.insert(id.clone());
                }
                AssertionMethod::Embedded(method) if Self::is_ed25519_method(method) => {
                    candidates.push(Self::jwk_from_method(method)?);
                }
                AssertionMethod::Embedded(_) => {}
            }
        }

        for method in &document.verification_method {
            if !assertion_ids.contains(&method.id) {
                continue;
            }
            if Self::is_ed25519_method(method) {
                candidates.push(Self::jwk_from_method(method)?);
            }
        }

        match candidates.len() {
            1 => Ok(candidates.remove(0)),
            0 => Err(format!(
                "DID Document {} has no Ed25519 assertionMethod",
                document.id
            )),
            count => Err(format!(
                "DID Document {} has {count} active Ed25519 assertion methods; the PoC profile requires exactly one",
                document.id
            )),
        }
    }
}

impl VerificationKeyProvider for DidEthrVerificationKeyProvider {
    fn get_verification_key(&self, identity_id: &str) -> Result<Jwk, String> {
        // Resolve on every authorization path so ERC-1056 key rotation/revocation
        // takes effect immediately instead of being hidden by a long-lived cache.
        let document = self.resolve_document(identity_id)?;
        if document.id != identity_id {
            return Err(format!(
                "Resolved DID Document id {} does not match requested identity {identity_id}",
                document.id
            ));
        }

        Self::select_assertion_key(&document)
    }
}

fn build_public_ed25519_jwk(x: &str) -> Result<Jwk, String> {
    let mut jwk = Jwk::new("OKP");
    jwk.set_parameter("crv", Some(Value::String(String::from("Ed25519"))))
        .map_err(|err| format!("Could not set Ed25519 JWK crv [{err}]"))?;
    jwk.set_parameter("x", Some(Value::String(x.to_string())))
        .map_err(|err| format!("Could not set Ed25519 JWK x [{err}]"))?;
    Ok(jwk)
}

#[derive(Debug, Deserialize)]
struct ServiceResponse {
    ok: bool,
    #[serde(default)]
    document: Option<Value>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DidDocument {
    id: String,
    #[serde(rename = "verificationMethod", default)]
    verification_method: Vec<VerificationMethod>,
    #[serde(rename = "assertionMethod", default)]
    assertion_method: Vec<AssertionMethod>,
}

#[derive(Debug, Deserialize)]
struct VerificationMethod {
    id: String,
    #[serde(rename = "type")]
    method_type: String,
    #[serde(rename = "publicKeyMultibase")]
    public_key_multibase: Option<String>,
    #[serde(rename = "publicKeyJwk")]
    public_key_jwk: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AssertionMethod {
    Reference(String),
    Embedded(VerificationMethod),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_authorized_ed25519_multibase_key() -> Result<(), String> {
        let raw = [7u8; 32];
        let multibase_key = multibase::encode(multibase::Base::Base58Btc, raw);
        let document: DidDocument = serde_json::from_value(serde_json::json!({
            "id": "did:ethr:0x7a69:0x0000000000000000000000000000000000000001",
            "verificationMethod": [{
                "id": "did:ethr:0x7a69:0x0000000000000000000000000000000000000001#delegate-1",
                "type": "Ed25519VerificationKey2020",
                "controller": "did:ethr:0x7a69:0x0000000000000000000000000000000000000001",
                "publicKeyMultibase": multibase_key
            }],
            "assertionMethod": [
                "did:ethr:0x7a69:0x0000000000000000000000000000000000000001#delegate-1"
            ]
        }))
        .map_err(|err| err.to_string())?;

        let jwk = DidEthrVerificationKeyProvider::select_assertion_key(&document)?;
        let value = serde_json::to_value(jwk).map_err(|err| err.to_string())?;
        assert_eq!(value["kty"], "OKP");
        assert_eq!(value["crv"], "Ed25519");
        assert_eq!(value["x"], URL_SAFE_NO_PAD.encode(raw));
        Ok(())
    }

    #[test]
    fn ignores_ed25519_key_not_authorized_for_assertion() -> Result<(), String> {
        let raw = [9u8; 32];
        let document: DidDocument = serde_json::from_value(serde_json::json!({
            "id": "did:example:1",
            "verificationMethod": [{
                "id": "did:example:1#delegate-1",
                "type": "Ed25519VerificationKey2020",
                "controller": "did:example:1",
                "publicKeyMultibase": multibase::encode(multibase::Base::Base58Btc, raw)
            }],
            "assertionMethod": []
        }))
        .map_err(|err| err.to_string())?;

        assert!(DidEthrVerificationKeyProvider::select_assertion_key(&document).is_err());
        Ok(())
    }

    /// A one-connection fake resolver service answering with `reply`
    /// (after `delay`), returning the request it received.
    fn fake_service(
        reply: &'static str,
        delay: std::time::Duration,
    ) -> (std::path::PathBuf, std::thread::JoinHandle<String>) {
        let dir = std::env::temp_dir().join(format!(
            "did-svc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            std::io::Read::read_to_string(&mut stream, &mut request).unwrap();
            std::thread::sleep(delay);
            let _ = std::io::Write::write_all(&mut stream, reply.as_bytes());
            request
        });
        (path, handle)
    }

    const DOC: &str = r#"{"ok":true,"document":{"id":"did:example:1","verificationMethod":[{"id":"did:example:1#k","type":"Ed25519VerificationKey2020","controller":"did:example:1","publicKeyMultibase":"z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"}],"assertionMethod":["did:example:1#k"]}}"#;

    fn provider(path: &std::path::Path, timeout_ms: u64) -> DidEthrVerificationKeyProvider {
        DidEthrVerificationKeyProvider::new("/nonexistent.mjs", "http://x", "0x0", 1)
            .with_resolver_service(path, "token-0123456789abcdef", std::time::Duration::from_millis(timeout_ms))
    }

    #[test]
    fn service_resolves_and_keeps_assertion_key_selection() -> Result<(), String> {
        let (path, handle) = fake_service(DOC, std::time::Duration::ZERO);
        let jwk = provider(&path, 2000).get_verification_key("did:example:1")?;
        let request = handle.join().unwrap();
        assert!(request.contains("\"did\":\"did:example:1\""));
        assert!(request.contains("token-0123456789abcdef"));
        assert_eq!(serde_json::to_value(jwk).unwrap()["crv"], "Ed25519");
        Ok(())
    }

    #[test]
    fn service_document_for_another_did_is_rejected() {
        let (path, _h) = fake_service(DOC, std::time::Duration::ZERO);
        assert!(provider(&path, 2000).get_verification_key("did:example:2").is_err());
    }

    #[test]
    fn service_failures_fail_closed() {
        for reply in [
            r#"{"ok":false,"error":"DID resolution failed"}"#,
            r#"{"ok":true}"#,
            "not json",
            "",
            r#"{"ok":true,"document":{"id":"did:example:1","verificationMethod":[],"assertionMethod":[]}}"#,
        ] {
            let (path, _h) = fake_service(reply, std::time::Duration::ZERO);
            assert!(provider(&path, 2000).get_verification_key("did:example:1").is_err(), "{reply}");
        }
        // Timeout: the service answers after the client deadline.
        let (path, _h) = fake_service(DOC, std::time::Duration::from_millis(600));
        assert!(provider(&path, 200).get_verification_key("did:example:1").is_err());
        // Unavailable: no service listening.
        assert!(provider(std::path::Path::new("/nonexistent/s.sock"), 200)
            .get_verification_key("did:example:1").is_err());
    }

    #[test]
    fn env_selection_requires_both_socket_and_token() {
        let base = || DidEthrVerificationKeyProvider::new("/x.mjs", "http://x", "0x0", 1);
        // SAFETY-free: the prefix is unique to this test.
        unsafe {
            std::env::set_var("T1_DID_RESOLVER_SOCKET", "/tmp/s.sock");
            std::env::remove_var("T1_DID_RESOLVER_TOKEN");
        }
        assert!(base().with_resolver_service_from_env("T1").is_err());
        assert!(base().with_resolver_service_from_env("T2_UNSET").is_ok_and(|p| p.service.is_none()));
    }
}
