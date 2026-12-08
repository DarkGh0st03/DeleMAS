//! Verification-scoped reuse of resolved verification keys.
//!
//! One `VerificationScopedKeyProvider` must be created for ONE verification
//! operation and dropped with it (the Gateway's native binding builds every
//! reader per verification). Within that operation, the first resolution of
//! an identity's key is reused by later lookups for the same identity: for
//! example, the issuer key that authenticates an accumulator commitment is
//! the same DID assertion key that then authenticates that issuer's Status
//! List credential. Key selection, network validation and fail-closed
//! behaviour are those of the wrapped provider; a failed resolution is not
//! remembered. It is not a cache across verifications: a long-lived verifier
//! must use the plain provider, which resolves every time.
use crate::delegation::trust::material::verification_key_provider::{
    VerificationKeyProvider, VerificationKeyProviderRef,
};
use josekit::jwk::Jwk;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

pub struct VerificationScopedKeyProvider {
    inner: VerificationKeyProviderRef,
    resolved: RefCell<HashMap<String, Jwk>>,
    reused: Cell<u64>,
}

impl VerificationScopedKeyProvider {
    pub fn new(inner: VerificationKeyProviderRef) -> Self {
        Self {
            inner,
            resolved: RefCell::new(HashMap::new()),
            reused: Cell::new(0),
        }
    }

    /// Lookups served from this operation's earlier resolution (measurement).
    pub fn reused(&self) -> u64 {
        self.reused.get()
    }
}

impl VerificationKeyProvider for VerificationScopedKeyProvider {
    fn get_verification_key(&self, identity_id: &str) -> Result<Jwk, String> {
        if let Some(key) = self.resolved.borrow().get(identity_id) {
            self.reused.set(self.reused.get() + 1);
            return Ok(key.clone());
        }
        let key = self.inner.get_verification_key(identity_id)?;
        self.resolved
            .borrow_mut()
            .insert(identity_id.to_string(), key.clone());
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::rc::Rc;

    struct Counting(Cell<u32>, bool);
    impl VerificationKeyProvider for Counting {
        fn get_verification_key(&self, identity_id: &str) -> Result<Jwk, String> {
            self.0.set(self.0.get() + 1);
            if self.1 {
                return Err(format!("unavailable {identity_id}"));
            }
            let mut jwk = Jwk::new("OKP");
            jwk.set_key_id(identity_id);
            Ok(jwk)
        }
    }

    #[test]
    fn reuses_within_one_operation_per_identity() {
        let inner = Rc::new(Counting(Cell::new(0), false));
        let scoped = VerificationScopedKeyProvider::new(inner.clone());
        let a1 = scoped.get_verification_key("did:a").unwrap();
        let a2 = scoped.get_verification_key("did:a").unwrap();
        let b = scoped.get_verification_key("did:b").unwrap();
        assert_eq!(a1.key_id(), a2.key_id());
        assert_eq!(b.key_id(), Some("did:b"));
        assert_eq!(inner.0.get(), 2);
        assert_eq!(scoped.reused(), 1);
        // A new operation resolves again (no cross-operation state).
        let next = VerificationScopedKeyProvider::new(inner.clone());
        next.get_verification_key("did:a").unwrap();
        assert_eq!(inner.0.get(), 3);
    }

    #[test]
    fn failures_are_not_remembered() {
        let inner = Rc::new(Counting(Cell::new(0), true));
        let scoped = VerificationScopedKeyProvider::new(inner.clone());
        assert!(scoped.get_verification_key("did:a").is_err());
        assert!(scoped.get_verification_key("did:a").is_err());
        assert_eq!(inner.0.get(), 2);
    }
}
