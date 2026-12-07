//! Trusted delegation-depth policy enforced by the verifier.
//!
//! The reusable mechanism supports general multi-hop delegation: by default
//! the policy is unrestricted and the verifier accepts any chain that passes
//! the cryptographic, status, attenuation and trust-anchor checks. A
//! deployment may configure, as trusted VERIFIER configuration (never from the
//! presented credential or from an agent):
//! - an overall maximum hierarchy depth (number of ancestors in the chain:
//!   0 = the presenter holds a credential issued directly by the root);
//! - an exact depth required for specific presenter identities, taken from the
//!   deployment's authoritative identity/role mapping;
//! - whether presenters absent from that mapping are rejected.
//!
//! The policy only narrows what the verifier accepts. It introduces no
//! delegation authority.

use serde::Deserialize;
use std::collections::BTreeMap;

/// Upper bound for a configured maximum: any larger value is a configuration
/// error, never an implicit "unlimited".
pub const MAX_CONFIGURABLE_DEPTH: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DelegationDepthPolicy {
    max_depth: Option<usize>,
    exact_depth_by_presenter: BTreeMap<String, usize>,
    deny_unlisted_presenters: bool,
}

/// Wire shape for trusted configuration supplied as JSON (e.g. by the trusted
/// Gateway to the native binding). Unknown fields are rejected.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DelegationDepthPolicyWire {
    max_depth: Option<usize>,
    #[serde(default)]
    exact_depth_by_presenter: BTreeMap<String, usize>,
    #[serde(default)]
    deny_unlisted_presenters: bool,
}

impl DelegationDepthPolicy {
    /// General delegation: no depth restriction (the library default).
    pub fn unrestricted() -> Self {
        Self::default()
    }

    /// Overall maximum hierarchy depth accepted by the verifier.
    pub fn bounded(max_depth: usize) -> Result<Self, String> {
        if max_depth > MAX_CONFIGURABLE_DEPTH {
            return Err(format!(
                "Configured maximum delegation depth {max_depth} exceeds {MAX_CONFIGURABLE_DEPTH}"
            ));
        }
        Ok(Self {
            max_depth: Some(max_depth),
            ..Self::default()
        })
    }

    /// Require an exact hierarchy depth for one presenter identity. The depth
    /// may not exceed the overall maximum, and a presenter may be listed once.
    pub fn with_exact_depth(mut self, presenter_id: &str, depth: usize) -> Result<Self, String> {
        if presenter_id.trim().is_empty() || presenter_id.trim() != presenter_id {
            return Err(String::from(
                "Depth policy presenter identity must be a non-empty, trimmed identifier",
            ));
        }
        if depth > MAX_CONFIGURABLE_DEPTH {
            return Err(format!(
                "Required delegation depth {depth} exceeds {MAX_CONFIGURABLE_DEPTH}"
            ));
        }
        if let Some(max) = self.max_depth {
            if depth > max {
                return Err(format!(
                    "Required depth {depth} for {presenter_id} exceeds the maximum depth {max}"
                ));
            }
        }
        if self
            .exact_depth_by_presenter
            .insert(presenter_id.to_string(), depth)
            .is_some()
        {
            return Err(format!(
                "Depth policy lists presenter {presenter_id} more than once"
            ));
        }
        Ok(self)
    }

    /// Reject presenters that have no exact-depth entry. Requires at least one
    /// entry, so that this option can never reject everything by accident.
    pub fn deny_unlisted_presenters(mut self) -> Result<Self, String> {
        if self.exact_depth_by_presenter.is_empty() {
            return Err(String::from(
                "A depth policy that denies unlisted presenters must list at least one presenter",
            ));
        }
        self.deny_unlisted_presenters = true;
        Ok(self)
    }

    /// Parse trusted JSON configuration with the same validation as the builders.
    pub fn from_trusted_json(json: &str) -> Result<Self, String> {
        let wire: DelegationDepthPolicyWire = serde_json::from_str(json)
            .map_err(|_| String::from("Invalid delegation depth policy JSON"))?;
        let mut policy = match wire.max_depth {
            Some(max) => Self::bounded(max)?,
            None => Self::unrestricted(),
        };
        for (presenter, depth) in wire.exact_depth_by_presenter {
            policy = policy.with_exact_depth(&presenter, depth)?;
        }
        if wire.deny_unlisted_presenters {
            policy = policy.deny_unlisted_presenters()?;
        }
        Ok(policy)
    }

    pub fn max_depth(&self) -> Option<usize> {
        self.max_depth
    }

    pub fn exact_depth_for(&self, presenter_id: &str) -> Option<usize> {
        self.exact_depth_by_presenter.get(presenter_id).copied()
    }

    pub fn denies_unlisted_presenters(&self) -> bool {
        self.deny_unlisted_presenters
    }

    /// True when the policy imposes no restriction at all.
    pub fn is_unrestricted(&self) -> bool {
        self.max_depth.is_none()
            && self.exact_depth_by_presenter.is_empty()
            && !self.deny_unlisted_presenters
    }

    /// Accept or reject the hierarchy depth of a presentation by `presenter_id`
    /// (the verifier-side, trusted presenter of the authorization context).
    pub fn check(&self, presenter_id: &str, depth: usize) -> Result<(), String> {
        if let Some(max) = self.max_depth {
            if depth > max {
                return Err(format!(
                    "Delegation depth {depth} exceeds the configured maximum {max}"
                ));
            }
        }
        match self.exact_depth_by_presenter.get(presenter_id) {
            Some(required) if *required != depth => Err(format!(
                "Delegation depth {depth} differs from the depth {required} required for this presenter"
            )),
            Some(_) => Ok(()),
            None if self.deny_unlisted_presenters => Err(String::from(
                "Presenter has no configured delegation depth",
            )),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn poc() -> DelegationDepthPolicy {
        DelegationDepthPolicy::bounded(1)
            .unwrap()
            .with_exact_depth("did:x:orchestrator", 0)
            .unwrap()
            .with_exact_depth("did:x:backend", 1)
            .unwrap()
            .deny_unlisted_presenters()
            .unwrap()
    }

    #[test]
    fn unrestricted_accepts_any_depth() {
        let p = DelegationDepthPolicy::unrestricted();
        assert!(p.is_unrestricted());
        for depth in [0, 1, 3, 10] {
            assert!(p.check("did:x:any", depth).is_ok());
        }
    }

    #[test]
    fn maximum_is_inclusive_and_enforced() {
        let p = DelegationDepthPolicy::bounded(2).unwrap();
        assert!(p.check("did:x:a", 0).is_ok());
        assert!(p.check("did:x:a", 2).is_ok());
        assert!(p.check("did:x:a", 3).is_err());
    }

    #[test]
    fn role_specific_exact_depth_is_distinct_from_the_maximum() {
        let p = poc();
        assert!(p.check("did:x:orchestrator", 0).is_ok());
        assert!(
            p.check("did:x:orchestrator", 1).is_err(),
            "within max, but not the role's depth"
        );
        assert!(p.check("did:x:backend", 1).is_ok());
        assert!(p.check("did:x:backend", 0).is_err());
        assert!(p.check("did:x:backend", 2).is_err());
        assert!(
            p.check("did:x:unknown", 0).is_err(),
            "unlisted presenter denied"
        );
    }

    #[test]
    fn invalid_configuration_is_refused() {
        assert!(DelegationDepthPolicy::bounded(MAX_CONFIGURABLE_DEPTH + 1).is_err());
        assert!(DelegationDepthPolicy::bounded(1)
            .unwrap()
            .with_exact_depth("did:x:a", 2)
            .is_err());
        assert!(DelegationDepthPolicy::bounded(1)
            .unwrap()
            .with_exact_depth(" did:x:a", 0)
            .is_err());
        assert!(DelegationDepthPolicy::bounded(1)
            .unwrap()
            .with_exact_depth("", 0)
            .is_err());
        assert!(DelegationDepthPolicy::bounded(1)
            .unwrap()
            .with_exact_depth("did:x:a", 0)
            .unwrap()
            .with_exact_depth("did:x:a", 0)
            .is_err());
        assert!(DelegationDepthPolicy::unrestricted()
            .deny_unlisted_presenters()
            .is_err());
    }

    #[test]
    fn trusted_json_is_strict() {
        let p = DelegationDepthPolicy::from_trusted_json(
            r#"{"max_depth":1,"exact_depth_by_presenter":{"did:x:orchestrator":0,"did:x:backend":1},"deny_unlisted_presenters":true}"#,
        )
        .unwrap();
        assert_eq!(p, poc());
        for bad in [
            "",
            "{}x",
            r#"{"max_depth":1,"unexpected":true}"#,
            r#"{"max_depth":-1}"#,
            r#"{"max_depth":1,"exact_depth_by_presenter":{"did:x:a":2}}"#,
            r#"{"deny_unlisted_presenters":true}"#,
        ] {
            assert!(
                DelegationDepthPolicy::from_trusted_json(bad).is_err(),
                "{bad}"
            );
        }
        // An empty object is a valid, explicit unrestricted policy (library default).
        assert!(DelegationDepthPolicy::from_trusted_json("{}")
            .unwrap()
            .is_unrestricted());
    }
}
