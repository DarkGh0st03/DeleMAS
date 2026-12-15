//! Measurement only: cumulative durations of the cryptographic checks of one
//! verification, filled when a sink is attached to the verifier
//! (`DelegationVerifier::with_crypto_timings`). Contains counts and
//! nanoseconds only, never keys, values, witnesses or presentations.
use std::cell::RefCell;
use std::rc::Rc;

#[derive(Default, Clone, Copy, Debug)]
pub struct CryptoComponent {
    pub calls: u64,
    pub ns: u128,
}

#[derive(Default, Clone, Copy, Debug)]
pub struct CryptoTimings {
    /// Strict parsing of accumulator values and commitment messages,
    /// including parent-binding digests.
    pub commitment_reconstruction: CryptoComponent,
    /// Issuer key lookups for commitment verification (through the trust
    /// resolver; their resolver share is reported by the key provider).
    pub issuer_key_lookup: CryptoComponent,
    /// Ed25519 verification of issuer commitments.
    pub issuer_signature: CryptoComponent,
    /// Accumulator membership checks (metadata and permission witnesses).
    pub accumulator_witnesses: CryptoComponent,
    /// Semantic coverage checks between adjacent levels (well-formedness,
    /// sufficiency, relevance), one call per ancestor.
    pub ancestor_coverage: CryptoComponent,
    /// Membership verifications actually performed (metadata and permission
    /// witnesses of every verified credential).
    pub membership_checks: u64,
    /// Breakdown of `membership_checks`: metadata witnesses (one per
    /// credential of the chain), witnesses of disclosed leaf permissions and
    /// witnesses of ancestor evidence permissions.
    pub metadata_witness_checks: u64,
    pub leaf_permission_witness_checks: u64,
    pub ancestor_permission_witness_checks: u64,
    /// Credentials whose membership witnesses were checked one equation per
    /// witness (`MembershipVerification::Individual`) or with one randomized
    /// batch equation (`MembershipVerification::RandomizedBatch`): the mode
    /// actually executed, counted where the dispatch happens (instrumentation
    /// only; no effect on the decision).
    pub individual_membership_credentials: u64,
    pub batch_membership_credentials: u64,
}

pub type CryptoTimingsRef = Rc<RefCell<CryptoTimings>>;
