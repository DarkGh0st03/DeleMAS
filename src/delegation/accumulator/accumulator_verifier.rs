use crate::delegation::accumulator::accumulator_utils::AccumulatorUtils;
use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup, VariableBaseMSM};
use ark_std::rand::prelude::StdRng;
use ark_std::rand::{RngCore, SeedableRng};
use ark_std::Zero;
#[cfg(feature = "parallel_verification")]
use std::thread;
#[cfg(feature = "parallel_verification")]
use std::thread::JoinHandle;
use vb_accumulator::prelude::{
    Accumulator, MembershipWitness, PositiveAccumulator, PublicKey, SetupParams,
};

/// How a verifier checks the membership witnesses of ONE accumulator
/// (branch `experiment/randomized-batch-verification` only).
///
/// * `Individual` (reference, the construction of the thesis): one pairing
///   equation `e(C_i, y_i*P~ + Q~) == e(V, P~)` per witness.
/// * `RandomizedBatch` (experimental): the same equations combined with
///   independent, uniformly random 128-bit exponents d_i drawn by the
///   verifier from a CSPRNG after the witnesses are fixed:
///   `e(sum d_i*y_i*C_i - (sum d_i)*V, P~) * e(sum d_i*C_i, Q~) == 1`.
///   Accepts every valid set; accepts a set with at least one invalid
///   equation with probability at most 2^-128 (prime-order target group;
///   see docs/RANDOMIZED_BATCH_VERIFICATION.md). On rejection the individual
///   checks run to report the same error as the reference mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MembershipVerification {
    Individual,
    RandomizedBatch,
}

impl Default for MembershipVerification {
    /// Individual unless the crate is built with `randomized_batch_default`
    /// (a test/experiment feature that runs every suite in batch mode).
    fn default() -> Self {
        if cfg!(feature = "randomized_batch_default") {
            MembershipVerification::RandomizedBatch
        } else {
            MembershipVerification::Individual
        }
    }
}

pub struct AccumulatorVerifier<E: Pairing> {
    accumulator_value: PositiveAccumulator<E::G1Affine>,
    public_key: PublicKey<E>,
    params: SetupParams<E>,
}

impl<E: Pairing> AccumulatorVerifier<E> {
    /// Creates a new AccumulatorVerifier, an object that is used by verifiers to assess the inclusion of elements in
    /// a cryptographic accumulator by leveraging the issuer's public key and setup parameters.
    ///
    /// # Arguments
    /// * `accumulator_value` - a string as computed from the "clone_accumulator" function in AccumulatorManager that represents the state of the accumulator.
    /// * `public_key` - the accumulator manager's public key.
    /// * `params` - the accumulator manager's setup parameters.
    ///
    /// # Returns
    /// A result containing the AccumulatorVerifier instance or an error as a string in case of failure.
    pub fn new(
        accumulator_value: String,
        public_key: PublicKey<E>,
        params: SetupParams<E>,
    ) -> Result<Self, String> {
        let accumulator_value: PositiveAccumulator<E::G1Affine> =
            AccumulatorUtils::<E>::deserialize(&accumulator_value)?;
        Self::from_value(accumulator_value, public_key, params)
    }

    /// Creates a verifier from an already parsed accumulator value. Rejects
    /// degenerate inputs: the identity element as accumulator value, as
    /// accumulator public key or as either generator (points are validated as
    /// curve and subgroup elements when deserialized).
    pub fn from_value(
        accumulator_value: PositiveAccumulator<E::G1Affine>,
        public_key: PublicKey<E>,
        params: SetupParams<E>,
    ) -> Result<Self, String> {
        if accumulator_value.value().is_zero() {
            return Err(String::from("Accumulator value is the identity element"));
        }
        if public_key.0.is_zero() || params.P.is_zero() || params.P_tilde.is_zero() {
            return Err(String::from(
                "Accumulator public material contains the identity element",
            ));
        }
        Ok(AccumulatorVerifier {
            accumulator_value,
            public_key,
            params,
        })
    }

    /// Private function that wraps the verification of witnesses.
    fn verify_witness(
        accumulator_value: &PositiveAccumulator<E::G1Affine>,
        witness: &String,
        element: &String,
        public_key: &PublicKey<E>,
        params: &SetupParams<E>,
    ) -> Result<(), String> {
        let witness_value: MembershipWitness<E::G1Affine> =
            AccumulatorUtils::<E>::deserialize(&witness)?;
        if witness_value.0.is_zero() {
            return Err(format!("Witness for element {element} is the identity element"));
        }
        let element_value: E::ScalarField = AccumulatorUtils::<E>::element_scalar(element);

        match accumulator_value.verify_membership(
            &element_value,
            &witness_value,
            &public_key,
            &params,
        ) {
            true => Ok(()),
            false => Err(format!("Could not verify membership for element {element}")),
        }
    }

    /// Function that asserts the inclusion of an element within an accumulator value given their
    /// witness.
    ///
    /// # Arguments
    /// * `witness` - witness to be verified.
    /// * `element` - element corresponding to the witness.
    ///
    /// # Returns
    /// A result containing an error as a string in case of failure.
    pub fn verify_accumulator_witness(
        &self,
        witness: &String,
        element: &String,
    ) -> Result<(), String> {
        AccumulatorVerifier::verify_witness(
            &self.accumulator_value,
            witness,
            element,
            &self.public_key,
            &self.params,
        )
    }

    /// Randomized batch verification of the membership witnesses of this
    /// accumulator (see `MembershipVerification::RandomizedBatch`).
    ///
    /// Same inputs and same pre-checks as the individual path: equal lengths,
    /// canonical and validated witness encodings (curve and subgroup checks of
    /// `deserialize_compressed`), non-identity witnesses, elements computed by
    /// the caller. Fresh exponents in [1, 2^128) are drawn from an OS-seeded
    /// CSPRNG for every call; nothing derived from the inputs selects them.
    pub fn verify_accumulator_witnesses_batch(
        &self,
        witnesses: &[&String],
        elements: &[&String],
    ) -> Result<(), String> {
        let mut rng = StdRng::from_entropy();
        self.verify_accumulator_witnesses_batch_with(witnesses, elements, &mut rng)
    }

    /// As `verify_accumulator_witnesses_batch`, with the caller's randomness
    /// (tests). The randomness MUST be unpredictable to whoever produced the
    /// witnesses.
    pub fn verify_accumulator_witnesses_batch_with<R: RngCore>(
        &self,
        witnesses: &[&String],
        elements: &[&String],
        rng: &mut R,
    ) -> Result<(), String> {
        if elements.len() != witnesses.len() {
            return Err(format!(
                "Witnesses length does not match elements [{} - {}]",
                elements.len(),
                witnesses.len()
            ));
        }
        if witnesses.is_empty() {
            return Ok(());
        }
        let mut points: Vec<E::G1Affine> = Vec::with_capacity(witnesses.len() + 1);
        let mut scalars: Vec<E::ScalarField> = Vec::with_capacity(witnesses.len() + 1);
        let mut deltas: Vec<E::ScalarField> = Vec::with_capacity(witnesses.len());
        let mut delta_sum = E::ScalarField::zero();
        for (witness, element) in witnesses.iter().zip(elements.iter()) {
            let witness_value: MembershipWitness<E::G1Affine> =
                AccumulatorUtils::<E>::deserialize(witness)?;
            if witness_value.0.is_zero() {
                return Err(format!("Witness for element {element} is the identity element"));
            }
            let y: E::ScalarField = AccumulatorUtils::<E>::element_scalar(element);
            let delta = loop {
                let mut bytes = [0u8; 16];
                rng.fill_bytes(&mut bytes);
                let value = u128::from_le_bytes(bytes);
                if value != 0 {
                    break E::ScalarField::from(value);
                }
            };
            delta_sum += delta;
            points.push(witness_value.0);
            scalars.push(delta * y);
            deltas.push(delta);
        }
        let witness_points = points.clone();
        points.push(*self.accumulator_value.value());
        scalars.push(-delta_sum);
        let left = <E::G1 as VariableBaseMSM>::msm(&points, &scalars)
            .map_err(|_| String::from("Batch membership: inconsistent lengths"))?
            .into_affine();
        let right = <E::G1 as VariableBaseMSM>::msm(&witness_points, &deltas)
            .map_err(|_| String::from("Batch membership: inconsistent lengths"))?
            .into_affine();
        if E::multi_pairing([left, right], [self.params.P_tilde, self.public_key.0]).is_zero() {
            return Ok(());
        }
        // Rejected: report the same error as the reference mode.
        for (witness, element) in witnesses.iter().zip(elements.iter()) {
            AccumulatorVerifier::verify_witness(
                &self.accumulator_value,
                witness,
                element,
                &self.public_key,
                &self.params,
            )?;
        }
        Err(String::from("Randomized batch membership verification failed"))
    }

    /// Function that asserts the inclusion of elements within an accumulator value given their witnesses.
    ///
    /// # Arguments
    /// * `witnesses` - vector containing the witnesses for each of the elements to be verified, in the same order.
    /// * `elements` - vector containing the elements to be verified.
    ///
    /// # Returns
    /// A result containing an error as a string in case of failure.
    pub fn verify_accumulator_witnesses(
        &self,
        witnesses: &Vec<String>,
        elements: &Vec<String>,
    ) -> Result<(), String> {
        if elements.len() != witnesses.len() {
            return Err(format!(
                "Witnesses length does not match elements [{} - {}]",
                elements.len(),
                witnesses.len()
            ));
        }

        #[cfg(not(feature = "parallel_verification"))]
        {
            for (witness, element) in witnesses.iter().zip(elements.iter()) {
                AccumulatorVerifier::verify_witness(
                    &self.accumulator_value,
                    witness,
                    element,
                    &self.public_key,
                    &self.params,
                )?;
            }

            Ok(())
        }

        #[cfg(feature = "parallel_verification")]
        {
            // Thread creation has more overhead than value for an empty or single-item batch.
            if witnesses.len() <= 1 {
                for (witness, element) in witnesses.iter().zip(elements.iter()) {
                    AccumulatorVerifier::verify_witness(
                        &self.accumulator_value,
                        witness,
                        element,
                        &self.public_key,
                        &self.params,
                    )?;
                }

                return Ok(());
            }

            let mut threads: Vec<JoinHandle<Result<(), String>>> = vec![];

            for (witness, element) in witnesses.iter().zip(elements.iter()) {
                let accumulator_value = self.accumulator_value.clone();
                let witness = witness.clone();
                let element = element.clone();
                let public_key = self.public_key.clone();
                let params = self.params.clone();

                let thread = thread::spawn(move || {
                    AccumulatorVerifier::verify_witness(
                        &accumulator_value,
                        &witness,
                        &element,
                        &public_key,
                        &params,
                    )
                });
                threads.push(thread);
            }

            for thread in threads {
                match thread.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => return Err(err),
                    Err(_) => {
                        return Err(String::from("Thread verifying witness panicked"));
                    }
                }
            }

            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation::accumulator::accumulator_manager::AccumulatorManager;
    use ark_bn254::Bn254;
    use ark_std::rand::SeedableRng;
    use ark_std::rand::prelude::StdRng;
    use vb_accumulator::prelude::{Keypair, SetupParams};

    fn verifier_fixture(
        elements: &[String],
    ) -> Result<(AccumulatorVerifier<Bn254>, Vec<String>), String> {
        let mut rng = StdRng::from_entropy();
        let params = SetupParams::<Bn254>::generate_using_rng(&mut rng);
        let keypair = Keypair::<Bn254>::generate_using_rng(&mut rng, &params);
        let mut manager = AccumulatorManager::<Bn254>::new(&keypair.secret_key, &params);

        let scalars = elements
            .iter()
            .map(|e| AccumulatorUtils::<Bn254>::element_scalar(e))
            .collect::<Vec<_>>();

        manager.add_elements(scalars.clone())?;
        let witnesses = manager.compute_witnesses(&scalars)?;
        let accumulator_value = manager.clone_accumulator()?;
        let verifier =
            AccumulatorVerifier::new(accumulator_value, keypair.public_key.clone(), params)?;

        Ok((verifier, witnesses))
    }

    #[test]
    fn verifies_valid_batch() -> Result<(), String> {
        let elements = vec![
            String::from("permission:read"),
            String::from("permission:write"),
        ];
        let (verifier, witnesses) = verifier_fixture(&elements)?;

        verifier.verify_accumulator_witnesses(&witnesses, &elements)
    }

    #[test]
    fn rejects_invalid_witness_element_pair_in_batch() -> Result<(), String> {
        let issued_elements = vec![
            String::from("permission:read"),
            String::from("permission:write"),
        ];
        let (verifier, witnesses) = verifier_fixture(&issued_elements)?;

        let presented_elements = vec![issued_elements[0].clone(), String::from("permission:admin")];

        assert!(
            verifier
                .verify_accumulator_witnesses(&witnesses, &presented_elements)
                .is_err()
        );
        Ok(())
    }

    // ------------------------------------------------------------------
    // Randomized batch verification (experimental branch)

    fn batch_fixture(n: usize) -> Result<(AccumulatorVerifier<Bn254>, Vec<String>, Vec<String>), String> {
        let elements: Vec<String> = (0..n).map(|i| format!("permission:read_file:gitea://repo/files/m{i}.ts")).collect();
        let (verifier, witnesses) = verifier_fixture(&elements)?;
        Ok((verifier, witnesses, elements))
    }
    fn refs(v: &[String]) -> Vec<&String> {
        v.iter().collect()
    }

    #[test]
    fn batch_accepts_every_valid_set() -> Result<(), String> {
        for n in [1usize, 2, 3, 8, 17] {
            let (v, w, e) = batch_fixture(n)?;
            v.verify_accumulator_witnesses(&w, &e)?;
            v.verify_accumulator_witnesses_batch(&refs(&w), &refs(&e))?;
        }
        Ok(())
    }

    #[test]
    fn batch_rejects_like_the_individual_check() -> Result<(), String> {
        let (v, w, e) = batch_fixture(6)?;
        let (other, ow, _) = batch_fixture(6)?;
        let _ = other;
        let mut cases: Vec<(Vec<String>, Vec<String>)> = Vec::new();
        // wrong element at each position
        for j in 0..6 {
            let mut e2 = e.clone();
            e2[j] = String::from("permission:delete_file:gitea://elsewhere");
            cases.push((w.clone(), e2));
        }
        // swapped witnesses, witness of another accumulator, duplicated witness
        let mut swapped = w.clone();
        swapped.swap(0, 3);
        cases.push((swapped, e.clone()));
        let mut foreign = w.clone();
        foreign[2] = ow[2].clone();
        cases.push((foreign, e.clone()));
        let mut dup = w.clone();
        dup[5] = w[4].clone();
        cases.push((dup, e.clone()));
        for (cw, ce) in &cases {
            let individual = v.verify_accumulator_witnesses(cw, ce);
            let batch = v.verify_accumulator_witnesses_batch(&refs(cw), &refs(ce));
            assert!(individual.is_err() && batch.is_err());
            assert_eq!(batch, individual, "same error as the reference mode");
        }
        // length mismatch and identity witness: same checks, same messages
        let short = &w[..5];
        assert_eq!(
            v.verify_accumulator_witnesses_batch(&refs(short), &refs(&e)),
            v.verify_accumulator_witnesses(&short.to_vec(), &e)
        );
        let identity = AccumulatorUtils::<Bn254>::serialize(&MembershipWitness(<Bn254 as Pairing>::G1Affine::zero()))?;
        let mut idw = w.clone();
        idw[1] = identity;
        let b = v.verify_accumulator_witnesses_batch(&refs(&idw), &refs(&e));
        assert!(b.unwrap_err().contains("identity element"));
        Ok(())
    }

    #[test]
    fn batch_decision_equals_individual_decision_on_random_sets() -> Result<(), String> {
        use ark_std::rand::Rng;
        let (v, w, e) = batch_fixture(10)?;
        let mut rng = StdRng::seed_from_u64(20261215);
        for _ in 0..200 {
            let m = rng.gen_range(1..=10);
            let mut cw: Vec<String> = w[..m].to_vec();
            let mut ce: Vec<String> = e[..m].to_vec();
            match rng.gen_range(0..4) {
                0 => {}
                1 => { let j = rng.gen_range(0..m); ce[j] = format!("permission:x:{}", rng.next_u64()); }
                2 => { let j = rng.gen_range(0..m); let k = rng.gen_range(0..10); cw[j] = w[k].clone(); }
                _ => { if m > 1 { cw.swap(0, m - 1); } }
            }
            let individual = v.verify_accumulator_witnesses(&cw, &ce);
            let batch = v.verify_accumulator_witnesses_batch_with(&refs(&cw), &refs(&ce), &mut rng);
            assert_eq!(batch.is_ok(), individual.is_ok());
        }
        Ok(())
    }
}
