//! Duplicate-free ancestor evidence (see docs/DELEGATION_CREDENTIAL_MECHANISM.md §4.1).
//!
//! Every hierarchy entry of a credential carries, for one ancestor credential
//! `c_j`, a duplicate-free list `pp_j` of permissions of `c_j` together with
//! their membership witnesses `pw_j` (position `i` of `pw_j` is the witness of
//! `pp_j[i]`). The lists of adjacent levels are related by SEMANTIC coverage,
//! not by position:
//!
//! - sufficiency: every permission of the level below is covered by some
//!   permission of `pp_j`;
//! - relevance: every permission of `pp_j` covers some permission of the
//!   level below.
//!
//! Authority propagates root -> leaf; the necessary evidence is SELECTED in the
//! opposite direction, leaf -> root: the leaf (or disclosed) permissions
//! determine the evidence kept for the immediate parent, which determines the
//! evidence kept for the grandparent, and so on.
//!
//! Membership of every kept permission in its own ancestor accumulator is a
//! separate, cryptographic check performed by the verifier once per distinct
//! permission of each ancestor.

use crate::delegation::accumulator::accumulator_utils::MAX_PERMISSIONS_PER_CREDENTIAL;
use crate::delegation::authorization::permission::Permission;
use crate::delegation::credentials::delegation::delegation_chain_entry::DelegationChainEntry;
use std::collections::HashSet;

/// Selects, from an ancestor's evidence `available` (in its stored order), the
/// evidence needed to cover `needed`, and returns the selected positions in
/// the canonical order of the selected permissions (byte-wise order of
/// `Permission::canonical_value`), which is the order in which the evidence
/// is emitted.
///
/// Deterministic rule:
/// 1. first-covering: for each needed permission, take the first available
///    permission that covers it (the rule used before deduplication);
/// 2. inclusion minimization: visit the selected positions (in stored order)
///    from the last to the first and drop one if the remaining selection
///    still covers every needed permission;
/// 3. emission in canonical order.
///
/// The result is duplicate-free, sufficient, relevant and inclusion-minimal
/// (no proper subset covers `needed`: a selection from which no single element
/// can be removed has no covering proper subset, because coverage is monotone).
/// It is not necessarily of minimum cardinality (that is a set-cover problem
/// and is not attempted).
pub fn select_covering_evidence(
    available: &[Permission],
    needed: &[Permission],
) -> Result<Vec<usize>, String> {
    if needed.is_empty() {
        return Err(String::from("No permission to justify with ancestor evidence"));
    }
    let mut selected: Vec<usize> = Vec::with_capacity(needed.len());
    for permission in needed {
        let index = available
            .iter()
            .position(|candidate| candidate.covers(permission))
            .ok_or_else(|| {
                format!("Permission {permission} is not covered by the ancestor evidence")
            })?;
        if !selected.contains(&index) {
            selected.push(index);
        }
    }
    selected.sort_unstable();

    let covers_all = |selection: &[usize]| {
        needed
            .iter()
            .all(|q| selection.iter().any(|i| available[*i].covers(q)))
    };
    let mut position = selected.len();
    while position > 0 {
        position -= 1;
        let mut without = selected.clone();
        without.remove(position);
        if !without.is_empty() && covers_all(&without) {
            selected = without;
        }
    }
    // Emission order: canonical order of the selected permissions, so that
    // the evidence does not reveal the ancestor's own permission order.
    selected.sort_by(|a, b| {
        available[*a]
            .canonical_value()
            .cmp(&available[*b].canonical_value())
    });
    Ok(selected)
}

/// Canonical order of ancestor evidence: strictly increasing byte-wise order
/// of the canonical permission encoding (which also excludes duplicates).
pub fn check_canonical_order(perms: &[Permission], what: &str) -> Result<(), String> {
    let values: Vec<String> = perms.iter().map(|p| p.canonical_value()).collect();
    if values.windows(2).any(|w| w[0] >= w[1]) {
        return Err(format!("{what} is not in canonical order or contains a duplicate"));
    }
    Ok(())
}

/// Structural and semantic check of one ancestor level against the level
/// below (verifier side). `upper` is the evidence of ancestor `c_j`, `lower`
/// the evidence of `c_{j+1}` (or the disclosed leaf permissions). Requires:
/// non-empty, at most 128, duplicate-free, sufficiency and relevance. It does
/// not require inclusion minimality (a holder that sends a relevant but
/// redundant permission only discloses more of its own authority).
pub fn check_adjacent_coverage(upper: &[Permission], lower: &[Permission]) -> Result<(), String> {
    check_collection(upper, "Ancestor evidence")?;
    check_canonical_order(upper, "Ancestor evidence")?;
    if let Some(uncovered) = lower.iter().find(|q| !upper.iter().any(|r| r.covers(q))) {
        return Err(format!(
            "Delegation scope expands ancestor authority: {uncovered} is not covered"
        ));
    }
    if let Some(unused) = upper.iter().find(|r| !lower.iter().any(|q| r.covers(q))) {
        return Err(format!(
            "Ancestor evidence contains a permission that justifies nothing: {unused}"
        ));
    }
    Ok(())
}

/// Non-empty, at most 128 and duplicate-free (by canonical value).
pub fn check_collection(permissions: &[Permission], what: &str) -> Result<(), String> {
    if permissions.is_empty() {
        return Err(format!("{what} is empty"));
    }
    if permissions.len() > MAX_PERMISSIONS_PER_CREDENTIAL {
        return Err(format!(
            "{what} contains more than {MAX_PERMISSIONS_PER_CREDENTIAL} permissions"
        ));
    }
    let mut seen = HashSet::with_capacity(permissions.len());
    if permissions.iter().any(|p| !seen.insert(p.canonical_value())) {
        return Err(format!("{what} contains a duplicate permission"));
    }
    Ok(())
}

/// Restricts every hierarchy entry to the evidence needed for `needed` (the
/// permissions of the level below the last entry), from the last entry (the
/// immediate parent) to the first (the root).
pub fn prune_hierarchy(
    hierarchy: &mut [DelegationChainEntry],
    needed: &[Permission],
) -> Result<(), String> {
    let mut needed: Vec<Permission> = needed.to_vec();
    for entry in hierarchy.iter_mut().rev() {
        let positions = select_covering_evidence(entry.permissions(), &needed)?;
        entry.restrict_to(&positions)?;
        needed = entry.permissions().clone();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation::authorization::operation::Operation;

    const B: &str = "gitea://gitea.local/thesis/repo/branches/feature%2Fw";
    fn dir(path: &str, op: Operation) -> Permission {
        Permission::new(format!("{B}/directories/{path}"), op).unwrap()
    }
    fn file(path: &str, op: Operation) -> Permission {
        Permission::new(format!("{B}/files/{path}"), op).unwrap()
    }
    /// Positions in the canonical emission order of their permissions.
    fn canon(available: &[Permission], mut positions: Vec<usize>) -> Vec<usize> {
        positions.sort_by_key(|i| available[*i].canonical_value());
        positions
    }

    #[test]
    fn backend_example_keeps_three_distinct_root_permissions() {
        let root = vec![
            dir("src", Operation::ReadFile),
            dir("test", Operation::ReadFile),
            file("src/server/users.js", Operation::UpdateFile),
            file("src/server/auth.js", Operation::UpdateFile),
            file("test/suspension.test.js", Operation::CreateFile),
        ];
        let child = vec![
            file("src/server/users.js", Operation::ReadFile),
            file("src/server/auth.js", Operation::ReadFile),
            file("src/server/store.js", Operation::ReadFile),
            file("src/server/users.js", Operation::UpdateFile),
            file("src/server/auth.js", Operation::UpdateFile),
        ];
        assert_eq!(select_covering_evidence(&root, &child).unwrap(), canon(&root, vec![0, 2, 3]));
        assert_eq!(select_covering_evidence(&root, &child[..3]).unwrap(), vec![0]);
        assert_eq!(select_covering_evidence(&root, &child[4..]).unwrap(), vec![3]);
        let kept: Vec<_> = canon(&root, vec![0, 2, 3]).iter().map(|i| root[*i].clone()).collect();
        check_adjacent_coverage(&kept, &child).unwrap();
    }

    #[test]
    fn overlapping_coverage_is_inclusion_minimal_and_deterministic() {
        // q1 is first covered by `src/a` (narrow); q2 only by `src` (broad),
        // which also covers q1: the first-covering selection {src/a, src} is
        // reduced to {src}.
        let available = vec![
            dir("src/a", Operation::ReadFile),
            dir("src", Operation::ReadFile),
        ];
        let needed = vec![file("src/a/x.ts", Operation::ReadFile), file("src/b/y.ts", Operation::ReadFile)];
        assert_eq!(select_covering_evidence(&available, &needed).unwrap(), vec![1]);
        // Independent of the order of `needed`.
        let reversed: Vec<_> = needed.iter().rev().cloned().collect();
        assert_eq!(select_covering_evidence(&available, &reversed).unwrap(), vec![1]);
        // When one narrow permission suffices it is kept (first covering).
        assert_eq!(select_covering_evidence(&available, &needed[..1]).unwrap(), vec![0]);
    }

    #[test]
    fn exact_permissions_are_kept_one_to_one() {
        let available: Vec<_> = (0..5).map(|i| file(&format!("f{i}"), Operation::ReadFile)).collect();
        let needed = vec![available[3].clone(), available[1].clone()];
        assert_eq!(select_covering_evidence(&available, &needed).unwrap(), vec![1, 3]);
    }

    #[test]
    fn uncovered_permission_is_an_error() {
        let available = vec![dir("src", Operation::ReadFile)];
        assert!(select_covering_evidence(&available, &[file("src/a", Operation::UpdateFile)]).is_err());
        assert!(select_covering_evidence(&available, &[]).is_err());
    }

    #[test]
    fn adjacent_check_rejects_malformed_collections() {
        let src = dir("src", Operation::ReadFile);
        let a = file("src/a", Operation::ReadFile);
        let unrelated = file("other/z", Operation::ReadFile);
        assert!(check_adjacent_coverage(&[src.clone()], &[a.clone()]).is_ok());
        assert!(check_adjacent_coverage(&[], &[a.clone()]).is_err(), "empty");
        assert!(check_adjacent_coverage(&[src.clone(), src.clone()], &[a.clone()]).is_err(), "duplicate");
        assert!(check_adjacent_coverage(&[src.clone(), unrelated.clone()], &[a.clone()]).is_err(), "unused");
        assert!(check_adjacent_coverage(&[unrelated.clone()], &[a.clone()]).is_err(), "uncovered");
        assert!(check_adjacent_coverage(&[a.clone()], &[src.clone()]).is_err(), "amplification");
        let many: Vec<_> = (0..129).map(|i| file(&format!("src/f{i}"), Operation::ReadFile)).collect();
        assert!(check_adjacent_coverage(&many, &many).is_err(), "over 128");
    }
}
