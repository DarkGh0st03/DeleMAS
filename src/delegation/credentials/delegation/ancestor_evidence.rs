//! Duplicate-free ancestor evidence (see docs/DELEGATION_CREDENTIAL_MECHANISM.md §2, §4.1).
//!
//! Every hierarchy entry of a credential carries, for one ancestor credential
//! `c_j`, a duplicate-free list `pp_j` of permissions of `c_j` together with
//! their membership witnesses `pw_j` (position `i` of `pw_j` is the witness of
//! `pp_j[i]`). The lists of adjacent levels are related by SEMANTIC coverage,
//! not by position or cardinality:
//!
//! - sufficiency: every permission of the level below is covered by some
//!   permission of `pp_j`;
//! - relevance: every permission of `pp_j` covers some permission of the
//!   level below.
//!
//! Authority propagates root -> leaf; the evidence is SELECTED in the opposite
//! direction, leaf -> root: the permissions of the level below determine the
//! evidence kept for the immediate parent, which determines the evidence kept
//! for the grandparent, and so on.
//!
//! Selection takes, for every permission to justify, its NARROWEST covering
//! ancestor permission. In the DeleMAS resource model two permissions that
//! cover the same permission are comparable (equal resources, or directory
//! scopes whose segments are prefixes of one another), so the narrowest cover
//! is unique and does not depend on the order of the ancestor's permissions,
//! nor on the other permissions being justified. Issuance keeps these covers
//! (deduplicated); a presentation additionally drops every cover that another
//! kept cover covers (inclusion minimization), so that what it transmits
//! depends only on the disclosed permissions and the ancestors' permissions.
//!
//! Membership of every kept permission in its own ancestor accumulator is a
//! separate, cryptographic check performed by the verifier once per distinct
//! permission of each ancestor.

use crate::delegation::accumulator::accumulator_utils::MAX_PERMISSIONS_PER_CREDENTIAL;
use crate::delegation::authorization::permission::Permission;
use crate::delegation::credentials::delegation::delegation_chain_entry::DelegationChainEntry;
use std::collections::HashSet;

/// What the selected evidence is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    /// Evidence stored in an issued credential: the narrowest cover of every
    /// child permission, deduplicated.
    Issuance,
    /// Evidence transmitted in a presentation: the narrowest covers of the
    /// permissions to justify, then inclusion-minimized.
    Presentation,
}

/// Position of the narrowest permission of `available` that covers `q`.
///
/// The narrowest cover is the candidate covered by every other candidate.
/// If the candidates were not pairwise comparable (impossible for the current
/// resource model, see the module documentation), the canonical-least of the
/// candidates that cover no other candidate is taken, so the rule stays
/// deterministic and independent of the order of `available`.
fn narrowest_cover(available: &[Permission], q: &Permission) -> Option<usize> {
    // `q` itself, when available, is its own narrowest cover: every candidate
    // covers `q`, and a candidate covered by `q` equals it (antisymmetry). The
    // equality test avoids parsing coverage for exact permissions.
    if let Some(i) = available.iter().position(|p| p == q) {
        return Some(i);
    }
    let candidates: Vec<usize> = (0..available.len())
        .filter(|i| available[*i].covers(q))
        .collect();
    if candidates.len() <= 1 {
        return candidates.first().copied();
    }
    if let Some(c) = candidates.iter().copied().find(|c| {
        candidates
            .iter()
            .all(|d| d == c || available[*d].covers(&available[*c]))
    }) {
        return Some(c);
    }
    candidates
        .iter()
        .copied()
        .filter(|c| {
            !candidates
                .iter()
                .any(|d| d != c && available[*c].covers(&available[*d]))
        })
        .min_by_key(|c| available[*c].canonical_value())
}

/// Selects, from an ancestor's permissions `available`, the evidence that
/// justifies `needed`, and returns the selected positions in the canonical
/// order of the selected permissions (byte-wise order of
/// `Permission::canonical_value`), which is the order in which the evidence
/// is emitted.
///
/// Deterministic rule:
/// 1. narrowest cover: for each needed permission, the narrowest available
///    permission that covers it; deduplicated;
/// 2. for `Selection::Presentation` only, inclusion minimization: visit the
///    selected permissions in canonical order from the last to the first and
///    drop one if the others still cover every needed permission;
/// 3. emission in canonical order.
///
/// Both results are duplicate-free, sufficient and relevant. With
/// `Presentation` the result is inclusion-minimal; when covers of a common
/// permission are comparable it is the set of maximal narrowest covers, the
/// unique minimal (and minimum) covering subset of the narrowest covers. It
/// is not a minimum over all available permissions: a broader available
/// permission covering several needed ones is not preferred to their
/// narrower covers.
pub fn select_covering_evidence(
    available: &[Permission],
    needed: &[Permission],
    selection: Selection,
) -> Result<Vec<usize>, String> {
    if needed.is_empty() {
        return Err(String::from("No permission to justify with ancestor evidence"));
    }
    let mut selected: Vec<usize> = Vec::with_capacity(needed.len());
    for permission in needed {
        let index = narrowest_cover(available, permission).ok_or_else(|| {
            format!("Permission {permission} is not covered by the ancestor evidence")
        })?;
        if !selected.contains(&index) {
            selected.push(index);
        }
    }
    selected.sort_by_cached_key(|i| available[*i].canonical_value());
    if selection == Selection::Issuance {
        return Ok(selected);
    }

    // Coverage of every needed permission by every selected candidate,
    // computed once (coverage parses both resources).
    let covers: Vec<Vec<bool>> = selected
        .iter()
        .map(|i| needed.iter().map(|q| available[*i].covers(q)).collect())
        .collect();
    let mut kept = vec![true; selected.len()];
    for position in (0..selected.len()).rev() {
        kept[position] = false;
        let still_covered = (0..needed.len())
            .all(|q| (0..selected.len()).any(|k| kept[k] && covers[k][q]));
        if !still_covered {
            kept[position] = true;
        }
    }
    Ok(selected
        .into_iter()
        .zip(kept)
        .filter_map(|(index, keep)| keep.then_some(index))
        .collect())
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

/// Verifier check between adjacent levels: `upper` (an ancestor's evidence)
/// is a well-formed collection in canonical order, sufficient and relevant
/// for `lower` (the evidence of the level below, or the disclosed leaf
/// permissions).
pub fn check_adjacent_coverage(upper: &[Permission], lower: &[Permission]) -> Result<(), String> {
    check_collection(upper, "Ancestor evidence")?;
    check_canonical_order(upper, "Ancestor evidence")?;
    // Coverage matrix computed once (coverage parses both resources).
    let covers: Vec<Vec<bool>> = upper
        .iter()
        .map(|r| lower.iter().map(|q| r.covers(q)).collect())
        .collect();
    if let Some(q) = (0..lower.len()).find(|q| !covers.iter().any(|row| row[*q])) {
        return Err(format!(
            "Delegation scope expands ancestor authority: {} is not covered",
            lower[q]
        ));
    }
    if let Some(r) = (0..upper.len()).find(|r| !covers[*r].iter().any(|c| *c)) {
        return Err(format!(
            "Ancestor evidence contains a permission that justifies nothing: {}",
            upper[r]
        ));
    }
    Ok(())
}

/// A well-formed permission collection: non-empty, at most
/// `MAX_PERMISSIONS_PER_CREDENTIAL`, no duplicate.
pub fn check_collection(perms: &[Permission], what: &str) -> Result<(), String> {
    if perms.is_empty() {
        return Err(format!("{what} is empty"));
    }
    if perms.len() > MAX_PERMISSIONS_PER_CREDENTIAL {
        return Err(format!(
            "{what} contains more than {MAX_PERMISSIONS_PER_CREDENTIAL} permissions"
        ));
    }
    let mut seen = HashSet::with_capacity(perms.len());
    if !perms.iter().all(|p| seen.insert(p.canonical_value())) {
        return Err(format!("{what} contains a duplicate permission"));
    }
    Ok(())
}

/// Restricts every hierarchy entry to the evidence that justifies `needed`
/// (the permissions of the level below the last entry), from the last entry
/// (the immediate parent) to the first (the root).
pub fn prune_hierarchy(
    hierarchy: &mut [DelegationChainEntry],
    needed: &[Permission],
    selection: Selection,
) -> Result<(), String> {
    let mut needed: Vec<Permission> = needed.to_vec();
    for entry in hierarchy.iter_mut().rev() {
        let positions = select_covering_evidence(entry.permissions(), &needed, selection)?;
        entry.restrict_to(&positions)?;
        needed = entry.permissions().clone();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation::authorization::operation::Operation;
    use Selection::{Issuance, Presentation};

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
    fn select(available: &[Permission], needed: &[Permission], s: Selection) -> Vec<Permission> {
        select_covering_evidence(available, needed, s)
            .unwrap()
            .iter()
            .map(|i| available[*i].clone())
            .collect()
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
        for s in [Issuance, Presentation] {
            assert_eq!(select_covering_evidence(&root, &child, s).unwrap(), canon(&root, vec![0, 2, 3]));
            assert_eq!(select_covering_evidence(&root, &child[..3], s).unwrap(), vec![0]);
            assert_eq!(select_covering_evidence(&root, &child[4..], s).unwrap(), vec![3]);
        }
        let kept: Vec<_> = canon(&root, vec![0, 2, 3]).iter().map(|i| root[*i].clone()).collect();
        check_adjacent_coverage(&kept, &child).unwrap();
    }

    #[test]
    fn overlapping_covers_narrowest_at_issuance_minimal_in_presentation() {
        // Either order of the ancestor's permissions gives the same result.
        let broad = dir("src", Operation::ReadFile);
        let narrow = dir("src/a", Operation::ReadFile);
        let x = file("src/a/x.ts", Operation::ReadFile);
        let y = file("src/b/y.ts", Operation::ReadFile);
        for available in [vec![narrow.clone(), broad.clone()], vec![broad.clone(), narrow.clone()]] {
            // Issuance: the narrowest cover of each child permission.
            let mut both = vec![narrow.clone(), broad.clone()];
            both.sort_by_key(|p| p.canonical_value());
            assert_eq!(select(&available, &[x.clone(), y.clone()], Issuance), both);
            // Presentation of both: `src` alone covers both.
            assert_eq!(select(&available, &[x.clone(), y.clone()], Presentation), vec![broad.clone()]);
            assert_eq!(select(&available, &[y.clone(), x.clone()], Presentation), vec![broad.clone()]);
            // Presentation of x alone: its narrowest cover, whatever else exists.
            assert_eq!(select(&available, &[x.clone()], Presentation), vec![narrow.clone()]);
        }
    }

    /// Inclusion-minimal, not a minimum over all available permissions: the
    /// three narrow directories are kept although `src` alone would cover the
    /// three files (narrower scopes are preferred).
    #[test]
    fn selection_prefers_narrow_covers_over_a_global_minimum() {
        let available = vec![
            dir("src/a", Operation::ReadFile),
            dir("src/b", Operation::ReadFile),
            dir("src/c", Operation::ReadFile),
            dir("src", Operation::ReadFile),
        ];
        let needed = vec![
            file("src/a/x.ts", Operation::ReadFile),
            file("src/b/y.ts", Operation::ReadFile),
            file("src/c/z.ts", Operation::ReadFile),
        ];
        let selected = select_covering_evidence(&available, &needed, Presentation).unwrap();
        assert_eq!(selected, canon(&available, vec![0, 1, 2]));
        check_adjacent_coverage(&[available[3].clone()], &needed).unwrap();
    }

    #[test]
    fn exact_permissions_are_kept_one_to_one() {
        let available = vec![
            file("a.ts", Operation::UpdateFile),
            file("b.ts", Operation::UpdateFile),
            file("c.ts", Operation::UpdateFile),
            file("d.ts", Operation::UpdateFile),
        ];
        let needed = vec![available[3].clone(), available[1].clone()];
        for s in [Issuance, Presentation] {
            assert_eq!(select_covering_evidence(&available, &needed, s).unwrap(), canon(&available, vec![1, 3]));
        }
    }

    #[test]
    fn uncovered_permission_is_an_error() {
        let available = vec![dir("src", Operation::ReadFile)];
        assert!(select_covering_evidence(&available, &[file("src/x", Operation::UpdateFile)], Issuance).is_err());
        assert!(select_covering_evidence(&available, &[file("lib/x", Operation::ReadFile)], Presentation).is_err());
        assert!(select_covering_evidence(&available, &[], Presentation).is_err());
    }

    #[test]
    fn adjacent_check_rejects_malformed_collections() {
        let a = dir("src", Operation::ReadFile);
        let q = file("src/x.ts", Operation::ReadFile);
        let other = dir("lib", Operation::ReadFile);
        assert!(check_adjacent_coverage(&[a.clone()], &[q.clone()]).is_ok());
        assert!(check_adjacent_coverage(&[], &[q.clone()]).unwrap_err().contains("empty"));
        assert!(check_adjacent_coverage(&[a.clone(), a.clone()], &[q.clone()]).is_err());
        let mut unused = vec![a.clone(), other.clone()];
        unused.sort_by_key(|p| p.canonical_value());
        assert!(check_adjacent_coverage(&unused, &[q.clone()]).unwrap_err().contains("justifies nothing"));
        assert!(check_adjacent_coverage(&[other.clone()], &[q.clone()]).unwrap_err().contains("expands"));
        let amplified = file("src/x.ts", Operation::UpdateFile);
        assert!(check_adjacent_coverage(&[a.clone()], &[amplified]).unwrap_err().contains("expands"));
        let mut descending = vec![a.clone(), other.clone()];
        descending.sort_by_key(|p| std::cmp::Reverse(p.canonical_value()));
        assert!(check_adjacent_coverage(&descending, &[q.clone(), file("lib/y", Operation::ReadFile)])
            .unwrap_err()
            .contains("canonical order"));
        let many: Vec<_> = (0..129).map(|i| file(&format!("f{i:03}"), Operation::ReadFile)).collect();
        assert!(check_adjacent_coverage(&many, &many).unwrap_err().contains("more than"));
    }

    // ---- Properties over random directory trees ---------------------------

    /// Small deterministic generator (no external dependency).
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self, n: usize) -> usize {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((self.0 >> 33) as usize) % n
        }
    }
    const DIRS: [&str; 7] = ["src", "src/a", "src/a/b", "src/c", "lib", "lib/d", "src/a/e"];
    const OPS: [Operation; 2] = [Operation::ReadFile, Operation::UpdateFile];
    /// A random resource: a directory scope, a file below a directory, a file
    /// at the path of a directory (covered by that directory scope), or a
    /// non-Gitea resource (covered by equality only).
    fn random_resource(rng: &mut Lcg, i: usize, dirs_allowed: bool) -> Permission {
        let op = OPS[rng.next(OPS.len())];
        let d = DIRS[rng.next(DIRS.len())];
        match rng.next(if dirs_allowed { 4 } else { 3 }) {
            0 => file(&format!("{d}/f{i}.ts"), op),
            1 => file(d, op),
            2 => Permission::new(format!("https://service.example/items/{}", rng.next(3)), op).unwrap(),
            _ => dir(d, op),
        }
    }
    fn random_case(rng: &mut Lcg) -> (Vec<Permission>, Vec<Permission>) {
        // Ancestor: random directories (some nested), files and other URIs,
        // with two operations.
        let mut ancestor: Vec<Permission> = vec![];
        for _ in 0..1 + rng.next(9) {
            let i = rng.next(3);
            let r = random_resource(rng, i, true);
            if !ancestor.contains(&r) {
                ancestor.push(r);
            }
        }
        // Child: random permissions that the ancestor covers (directories
        // included, so that intermediate levels can be scopes too).
        let mut child: Vec<Permission> = vec![];
        for _ in 0..1 + rng.next(8) {
            let (i, dirs) = (rng.next(3), rng.next(3) == 0);
            let q = random_resource(rng, i, dirs);
            if ancestor.iter().any(|r| r.covers(&q)) && !child.contains(&q) {
                child.push(q);
            }
        }
        (ancestor, child)
    }

    #[test]
    fn selection_properties_hold_on_random_trees() {
        let mut rng = Lcg(0x5eed);
        let mut checked = 0;
        for _ in 0..6000 {
            let (ancestor, child) = random_case(&mut rng);
            if child.is_empty() {
                continue;
            }
            checked += 1;
            let issued = select(&ancestor, &child, Issuance);
            // Well formed, sufficient and relevant.
            check_adjacent_coverage(&issued, &child).unwrap();
            // Independent of the ancestor's order.
            let mut shuffled = ancestor.clone();
            shuffled.reverse();
            let k = rng.next(shuffled.len().max(1));
            shuffled.rotate_left(k);
            assert_eq!(select(&shuffled, &child, Issuance), issued);
            // Never broader than first-covering: the narrowest cover of each
            // child permission is covered by its first cover.
            for q in &child {
                let first = ancestor.iter().find(|r| r.covers(q)).unwrap();
                let narrowest = issued.iter().filter(|r| r.covers(q)).find(|r| {
                    issued.iter().filter(|o| o.covers(q)).all(|o| o.covers(r))
                }).unwrap();
                assert!(first.covers(narrowest));
            }
            // Presentation of a random subset, from the issued evidence.
            let disclosed: Vec<Permission> = child
                .iter()
                .filter(|_| rng.next(2) == 0)
                .cloned()
                .collect();
            if disclosed.is_empty() {
                continue;
            }
            let presented = select(&issued, &disclosed, Presentation);
            check_adjacent_coverage(&presented, &disclosed).unwrap();
            // Depends only on the disclosed permissions and the ancestor:
            // presenting from the full ancestor list gives the same evidence
            // (undisclosed child permissions play no role).
            assert_eq!(select(&ancestor, &disclosed, Presentation), presented);
            // Inclusion-minimal: no single permission can be dropped.
            for i in 0..presented.len() {
                let mut fewer = presented.clone();
                fewer.remove(i);
                assert!(fewer.is_empty() || check_adjacent_coverage(&fewer, &disclosed).is_err());
            }
        }
        assert!(checked > 2000, "{checked}");
    }
}
