/**
 * Campaign definitions of the controlled offline evaluation (E1-E10).
 * Each campaign varies ONE principal parameter around a reference point;
 * see docs/OFFLINE_EVALUATION.md for the research question of each one.
 *
 * Parameters (recorded with every observation):
 *   n  permissions held by the credential exercised (depth d)
 *   k  requested = disclosed permissions
 *   d  depth of the presenting credential (Root = 0)
 *   chain  permission count per level (E5)
 *   p  Root representation: exact | directory | mixed; leaf: exact | directory
 *   dirs  number of directories; h  share of update_file; g  operation kinds
 *   r  resource URI length (characters)
 * Configurations: delemas, capagent-per-permission, capagent-grouped.
 * CapAgent depth >= 2 runs only at the native-chain layer (the adapter's
 * Root/Child identification locks exist for depth 0 and 1 only).
 */
// Branch experiment/randomized-batch-verification: two DeleMAS configurations
// (reference individual membership verification, experimental randomized batch).
export const CONFIGURATIONS = ["delemas-individual", "delemas-randomized-batch", "capagent-per-permission", "capagent-grouped"];

const P = (campaign, id, params, extra = {}) => ({campaign, id: `${campaign}-${id}`, params, ...extra});

export const CAMPAIGNS = {
  E1: {
    title: "Permission cardinality n (k = 1, d = 1, exact)",
    question: "Does credential and evidence size or time depend on the number of held permissions when one is exercised?",
    points: () => [1, 4, 8, 16, 32, 64, 128].map(n => P("E1", `n${n}`, {n, k: 1, d: 1}))
  },
  E2: {
    title: "Requested permissions k (n = 64, d = 1, exact)",
    question: "How do evidence size, construction and verification grow with the number of exercised permissions; is there a size crossover?",
    points: () => [1, 2, 4, 8, 16, 32, 64].map(k => P("E2", `k${k}`, {n: 64, k, d: 1}))
  },
  E3: {
    title: "Delegation depth d (n = 8 at every level, k = 4, exact)",
    question: "How do issuance, evidence and verification scale with the delegation depth?",
    points: () => [0, 1, 2, 4, 8, 10].map(d => P("E3", `d${d}`, {n: 8, k: 4, d}))
  },
  E4: {
    title: "Full disclosure n = k (d = 1, exact)",
    question: "What does exercising the entire delegated set cost at equal authority?",
    points: () => [1, 4, 8, 16, 32, 64, 128].map(n => P("E4", `n${n}`, {n, k: n, d: 1}))
  },
  E5: {
    title: "Progressive attenuation (halving per level from 64; k = leaf set)",
    question: "Joint effect of depth and decreasing permission count, against the constant-n chains of E3.",
    points: () => [1, 2, 3, 4, 5, 6].map(d => {
      const chain = Array.from({length: d + 1}, (_, j) => 64 >> j);
      return P("E5", `d${d}`, {n: chain[d], k: chain[d], d, chain});
    })
  },
  E6: {
    title: "Ancestor evidence (d = 1, k = 8): exact, one directory, 2 and 8 distinct directories",
    question: "How does the number of distinct ancestor permission objects affect DeleMAS evidence and verification? (CapAgent: exact-under-exact vs exact-under-prefix chains)",
    points: () => [
      P("E6", "exact", {n: 8, k: 8, d: 1, p: "exact"}),
      P("E6", "dir1", {n: 8, k: 8, d: 1, p: "directory", dirs: 1}),
      P("E6", "dir2", {n: 8, k: 8, d: 1, p: "directory", dirs: 2}),
      P("E6", "dir8", {n: 8, k: 8, d: 1, p: "directory", dirs: 8}),
      P("E6", "mixed2", {n: 8, k: 8, d: 1, p: "mixed", dirs: 2}),
      P("E6", "dir1-d2", {n: 8, k: 8, d: 2, p: "directory", dirs: 1})
    ]
  },
  E7: {
    title: "Representation and grouping (n = k = 16, d = 1)",
    question: "How do directory grants, mixed scopes and operation heterogeneity change capability count, sizes and verification?",
    points: () => [
      P("E7", "exact-g1", {n: 16, k: 16, d: 1}),
      P("E7", "leafdir", {n: 16, k: 16, d: 1, leaf: "directory"}),
      P("E7", "mixed", {n: 16, k: 16, d: 1, p: "mixed", dirs: 4}),
      P("E7", "h25", {n: 16, k: 16, d: 1, h: 0.25}),
      P("E7", "h50", {n: 16, k: 16, d: 1, h: 0.5}),
      P("E7", "g2", {n: 16, k: 16, d: 1, g: 2}),
      P("E7", "g4", {n: 16, k: 16, d: 1, g: 4}),
      P("E7", "n15", {n: 15, k: 15, d: 1}),
      P("E7", "n31", {n: 31, k: 31, d: 1})
    ]
  },
  E8: {
    title: "Resource identifier length r (n = k = 8, d = 1, exact)",
    question: "How much of the representation grows with the URI length (plaintext permissions vs hashed tokens)?",
    points: () => [64, 128, 256, 512, 1024].map(r => P("E8", `r${r}`, {n: 8, k: 8, d: 1, r}))
  },
  E9: {
    title: "Integration layers (n = k = 8, d = 1, exact): native, binding, adapter, Gateway verifier",
    question: "How much do bindings, adapters and the Gateway verifier add to the native mechanism?",
    points: () => [P("E9", "n8", {n: 8, k: 8, d: 1}, {layers: "all"}), P("E9", "n1", {n: 1, k: 1, d: 1}, {layers: "all"})]
  },
  E11: {
    title: "Scenarios of the base construction's evaluation (paper level L = depth L-1; 10 permissions)",
    question: "Replicates the three published scenarios on both mechanisms: retain-one attenuation, permission count at the deepest level, least/maximum disclosure along the chain.",
    points: () => [
      // retain one, delegate the rest: level L holds 11-L permissions and presents all of them
      ...Array.from({length: 10}, (_, d) => {
        const chain = Array.from({length: d + 1}, (_, j) => 10 - j);
        return P("E11", `retain-d${d}`, {n: chain[d], k: chain[d], d, chain});
      }),
      // chain of 10 levels (depth 9), every level forwards all n permissions, the last presents all
      ...[1, 2, 4, 6, 8, 10].map(n => P("E11", `perms-n${n}`, {n, k: n, d: 9})),
      // 10 permissions at every level, disclose 1 (least privilege) or 10 (maximum)
      ...[0, 1, 2, 4, 6, 9].flatMap(d => [1, 10].map(k => P("E11", `disclose-k${k}-d${d}`, {n: 10, k, d})))
    ]
  },
  E10: {
    title: "Infrastructure (DeleMAS): in-memory trust vs Anvil with process / persistent DID resolver",
    question: "Which share of the deployed verification time is identity and status infrastructure?",
    external: "docs/reproducibility/multi-permission-verification/run_evm.sh (needs Docker and the delemas-chain:local image)",
    points: () => [1, 8].map(k => P("E10", `k${k}`, {n: 8, k, d: 1}, {configurations: ["delemas-individual", "delemas-randomized-batch"]}))
  }
};

export const SMOKE = {reps: 3, warmup: 1};
export const DEFAULT = {reps: 100, warmup: 10};
