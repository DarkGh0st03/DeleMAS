/**
 * Deterministic workloads of the controlled offline campaign.
 *
 * A workload is the EXPLICIT authority of one experimental point:
 *   levels[0]  permissions of the Root (issued by the Engineer, depth 0)
 *   levels[j]  permissions of the credential at depth j (j = 1..d)
 *   requested  permissions presented by the holder at depth d
 * Both mechanisms receive exactly these lists (DeleMAS: Rust core;
 * CapAgent: encoding.mjs). Every permission at level j is covered by a
 * permission at level j-1 (same operation; equal resource, or a directory
 * that contains it), and every requested permission is held at level d.
 *
 * Resources are synthetic Gitea URIs of the PoC form
 *   gitea://gitea.local/bench/repo/branches/main/{files|directories}/<path>
 */
export const REPO = "gitea://gitea.local/bench/repo/branches/main";
export const OPS = ["read_file", "update_file", "create_file", "delete_file"];

const pad3 = i => String(i).padStart(3, "0");

/**
 * Exact file resource number i. With `r` (target URI length in characters),
 * the path gets one filler directory so that the URI has exactly r
 * characters (r >= the natural length, otherwise the natural URI is kept).
 */
export function fileUri(i, {r, dir} = {}) {
  const base = dir === undefined ? `${REPO}/files/src` : `${REPO}/files/src/d${pad3(dir)}`;
  const name = `m${pad3(i)}.ts`;
  const natural = `${base}/${name}`;
  if (!r || r <= natural.length + 2) return natural;
  const filler = "x".repeat(r - natural.length - 1);
  return `${base}/${filler}/${name}`;
}
export const dirUri = j => `${REPO}/directories/src/d${pad3(j)}`;

/** Operation of permission i for a share h of non-read operations spread evenly (g operation kinds). */
export function opOf(i, {h = 0, g = 1} = {}) {
  if (g > 1) return OPS[i % g];
  return h > 0 && Math.floor((i + 1) * h) > Math.floor(i * h) ? "update_file" : "read_file";
}

const perm = (resource, operation) => ({resource, operation});

/**
 * Builds the workload of one point.
 *   n      permissions held at depth d (the credential exercised)
 *   k      requested permissions (the first k of the leaf set)
 *   d      depth of the presenting credential (0 = Root)
 *   chain  permission counts per level [n0 >= n1 >= ... >= nd] (default: n at every level)
 *   p      representation of the ROOT when d >= 1:
 *            "exact"      the Root holds the exact files;
 *            "directory"  every file lies in one of `dirs` directories and the
 *                         Root holds one directory grant per (directory, operation);
 *            "mixed"      odd-numbered files lie in directories (Root: directory
 *                         grants), even-numbered ones are held exactly.
 *          Intermediate and leaf levels hold exact files.
 *   leaf   "exact" (default) or "directory": every level holds directory grants
 *          (prefix under prefix) and the holder presents them.
 *   dirs   number of directories (default 1)
 *   h, g   operation heterogeneity (share of update_file) or g operation kinds
 *   r      target resource URI length (characters)
 */
export function buildWorkload({n, k, d = 1, chain, p = "exact", dirs = 1, h = 0, g = 1, r, leaf = "exact"}) {
  const counts = chain ?? Array.from({length: d + 1}, () => n);
  if (counts.length !== d + 1) throw Error("chain length must be d+1");
  for (let j = 1; j < counts.length; j++) if (counts[j] > counts[j - 1]) throw Error("chain must not grow");
  if (k > counts[d]) throw Error("k > n");
  const dedup = list => {
    const seen = new Set();
    return list.filter(x => { const key = x.operation + " " + x.resource; if (seen.has(key)) return false; seen.add(key); return true; });
  };
  let levels;
  if (leaf === "directory") {
    levels = counts.map(m => Array.from({length: m}, (_, i) => perm(dirUri(i), opOf(i, {h, g}))));
  } else {
    const inDir = i => d >= 1 && (p === "directory" || (p === "mixed" && i % 2 === 1));
    const file = i => perm(fileUri(i, {r, dir: inDir(i) ? i % dirs : undefined}), opOf(i, {h, g}));
    const files = m => Array.from({length: m}, (_, i) => file(i));
    levels = counts.map((m, j) => {
      if (j > 0 || d === 0 || p === "exact") return files(m);
      // Root of a directory/mixed workload: directory grants for the files in directories.
      return dedup(files(m).map((x, i) => inDir(i) ? perm(dirUri(i % dirs), x.operation) : x));
    });
  }
  levels = levels.map(dedup);
  return {levels, requested: levels[d].slice(0, k)};
}

/** Coverage check used by the generator's self-test (Gitea containment, same operation). */
export function covers(parent, child) {
  if (parent.operation !== child.operation) return false;
  if (parent.resource === child.resource) return true;
  const m = parent.resource.match(/^(.*)\/directories\/(.*)$/u);
  if (!m) return false;
  const [, branch, path] = m;
  const c = child.resource.match(/^(.*)\/(files|directories)\/(.*)$/u);
  return !!c && c[1] === branch && (c[3] === path || c[3].startsWith(path + "/"));
}

/** Throws unless every level is covered by the previous one and requested is held. */
export function checkWorkload({levels, requested}) {
  for (let j = 1; j < levels.length; j++)
    for (const q of levels[j])
      if (!levels[j - 1].some(pp => covers(pp, q))) throw Error(`level ${j} permission not covered: ${q.operation} ${q.resource}`);
  const leaf = levels.at(-1);
  for (const q of requested)
    if (!leaf.some(x => x.operation === q.operation && x.resource === q.resource)) throw Error("requested permission not held");
}
