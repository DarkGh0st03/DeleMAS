// Write-set mode checks on large repositories: the tree is read directory by
// directory (non-recursive, all pages), never as one recursive listing that
// Gitea truncates above its page cap.
import assert from "node:assert/strict";
import test from "node:test";
import {createHash} from "node:crypto";
import {GiteaClient} from "../src/gitea-client.ts";
import {ProviderConflictError, ProviderUnavailableError} from "../src/errors.ts";

const sha = (s: string) => createHash("sha1").update(s).digest("hex");
type Entry = {path: string; mode: string; type: string; sha: string};
/** A fake Gitea tree API with Gitea's paging: per_page capped at 1000,
 * `truncated` true while more entries follow. */
function fakeGitea(files: Record<string, string>, {cap = 1000} = {}) {
  const trees = new Map<string, Entry[]>();
  // Group paths by directory once, then build each tree bottom-up (linear).
  const children = new Map<string, Map<string, string | null>>(); // dir -> name -> mode (null: subdir)
  for (const [path, mode] of Object.entries(files)) {
    const parts = path.split("/");
    for (let i = 0; i < parts.length; i++) {
      const dir = parts.slice(0, i).join("/");
      if (!children.has(dir)) children.set(dir, new Map());
      children.get(dir)!.set(parts[i], i === parts.length - 1 ? mode : null);
    }
  }
  const build = (dir: string): string => {
    const list: Entry[] = [...children.get(dir)!].map(([name, mode]) => mode === null
      ? {path: name, mode: "040000", type: "tree", sha: build(dir ? dir + "/" + name : name)}
      : {path: name, mode, type: mode === "160000" ? "commit" : "blob", sha: sha("blob:" + dir + "/" + name)})
      .sort((a, b) => a.path.localeCompare(b.path));
    const id = sha("tree:" + dir + JSON.stringify(list.map(e => e.path + e.sha)));
    trees.set(id, list);
    return id;
  };
  const rootTree = build(""), commit = sha("commit:" + rootTree);
  trees.set(commit, trees.get(rootTree)!);
  const calls: string[] = [];
  const fetchFn = (async (input: string | URL) => {
    const url = new URL(String(input));
    calls.push(url.pathname + url.search);
    const m = /\/git\/trees\/([a-f0-9]{40})$/u.exec(url.pathname);
    if (!m || !trees.has(m[1])) return new Response("{}", {status: 404});
    if (url.searchParams.get("recursive")) throw Error("recursive listing must not be used");
    const per = Math.min(Number(url.searchParams.get("per_page") ?? cap), cap), page = Number(url.searchParams.get("page") ?? 1);
    const all = trees.get(m[1])!, start = per * (page - 1);
    return new Response(JSON.stringify({sha: m[1], tree: all.slice(start, start + per),
      truncated: start + per < all.length, page, total_count: all.length}), {status: 200});
  }) as typeof fetch;
  return {commit, calls, client: new GiteaClient({baseUrl: "http://gitea:3000/", token: "t", owner: "o",
    repository: "r", fetchFn})};
}

test("modes of written paths on a repository far above the page cap", async () => {
  const files: Record<string, string> = {"src/app/main.py": "100644", "bin/run.sh": "100755", "vendor/lib": "160000"};
  for (let i = 0; i < 6000; i++) files[`pkg/m${i % 40}/file${i}.py`] = "100644";
  for (let i = 0; i < 2500; i++) files[`big/f${String(i).padStart(4, "0")}.txt`] = "100644";
  const {client, commit, calls} = fakeGitea(files);
  const out = await client.getTreeModes(commit, ["src/app/main.py", "bin/run.sh", "big/f2499.txt", "src/app/new.py",
    "missing/dir/x.py", "vendor/lib", "src/app/main.py/child"]);
  assert.deepEqual(Object.fromEntries(out), {
    "src/app/main.py": {mode: "100644", type: "blob"}, "bin/run.sh": {mode: "100755", type: "blob"},
    "big/f2499.txt": {mode: "100644", type: "blob"}, "vendor/lib": {mode: "160000", type: "commit"}});
  // Each directory is listed once; the 2500-entry directory takes 3 pages.
  assert.equal(calls.filter(c => c.includes("page=3")).length, 1);
  assert.ok(calls.length <= 8, calls.join("\n"));
});

test("cost depends on the written paths, not on the repository size", async () => {
  const files: Record<string, string> = {"a/b/c.ts": "100644"};
  for (let i = 0; i < 3000; i++) files[`other/x${i}/y.ts`] = "100644";
  const {client, commit, calls} = fakeGitea(files);
  assert.equal((await client.getTreeModes(commit, ["a/b/c.ts"])).get("a/b/c.ts")?.mode, "100644");
  // root (1 page: 2 top-level entries), a, a/b
  assert.equal(calls.length, 3);
});

test("untrusted requests and malformed listings fail closed", async () => {
  const {client, commit} = fakeGitea({"a.ts": "100644"});
  await assert.rejects(client.getTreeModes("main", ["a.ts"]), ProviderConflictError);
  for (const bad of ["../a.ts", "/a.ts", "a//b.ts", "a/%2e.ts", "a\\b.ts", ""])
    await assert.rejects(client.getTreeModes(commit, [bad]), ProviderConflictError, bad);
  const respond = (body: unknown) => new GiteaClient({baseUrl: "http://g/", token: "t", owner: "o", repository: "r",
    fetchFn: (async () => new Response(JSON.stringify(body), {status: 200})) as typeof fetch});
  for (const body of [{tree: [], truncated: true}, {tree: "x", truncated: false}, {tree: []},
    {tree: [{path: "a/b", mode: "100644", type: "blob", sha: "a".repeat(40)}], truncated: false},
    {tree: [{path: "a", mode: "100644", type: "blob", sha: "zz"}], truncated: false}])
    await assert.rejects(respond(body).getTreeModes(commit, ["a"]), ProviderUnavailableError, JSON.stringify(body));
  // A directory beyond the listing bound is refused, never read partially.
  const endless = new GiteaClient({baseUrl: "http://g/", token: "t", owner: "o", repository: "r",
    fetchFn: (async (u: string) => new Response(JSON.stringify({truncated: true,
      tree: [{path: "e" + new URL(u).searchParams.get("page"), mode: "100644", type: "blob", sha: "b".repeat(40)}]}),
    {status: 200})) as typeof fetch});
  await assert.rejects(endless.getTreeModes(commit, ["zzz"]), /listing bound/u);
});
