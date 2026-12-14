/**
 * Hierarchical view of a permission proposal for the Engineer's review.
 *
 * Presentation and interaction only. The tree groups the PROPOSED permissions
 * by repository, work branch and path; it never creates a permission:
 *   - a directory node is a visual grouping of the proposed permissions
 *     beneath it. Selecting it selects exactly those permission ids, never a
 *     broader directory permission;
 *   - a directory-scoped permission (".../directories/<path>") is shown only
 *     when the proposal contains it, as an explicit item of its directory.
 * The Engineer approves a set of proposal permission ids. The server maps the
 * ids back to the proposal and signs exactly those (resource, operation)
 * pairs, so filtering, collapsing or ordering cannot change the signed set.
 *
 * Loaded as a classic script by the console page (window.ReviewTree) and
 * imported by the Node tests; it has no dependencies and touches no DOM.
 */
(function (root) {
  "use strict";

  const REPOSITORY_OPERATIONS = new Set(["create_branch", "create_pull_request", "read_repository"]);
  const OPERATION_ORDER = ["read_file", "create_file", "update_file", "list_directory", "run_tests",
    "create_branch", "create_pull_request", "read_repository"];
  const OPERATION_LABELS = {read_file: "read", create_file: "create", update_file: "update",
    list_directory: "list", run_tests: "run tests", create_branch: "create branch",
    create_pull_request: "create pull request", read_repository: "read repository"};
  /** Operation families used by the filter. */
  const OPERATION_KINDS = {read_file: "read", list_directory: "read", read_repository: "read",
    create_file: "create", update_file: "update"};
  const kindOf = op => OPERATION_KINDS[op] ?? "other";
  const opRank = op => { const i = OPERATION_ORDER.indexOf(op); return i < 0 ? OPERATION_ORDER.length : i; };

  function decodeSegments(text) {
    return text.split("/").map(s => { try { return decodeURIComponent(s); } catch { return s; } });
  }

  /** Classifies one proposed resource. Unknown shapes stay visible as "other". */
  function parseResource(uri) {
    const m = /^gitea:\/\/([^/]+)\/([^/]+)\/([^/]+)(?:\/branches\/([^/]+)(?:\/(files|directories)(?:\/(.+))?)?)?$/u
      .exec(typeof uri === "string" ? uri : "");
    if (!m) return {scope: "other", branch: "", path: [], text: String(uri ?? "")};
    const branch = m[4] ? decodeSegments(m[4])[0] : "";
    if (!m[4]) return {scope: "repository", branch: "", path: [], text: "repository " + m[2] + "/" + m[3]};
    if (!m[5]) return {scope: "branch", branch, path: [], text: "branch " + branch};
    const path = m[6] ? decodeSegments(m[6]) : [];
    if (m[5] === "files") return {scope: path.length ? "file" : "other", branch, path, text: path.join("/")};
    return {scope: "directory", branch, path, text: path.length ? path.join("/") + "/" : "(entire branch)"};
  }

  const byName = (a, b) => a.label < b.label ? -1 : a.label > b.label ? 1 : 0;

  /**
   * Builds the tree. Node kinds: "group" (repository, branch, other), "dir"
   * (visual grouping, or holder of explicit directory-scoped permissions)
   * and "file". Every node lists the proposal ids it directly holds; group
   * selection uses the ids held by the node and its descendants only.
   */
  function build(permissions) {
    if (!Array.isArray(permissions)) throw Error("permissions must be an array");
    const perms = new Map(), nodes = new Map(), ids = new Set();
    const node = (id, kind, label, parent, path) => {
      const n = {id, kind, label, parent: parent ? parent.id : null, path, children: [], permissions: [],
        scopePermissions: []};
      nodes.set(id, n); if (parent) parent.children.push(n);
      return n;
    };
    const top = node("root", "group", "", null, "");
    const repo = node("g:repository", "group", "Repository", top, "");
    const branchNode = node("g:branch", "group", "Work branch", top, "");
    const files = node("d:", "dir", "Files", top, "");
    const other = node("g:other", "group", "Other resources", top, "");
    let branchName = "";
    for (const p of permissions) {
      if (!p || typeof p.id !== "string" || ids.has(p.id)) throw Error("permission ids must be unique strings");
      ids.add(p.id);
      const r = parseResource(p.resource);
      const entry = {id: p.id, operation: p.operation, resource: p.resource, scope: r.scope,
        path: r.path.join("/"), label: r.text, kind: kindOf(p.operation)};
      perms.set(p.id, entry);
      if (r.branch && !branchName) branchName = r.branch;
      if (r.scope === "repository" && REPOSITORY_OPERATIONS.has(p.operation)) { repo.permissions.push(p.id); continue; }
      if (r.scope === "branch") { branchNode.permissions.push(p.id); continue; }
      if (r.scope !== "file" && r.scope !== "directory") { other.permissions.push(p.id); continue; }
      let at = files;
      const dirs = r.scope === "file" ? r.path.slice(0, -1) : r.path;
      for (let i = 0; i < dirs.length; i++) {
        const key = "d:" + dirs.slice(0, i + 1).join("/");
        at = nodes.get(key) ?? node(key, "dir", dirs[i], at, dirs.slice(0, i + 1).join("/"));
      }
      if (r.scope === "directory") { at.scopePermissions.push(p.id); continue; }
      const fileKey = "f:" + r.path.join("/");
      const file = nodes.get(fileKey) ?? node(fileKey, "file", r.path.at(-1), at, r.path.join("/"));
      file.permissions.push(p.id);
    }
    if (branchName) branchNode.label = "Work branch " + branchName;
    // Stable presentation order: directories before files, then by name;
    // permissions of one item by operation. Order never affects the grant.
    const order = n => {
      n.children.sort((a, b) => (a.kind === "file") - (b.kind === "file") || byName(a, b));
      const sortIds = list => list.sort((a, b) => opRank(perms.get(a).operation) - opRank(perms.get(b).operation) ||
        (perms.get(a).label < perms.get(b).label ? -1 : 1));
      sortIds(n.permissions); sortIds(n.scopePermissions);
      n.children.forEach(order);
    };
    const groups = [...top.children];
    order(top);
    top.children = groups; // repository, work branch, files, other: fixed order
    // Compact single-child directory chains (a/b/c/ shown as one row). The
    // merged node keeps the id of its deepest directory; the permissions
    // beneath it are unchanged.
    const compact = n => {
      n.children = n.children.map(c => {
        while (c.kind === "dir" && c.children.length === 1 && c.children[0].kind === "dir" &&
               !c.permissions.length && !c.scopePermissions.length) {
          const only = c.children[0];
          nodes.delete(c.id);
          only.label = c.label + "/" + only.label; only.parent = n.id;
          c = only;
        }
        compact(c);
        return c;
      });
    };
    compact(top);
    // Drop empty top-level groups.
    top.children = top.children.filter(c => under(c).length);
    for (const id of [...nodes.keys()]) {
      const n = nodes.get(id);
      if (n.kind === "group" && n.id !== "root" && !top.children.includes(n)) nodes.delete(id);
    }
    if (!top.children.includes(files)) nodes.delete(files.id);
    return {root: top, nodes, permissions: perms, total: perms.size};

    function under(n) { return [...n.permissions, ...n.scopePermissions, ...n.children.flatMap(under)]; }
  }

  /** All proposal ids held by a node and its descendants (document order). */
  function permissionsUnder(tree, nodeId) {
    const n = tree.nodes.get(nodeId);
    if (!n) throw Error("unknown node " + nodeId);
    const out = [];
    const walk = x => { out.push(...x.scopePermissions, ...x.permissions); x.children.forEach(walk); };
    walk(n);
    return out;
  }

  /** Filter: every whitespace-separated term must appear in the resource
   * path or the operation; `kind` restricts to an operation family. An
   * empty filter matches every permission. Returns the set of matching ids. */
  function filterIds(tree, {query = "", kind = "all"} = {}) {
    const terms = String(query).toLowerCase().split(/\s+/u).filter(Boolean);
    const out = new Set();
    for (const p of tree.permissions.values()) {
      if (kind !== "all" && p.kind !== kind) continue;
      const hay = (p.label + " " + p.operation + " " + (OPERATION_LABELS[p.operation] ?? "") +
        (p.scope === "directory" ? " directory-scope" : "")).toLowerCase();
      if (terms.every(t => hay.includes(t))) out.add(p.id);
    }
    return out;
  }

  /** Check state of a node over the ids that are currently visible. */
  function nodeState(tree, nodeId, selected, visible) {
    const ids = permissionsUnder(tree, nodeId).filter(id => !visible || visible.has(id));
    const on = ids.filter(id => selected.has(id)).length;
    return {total: ids.length, selected: on,
      state: !ids.length ? "empty" : on === 0 ? "unchecked" : on === ids.length ? "checked" : "indeterminate"};
  }

  /** States of every node in one bottom-up pass (linear in the tree size),
   * used to refresh the whole view after any change. */
  function states(tree, selected, visible) {
    const out = new Map();
    const walk = n => {
      let total = 0, on = 0;
      for (const id of [...n.scopePermissions, ...n.permissions]) {
        if (visible && !visible.has(id)) continue;
        total++; if (selected.has(id)) on++;
      }
      for (const c of n.children) { const s = walk(c); total += s.total; on += s.selected; }
      const s = {total, selected: on,
        state: !total ? "empty" : on === 0 ? "unchecked" : on === total ? "checked" : "indeterminate"};
      out.set(n.id, s);
      return s;
    };
    walk(tree.root);
    return out;
  }

  /** Bulk (de)selection of a node: only the proposal ids beneath it that are
   * visible under the current filter. Hidden ids keep their state. */
  function setNode(tree, nodeId, value, selected, visible) {
    const next = new Set(selected);
    for (const id of permissionsUnder(tree, nodeId)) {
      if (visible && !visible.has(id)) continue;
      if (value) next.add(id); else next.delete(id);
    }
    return next;
  }

  /** Single permission toggle; refuses ids that are not in the proposal. */
  function setPermission(tree, id, value, selected) {
    if (!tree.permissions.has(id)) throw Error("not a proposed permission: " + id);
    const next = new Set(selected);
    if (value) next.add(id); else next.delete(id);
    return next;
  }

  /** Ids of the selection, in proposal order: what the console submits. */
  function selectedIds(tree, selected) {
    return [...tree.permissions.keys()].filter(id => selected.has(id));
  }

  /** The exact authority the Engineer is about to sign, grouped by operation,
   * plus what was removed. Built only from proposal entries. */
  function summary(tree, selected) {
    const groups = new Map();
    let removed = 0;
    for (const p of tree.permissions.values()) {
      if (!selected.has(p.id)) { removed++; continue; }
      if (!groups.has(p.operation)) groups.set(p.operation, []);
      groups.get(p.operation).push({id: p.id, label: p.label, scope: p.scope, resource: p.resource});
    }
    const operations = [...groups.keys()].sort((a, b) => opRank(a) - opRank(b) || (a < b ? -1 : 1))
      .map(op => ({operation: op, label: OPERATION_LABELS[op] ?? op,
        items: groups.get(op).sort((a, b) => a.label < b.label ? -1 : a.label > b.label ? 1 : 0)}));
    return {selected: selected.size, total: tree.total, removed, operations,
      directoryScoped: operations.flatMap(g => g.items).filter(i => i.scope === "directory").length};
  }

  const api = {parseResource, build, permissionsUnder, filterIds, nodeState, states, setNode, setPermission,
    selectedIds, summary, OPERATION_LABELS, kindOf};
  root.ReviewTree = Object.freeze(api);
})(typeof window !== "undefined" ? window : globalThis);
