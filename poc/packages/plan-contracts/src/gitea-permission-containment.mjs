/**
 * Conservative mirror of the canonical Gitea-directory containment
 * implemented by Core Rust ResourceUri::contains_resource().
 *
 * Preflight only: this function does NOT verify accumulator witnesses, VP
 * signatures, trust/status, or OPA. A successful request still MUST be
 * checked by the native Rust verifier with the concrete required permission.
 */
const SCOPED_OPS=new Set(["read_file","update_file","create_file","list_directory"]);
const SEG=/^[A-Za-z0-9_@.-]+$/u;
const HOST=/^[a-z0-9][a-z0-9.-]*$/u;
// The repository base branch (any safe name, e.g. main or master) or an
// agents' work branch (strict feature/ form).
const BRANCH=/^(?:(?!feature\/)[A-Za-z0-9][A-Za-z0-9._/-]{0,99}|feature\/[a-z0-9][a-z0-9./_-]*)$/u;

function scope(resource) {
 if(typeof resource!=="string"||resource.length>1024||
    !resource.startsWith("gitea://"))return null;
 const p=resource.slice(8).split("/");
 if(p.length<6||!HOST.test(p[0])||
    !SEG.test(p[1])||!SEG.test(p[2])||
    p[3]!=="branches"||
    (p[5]!=="directories"&&p[5]!=="files")||
    (p[5]==="files"&&p.length===6))return null;
 let branch;
 try{branch=decodeURIComponent(p[4]);}
 catch{return null;}
 if(!BRANCH.test(branch)||branch.includes("..")||
    branch.includes("//")||branch.endsWith("/")||
    encodeURIComponent(branch)!==p[4])return null;
 const prefix=p.slice(0,5).join("/");
 const path=p.slice(6);
 if(path.some(v=>!SEG.test(v)||v==="."||v===".."||
    v.includes("..")||v.includes("%")))return null;
 return {prefix,kind:p[5],path};
}
// Application tests may use dotted filenames (user.service.test.ts) but never
// empty/double-dot path components. Runner configuration is outside this scope.
/**
 * Repository-owned application-test source policy. Constructed ONLY by a
 * trusted provisioner, never from ADK tool arguments or A2A/model output.
 * Every check requires the profile of the session's repository: without a
 * trusted profile nothing is a project test source.
 * This describes eligible test sources, NOT a DC, VP or permission grant.
 */
const TRUSTED_TEST_PROFILES=new WeakSet();
const ROOT_PART=/^[A-Za-z0-9_-]+$/u;
const FILE_STEM=/^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/u;
const TEST_SUFFIX=/^\.(?:test|spec)\.(?:[cm]?js|tsx?|jsx?)$/u;
const FORBIDDEN_TEST_ROOT_SEGMENTS=new Set([
 "runner",".github","node_modules"
]);
export function createTrustedProjectTestSourceProfile(value) {
 if(value&&typeof value==="object"&&!Array.isArray(value)&&
    Object.hasOwn(value,"version"))
  return createVersion2TestSourceProfile(value);
 const valid=value&&typeof value==="object"&&!Array.isArray(value)&&
  Object.getPrototypeOf(value)===Object.prototype&&
  Object.keys(value).sort().join(",")==="roots,suffixes";
 if(!valid||!Array.isArray(value.roots)||!Array.isArray(value.suffixes)||
    value.roots.length<1||value.roots.length>16||
    value.suffixes.length<1||value.suffixes.length>8||
    new Set(value.roots).size!==value.roots.length||
    new Set(value.suffixes).size!==value.suffixes.length)
  throw Error("Invalid trusted project-test profile");
 for(const root of value.roots){
  if(typeof root!=="string"||root.length>160||
     root.split("/").some(s=>!ROOT_PART.test(s)||
       FORBIDDEN_TEST_ROOT_SEGMENTS.has(s.toLowerCase())))
   throw Error("Invalid trusted project-test root");
 }
 if(value.suffixes.some(s=>typeof s!=="string"||!TEST_SUFFIX.test(s)))
  throw Error("Invalid trusted project-test suffix");
 const profile=Object.freeze({
  roots:Object.freeze([...value.roots]),
  suffixes:Object.freeze([...value.suffixes])
 });
 TRUSTED_TEST_PROFILES.add(profile);
 return profile;
}
/*
 * Version 2: structured naming conventions from a CLOSED vocabulary, for
 * projects in other languages. No regular expressions, wildcards or free
 * text. Version-1 profiles ({roots, suffixes}) keep their own validation and
 * matching above and below, unchanged.
 */
export const TEST_SOURCE_PROFILE_VERSION_2=2;
export const TEST_SOURCE_EXTENSIONS=Object.freeze([".js",".cjs",".mjs",".jsx",".ts",".tsx",
 ".py",".java",".kt",".go",".rs"]);
export const TEST_SOURCE_PREFIXES=Object.freeze(["test_"]);
export const TEST_SOURCE_SUFFIXES=Object.freeze([".test",".spec","_test","_spec","Test","Tests","IT"]);
/** Roots whose files are tests by location alone (e.g. Rust integration
 * tests in tests/): the only roots allowed with an affix-less convention. */
export const DEDICATED_TEST_ROOTS=Object.freeze(["test","tests","src/test/java","src/test/kotlin"]);
/** "." means anywhere in the repository (co-located tests, e.g. Go). */
export const ANYWHERE_TEST_ROOT=".";
// Never test sources at any depth (version 2).
const FORBIDDEN_TEST_SEGMENTS_V2=new Set(["runner",".github","node_modules","vendor",".git"]);
// Build, manifest, test-runner and CI configuration: never test sources,
// whatever the convention. Changing them stays an Engineer decision.
const INFRASTRUCTURE_NAMES=new Set(["package.json","package-lock.json","go.mod","go.sum",
 "Cargo.toml","Cargo.lock","pom.xml","pyproject.toml","setup.py","setup.cfg","Makefile",
 "Dockerfile","conftest.py","pytest.ini","tox.ini","noxfile.py","build.rs"]);
// [prefix, required ending] pairs, e.g. requirements*.txt, build.gradle*.
const INFRASTRUCTURE_PATTERNS=[["build.gradle",""],["settings.gradle",""],["requirements",".txt"],
 ["jest.config.",""],["vitest.config.",""],["karma.conf.",""],["playwright.config.",""],
 [".gitlab-ci",""],[".travis",""],[".pre-commit",""]];
const CONVENTION_KEYS=new Set(["prefix","suffix","extension"]);
const STEM_V2=/^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/u;
const AFFIX_BASE=/^[A-Za-z0-9](?:[A-Za-z0-9_-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9_-]+)*$/u;
export function isTestSourceInfrastructureName(name){
 return typeof name==="string"&&(INFRASTRUCTURE_NAMES.has(name)||
  INFRASTRUCTURE_PATTERNS.some(([p,end])=>name.startsWith(p)&&name.endsWith(end)));
}
function createVersion2TestSourceProfile(value){
 const fail=reason=>{throw Error("Invalid trusted project-test profile: "+reason);};
 if(Object.getPrototypeOf(value)!==Object.prototype||
    Object.keys(value).sort().join(",")!=="conventions,roots,version")
  fail("version 2 needs exactly version, roots and conventions");
 if(value.version!==TEST_SOURCE_PROFILE_VERSION_2)fail("unsupported version");
 const {roots,conventions}=value;
 if(!Array.isArray(roots)||roots.length<1||roots.length>16||new Set(roots).size!==roots.length)
  fail("between 1 and 16 distinct test roots are required");
 for(const root of roots){
  if(root===ANYWHERE_TEST_ROOT)continue;
  if(typeof root!=="string"||root.length>160||
     root.split("/").some(s=>!ROOT_PART.test(s)||FORBIDDEN_TEST_SEGMENTS_V2.has(s.toLowerCase())))
   fail("test roots must be relative project paths of safe segments, or \".\"");
 }
 if(roots.includes(ANYWHERE_TEST_ROOT)&&roots.length!==1)
  fail("\".\" (anywhere) cannot be combined with other test roots");
 if(!Array.isArray(conventions)||conventions.length<1||conventions.length>8)
  fail("between 1 and 8 naming conventions are required");
 const seen=new Set();
 const out=conventions.map(c=>{
  if(!c||typeof c!=="object"||Array.isArray(c)||Object.getPrototypeOf(c)!==Object.prototype||
     Object.keys(c).some(k=>!CONVENTION_KEYS.has(k)))
   fail("a convention has only prefix or suffix, and extension");
  if(!TEST_SOURCE_EXTENSIONS.includes(c.extension))
   fail("extension must be one of "+TEST_SOURCE_EXTENSIONS.join(" "));
  const hasPrefix=Object.hasOwn(c,"prefix"),hasSuffix=Object.hasOwn(c,"suffix");
  if(hasPrefix&&hasSuffix)fail("a convention has at most one affix");
  if(hasPrefix&&!TEST_SOURCE_PREFIXES.includes(c.prefix))
   fail("prefix must be one of "+TEST_SOURCE_PREFIXES.join(" "));
  if(hasSuffix&&!TEST_SOURCE_SUFFIXES.includes(c.suffix))
   fail("suffix must be one of "+TEST_SOURCE_SUFFIXES.join(" "));
  if(!hasPrefix&&!hasSuffix&&!roots.every(r=>DEDICATED_TEST_ROOTS.includes(r)))
   fail("a convention without prefix or suffix needs dedicated test roots only ("+
    DEDICATED_TEST_ROOTS.join(", ")+")");
  const key=JSON.stringify([c.prefix??"",c.suffix??"",c.extension]);
  if(seen.has(key))fail("duplicate convention");
  seen.add(key);
  return Object.freeze({...(hasPrefix?{prefix:c.prefix}:{}),...(hasSuffix?{suffix:c.suffix}:{}),
   extension:c.extension});
 });
 const profile=Object.freeze({version:TEST_SOURCE_PROFILE_VERSION_2,
  roots:Object.freeze([...roots]),conventions:Object.freeze(out)});
 TRUSTED_TEST_PROFILES.add(profile);
 return profile;
}
function matchesConvention(filename,c){
 if(!filename.endsWith(c.extension))return false;
 const stem=filename.slice(0,-c.extension.length);
 if(!STEM_V2.test(stem))return false;
 if(c.prefix!==undefined)
  return stem.startsWith(c.prefix)&&AFFIX_BASE.test(stem.slice(c.prefix.length));
 if(c.suffix!==undefined)
  return stem.endsWith(c.suffix)&&AFFIX_BASE.test(stem.slice(0,-c.suffix.length));
 return true;
}
function isVersion2TestSource(path,profile){
 let rel;
 if(profile.roots[0]===ANYWHERE_TEST_ROOT)rel=path;
 else{
  const root=profile.roots.find(root=>path.startsWith(root+"/"));
  if(!root)return false;
  rel=path.slice(root.length+1);
 }
 const segments=rel.split("/");
 if(!segments.length||segments.slice(0,-1).some(s=>!ROOT_PART.test(s)||
    FORBIDDEN_TEST_SEGMENTS_V2.has(s.toLowerCase())))return false;
 const filename=segments.at(-1);
 if(!filename||isTestSourceInfrastructureName(filename))return false;
 return profile.conventions.some(c=>matchesConvention(filename,c));
}
/** The conventions of a trusted profile; a version-1 suffix maps losslessly
 * (".test.ts" is {suffix: ".test", extension: ".ts"}). For display only. */
export function testSourceConventions(profile){
 if(!isTrustedProjectTestSourceProfile(profile))throw Error("Untrusted project-test profile");
 if(profile.version===TEST_SOURCE_PROFILE_VERSION_2)return profile.conventions;
 return profile.suffixes.map(s=>{
  const i=s.lastIndexOf(".");
  return Object.freeze({suffix:s.slice(0,i),extension:s.slice(i)});
 });
}
/** File-name pattern of a convention, e.g. "test_*.py", "*_test.go", "*.rs". */
export function conventionPattern(c){
 return (c.prefix??"")+"*"+(c.suffix??"")+c.extension;
}
/** One line for prompts and the console: roots and naming. Version 1 keeps
 * its historical wording ("suffixes .test.ts, ..."). */
export function describeTestSourceProfile(profile){
 if(!isTrustedProjectTestSourceProfile(profile))throw Error("Untrusted project-test profile");
 if(profile.version===TEST_SOURCE_PROFILE_VERSION_2){
  const list=profile.conventions.map(conventionPattern).join(", ");
  return {roots:profile.roots.map(r=>r===ANYWHERE_TEST_ROOT?"anywhere in the repository":r).join(", "),
   list,naming:"file names "+list};
 }
 const list=profile.suffixes.join(", ");
 return {roots:profile.roots.join(", "),list,naming:"suffixes "+list};
}
export function isTrustedProjectTestSourceProfile(value) {
 return !!value&&typeof value==="object"&&TRUSTED_TEST_PROFILES.has(value);
}
export function isProjectTestSource(path,profile) {
 if(!isTrustedProjectTestSourceProfile(profile)||typeof path!=="string"||
    path.length>240||path.includes("%")||path.includes("\\")||
    /[\x00-\x1f\x7f]/u.test(path))return false;
 if(profile.version===TEST_SOURCE_PROFILE_VERSION_2)return isVersion2TestSource(path,profile);
 const root=profile.roots.find(root=>path.startsWith(root+"/"));
 if(!root)return false;
 const segments=path.slice(root.length+1).split("/");
 if(!segments.length||segments.slice(0,-1).some(s=>!ROOT_PART.test(s)))return false;
 const filename=segments.at(-1);
 return profile.suffixes.some(suffix=>
  filename.endsWith(suffix)&&
  FILE_STEM.test(filename.slice(0,-suffix.length)));
}
/** Test may investigate ONLY owner-scoped application test
 * sources in a dedicated read-only Child. This cannot authorize an edit,
 * Docker acceptance changes, Runner PASS or a broader directory grant. */
export function isProjectTestReadGrant(permissions,profile) {
 if(!Array.isArray(permissions)||permissions.length!==1||
    permissions[0]?.operation!=="read_file")return false;
 const file=scope(permissions[0].resource);
 return file?.kind==="files"&&isProjectTestSource(file.path.join("/"),profile);
}
/** The Test agent may READ, in a dedicated read-only Task, ONE exact file
 * anywhere in the repository (e.g. the source written by Backend/Frontend),
 * so that it can write tests for the real behaviour. This is only the grant
 * SHAPE: the file must still be inside the Engineer-signed root scope, and
 * Rust VP, OPA and the pinned Gitea HEAD remain mandatory. Writes by the Test
 * agent stay limited to project test sources (create/repair grants below). */
export function isTestAgentReadGrant(permissions) {
 if(!Array.isArray(permissions)||permissions.length!==1||
    permissions[0]?.operation!=="read_file")return false;
 const file=scope(permissions[0].resource);
 return file?.kind==="files"&&file.path.length>0;
}
/** Test CREATE is restricted to one exact project test source. This is a
 * grant-shape check only; native Rust, OPA, absence and CAS remain required. */
export function isProjectTestCreateGrant(permissions,profile) {
 if(!Array.isArray(permissions)||permissions.length!==1||
    permissions[0]?.operation!=="create_file")return false;
 const file=scope(permissions[0].resource);
 return file?.kind==="files"&&isProjectTestSource(file.path.join("/"),profile);
}
/** Most files one edit Task may read (the edited file plus its context). */
export const MAX_TASK_READS=15;
/**
 * Shape of a native "reads + one update" Task grant: exactly ONE update_file
 * of one exact file, plus 1..MAX_TASK_READS read_file of DISTINCT exact files
 * that include the edited one (its dependencies and context), nothing else.
 * Every read and the update remain separate, durably recorded, Rust/OPA
 * verified effects; this only describes the signed Task grant SHAPE.
 * Returns {edit, reads} (resources) or null.
 */
export function readUpdateGrantShape(permissions) {
 if(!Array.isArray(permissions)||permissions.length<2||
    permissions.length>MAX_TASK_READS+1)return null;
 const updates=permissions.filter(p=>p?.operation==="update_file");
 const reads=permissions.filter(p=>p?.operation==="read_file");
 if(updates.length!==1||reads.length+1!==permissions.length)return null;
 if([...reads,updates[0]].some(p=>typeof p.resource!=="string"||
    scope(p.resource)?.kind!=="files"))return null;
 const readSet=new Set(reads.map(p=>p.resource));
 if(readSet.size!==reads.length||!readSet.has(updates[0].resource))return null;
 return Object.freeze({edit:updates[0].resource,reads:Object.freeze([...readSet])});
}
/**
 * Shape of a native "reads + one create" Task grant: exactly ONE create_file
 * of one exact NEW file, plus 1..MAX_TASK_READS read_file of DISTINCT exact
 * EXISTING files it is written from (e.g. the component a new test covers),
 * nothing else. The new file is never among the reads. Every read and the
 * create (with its absence proof) remain separate, durably recorded,
 * Rust/OPA verified effects; this only describes the signed grant SHAPE.
 * Returns {create, reads} (resources) or null.
 */
export function readCreateGrantShape(permissions) {
 if(!Array.isArray(permissions)||permissions.length<2||
    permissions.length>MAX_TASK_READS+1)return null;
 const creates=permissions.filter(p=>p?.operation==="create_file");
 const reads=permissions.filter(p=>p?.operation==="read_file");
 if(creates.length!==1||reads.length+1!==permissions.length)return null;
 if([...reads,creates[0]].some(p=>typeof p.resource!=="string"||
    scope(p.resource)?.kind!=="files"))return null;
 const readSet=new Set(reads.map(p=>p.resource));
 if(readSet.size!==reads.length||readSet.has(creates[0].resource))return null;
 return Object.freeze({create:creates[0].resource,reads:Object.freeze([...readSet])});
}
/** Reads + one write (update of a read file, or create of a new file):
 * {write, operation, reads} or null. */
export function readWriteGrantShape(permissions) {
 const update=readUpdateGrantShape(permissions);
 if(update)return Object.freeze({write:update.edit,operation:"update_file",reads:update.reads});
 const create=readCreateGrantShape(permissions);
 return create?Object.freeze({write:create.create,operation:"create_file",reads:create.reads}):null;
}
/** Write sets: maximum number of writes in ONE write-set Task (decision repair). */
export const MAX_TASK_WRITES=8;
/** Write sets: maximum total permissions/effects of a Task (decision D2). */
export const MAX_TASK_EFFECTS=16;
/**
 * Write-set shape of a native "reads + write-set" Task grant (opt-in; the
 * single-write shapes above stay the baseline and are NOT matched here):
 * 0..MAX_TASK_READS read_file of DISTINCT exact files, then 2..MAX_TASK_WRITES
 * writes on DISTINCT exact files, total <= MAX_TASK_EFFECTS, nothing else:
 *  - update_file of a file READ in the same Task;
 *  - create_file of a file NOT read in the Task (absence is proven later, at
 *    the pinned HEAD, by the trusted owner preflight, never by this shape).
 * Zero reads are allowed only when every write is a create. All resources are
 * exact canonical file URIs of ONE repository branch.
 * This describes the signed Task grant SHAPE only (embedded in the Child);
 * it is not the Engineer-approved scope and not an authorization.
 * Returns {reads, writes:[{resource, operation, path}]} in canonical order
 * (sorted by resource), or null.
 */
export function readsWriteSetGrantShape(permissions) {
 if(!Array.isArray(permissions)||permissions.length<2||
    permissions.length>MAX_TASK_EFFECTS)return null;
 const reads=[],writes=[];
 for(const p of permissions){
  if(!p||typeof p!=="object"||Object.keys(p).sort().join(",")!=="operation,resource"||
     typeof p.resource!=="string")return null;
  const s=scope(p.resource);
  if(s?.kind!=="files")return null;
  if(p.operation==="read_file")reads.push({resource:p.resource,prefix:s.prefix});
  else if(p.operation==="update_file"||p.operation==="create_file")
   writes.push({resource:p.resource,operation:p.operation,path:s.path.join("/"),prefix:s.prefix});
  else return null;
 }
 if(reads.length>MAX_TASK_READS||writes.length<2||writes.length>MAX_TASK_WRITES)return null;
 const prefix=(reads[0]??writes[0]).prefix;
 if([...reads,...writes].some(x=>x.prefix!==prefix))return null;
 const readSet=new Set(reads.map(r=>r.resource));
 const writeSet=new Set(writes.map(w=>w.resource));
 if(readSet.size!==reads.length||writeSet.size!==writes.length)return null;
 for(const w of writes){
  if(w.operation==="update_file"&&!readSet.has(w.resource))return null;
  if(w.operation==="create_file"&&readSet.has(w.resource))return null;
 }
 const sorted=writes.map(({resource,operation,path})=>Object.freeze({resource,operation,path}))
  .sort((a,b)=>a.resource<b.resource?-1:a.resource>b.resource?1:0);
 return Object.freeze({reads:Object.freeze([...readSet].sort()),writes:Object.freeze(sorted)});
}
/** Test write-set: the Test agent may write (update or create) ONLY project
 * test sources; it may read any signed file in the same Task. */
export function isProjectTestWriteSetGrant(permissions,profile) {
 const shape=readsWriteSetGrantShape(permissions);
 return !!shape&&shape.writes.every(w=>isProjectTestSource(w.path,profile));
}
/** Test may CREATE only a project test source; it may READ any signed file
 * (the application code the new test covers) in the same Task. */
export function isProjectTestReadCreateGrant(permissions,profile) {
 const shape=readCreateGrantShape(permissions);
 const created=shape&&scope(shape.create);
 return !!created&&created.kind==="files"&&
  isProjectTestSource(created.path.join("/"),profile);
}
/** Path of an exact file ResourceURI (no decoding beyond the canonical form). */
export function exactFilePath(resource) {
 const file=scope(resource);
 return file?.kind==="files"?file.path.join("/"):undefined;
}
/** True when a signed read_file grant of `permissions` covers the repository
 * `path` (exact file, or a directory grant that contains it). */
export function readGrantsCoverPath(permissions,path) {
 if(!Array.isArray(permissions)||typeof path!=="string"||!path)return false;
 const parts=path.split("/");
 if(parts.some(x=>!x||x==="."||x===".."))return false;
 return permissions.some(p=>{
  if(p?.operation!=="read_file")return false;
  const a=scope(p.resource);
  if(a?.kind==="files")return a.path.join("/")===path;
  return a?.kind==="directories"&&parts.length>a.path.length&&
   a.path.every((v,i)=>v===parts[i]);
 });
}
/** Test may EDIT only a project test source; it may READ any signed file
 * (application code it tests) in the same Task. */
export function isProjectTestRepairGrant(permissions,profile) {
 const shape=readUpdateGrantShape(permissions);
 const edited=shape&&scope(shape.edit);
 return !!edited&&edited.kind==="files"&&
  isProjectTestSource(edited.path.join("/"),profile);
}
export function giteaPermissionCovers(parent,required) {
 if(!parent||!required||typeof parent!=="object"||
    typeof required!=="object"||
    typeof parent.operation!=="string"||
    parent.operation!==required.operation||
    typeof parent.resource!=="string"||
    typeof required.resource!=="string")return false;
 // Exact grants, including historical repo/branch operations, remain exact.
 if(parent.resource===required.resource)return true;
 if(!SCOPED_OPS.has(parent.operation))return false;
 const a=scope(parent.resource),b=scope(required.resource);
 return !!a&&!!b&&a.kind==="directories"&&
    a.prefix===b.prefix&&b.path.length>=a.path.length&&
    a.path.every((v,i)=>v===b.path[i]);
}
