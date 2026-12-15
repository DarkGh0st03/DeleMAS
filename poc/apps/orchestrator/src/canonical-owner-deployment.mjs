import {randomUUID} from "node:crypto";
import {validateProjectProfile,testSourceProfileOf} from "../../../packages/plan-contracts/src/project-profile.mjs";
import {resolveTrustedAuthorityOnlyExecutionBudgets} from "./trusted-authority-only-execution-budgets.mjs";
import {join} from "node:path";
import {persistStatusIndexReservation} from "../../../packages/orchestrator-runtime/src/trusted-status-index-reservation.ts";
import {TrustedAuthorityOnlyCompletionObserver} from "../../../packages/orchestrator-runtime/src/trusted-authority-only-completion-observer.ts";
import {readProtectedCanonicalOwnerFile} from "./trusted-authority-only-owner-bootstrap.mjs";
import {GiteaClient} from "../../gateway/src/gitea-client.ts";
import {GiteaExecutor} from "../../gateway/src/gitea-executor.ts";
import {RunnerClient} from "../../gateway/src/runner-client.ts";
import {OpaPolicyClient} from "../../gateway/src/policy-client.ts";
import {loadDirectCoreRustVerifier} from "../../gateway/src/direct-core-loader.ts";
import {createMechanismVerifier} from "../../gateway/src/trusted-verifier-registry.ts";
import {canonicalRepositoryUri} from "../../gateway/src/canonical.ts";
import {InMemoryRequestStore,prepareAuthorization} from "../../gateway/src/prepare.ts";
import {DurableAuditSink} from "../../gateway/src/durable-audit-sink.ts";
import {recordRejection} from "../../gateway/src/audit-attribution.ts";
import {executeAuthorization} from "../../gateway/src/execute.ts";
import {TrustedReadBatchStore,prepareReadBatch} from "../../gateway/src/trusted-read-batch.ts";
import {prepareWriteBatch} from "../../gateway/src/trusted-write-batch.ts";
import {AuthenticatedRunnerCompletionObserver} from "../../gateway/src/trusted-authority-only-runner-evidence.ts";
import {AuthenticatedGiteaReadCompletionObserver} from "../../gateway/src/trusted-authority-only-gitea-evidence.ts";
import {AuthenticatedGiteaMutationCompletionObserver} from "../../gateway/src/trusted-authority-only-gitea-mutation-evidence.ts";
import {AuthenticatedGiteaCreateCompletionObserver}
 from "../../gateway/src/trusted-authority-only-gitea-create-evidence.ts";
import {provisionedSpecialists} from "../../../packages/plan-contracts/src/agent-roles.mjs";

// Diagnostic check code: the message prefix is unchanged; the code
// only names WHICH fail-closed check refused the configuration.
function deny(check){
 throw Error("Protected canonical deployment configuration denied"+(check?` [check: ${check}]`:""));
}

/** Default lifetime of a Task's Child DC, and the minimum left to do work. */
export const CHILD_VALIDITY_SECONDS=1200;
const MIN_CHILD_SECONDS=60,CLOCK_MARGIN_SECONDS=30;
/**
 * Validity of a new Child: the default, but never beyond `notAfter` (the
 * earlier of the operational Root and the signed approval expiry), with a
 * margin for clock skew. Too little time left ends the session clearly
 * instead of issuing a Child the issuer would reject.
 */
export function childValiditySeconds(notAfter,nowMs=Date.now()){
 const end=Date.parse(notAfter);
 if(typeof notAfter!=="string"||!Number.isFinite(end))deny("child_not_after_invalid");
 const left=Math.floor((end-nowMs)/1000)-CLOCK_MARGIN_SECONDS;
 if(left<MIN_CHILD_SECONDS)
  throw Error("The operational Root is about to expire: no new Task can be delegated. "+
   "Start a new session (the lifetime of the signed approval is limited).");
 return Math.min(CHILD_VALIDITY_SECONDS,left);
}
function exact(value,keys){
 return !!value&&typeof value==="object"&&!Array.isArray(value)&&
  Object.keys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
}
// Single-label names only (e.g. Docker Compose service names): they resolve
// only on the private container network, never through public DNS.
const INTERNAL_HOST=/^[a-z][a-z0-9-]{0,62}$/u;
function endpoint(value,internalHosts=[]){
 if(typeof value!=="string"||!URL.canParse(value))deny("endpoint_unparsable");
 const url=new URL(value);
 if(url.username||url.password||url.hash||url.search||url.pathname!=="/"||
    (url.protocol!=="https:"&&!(url.protocol==="http:"&&
     (url.hostname==="127.0.0.1"||internalHosts.includes(url.hostname)))))
  deny("endpoint_not_allowed");
 return url.origin;
}
async function token(file){
 const value=(await readProtectedCanonicalOwnerFile(file,8192)).trim();
 if(value.length<8||/\s/u.test(value))deny("secret_file_invalid");
 return value;
}

/** Shared in-process composition. Model construction does not perform inference. */
export async function assembleCanonicalOperationalDeployment({pins,config:c,loadModelFactory,
 experimentWriteSetProbe,experimentGatewayProbe}){
 if(typeof loadModelFactory!=="function")deny("model_factory_missing");
 // Scripted revocation probe only: an in-process owner probe (never from a manifest,
 // an environment variable read here, an agent or a model).
 if(experimentWriteSetProbe!==undefined&&typeof experimentWriteSetProbe!=="function")deny("probe_invalid");
 if(experimentGatewayProbe!==undefined&&typeof experimentGatewayProbe!=="function")deny("probe_invalid");
 const standardKeys=["directory","giteaUrl","giteaWriterFile","giteaReaderFile",
  "runnerUrl","runnerTokenFile","opaUrl","evidenceKeyFile","orchestratorTokenFile",
  "workerTokens","workerPorts","rootIndex","childIndices","draftTitle","draftBody",
  "projectProfile"];
 // No implicit CREATE enablement from an environment variable or agent payload:
 // only the already protected 0600 owner deployment manifest may opt in.
 const nativeCreateEnabled=c?.enableNativeCreateFile===true;
 // Batch reads (opt-in): specialists read all signed files of a Task with ONE VP.
 const batchReadsEnabled=c?.enableBatchReads===true;
 // Write sets (opt-in): write-set Tasks with ONE VP and ONE atomic publication.
 const batchWritesEnabled=c?.enableBatchWrites===true;
 const readBatches=batchReadsEnabled?new TrustedReadBatchStore():undefined;
 // Only an explicit protected 0600 owner manifest may request the
 // post-failure authenticated diagnostic-read-before-UPDATE policy.
 const requireVerifiedRepairDiagnostic=c?.requireVerifiedRepairDiagnostic===true;
 const optionalKeys=[...(nativeCreateEnabled?["enableNativeCreateFile"]:[]),
  ...(batchReadsEnabled?["enableBatchReads"]:[]),
  ...(batchWritesEnabled?["enableBatchWrites"]:[]),
  ...(Object.hasOwn(c??{},"baseBranch")?["baseBranch"]:[]),
  ...(requireVerifiedRepairDiagnostic?["requireVerifiedRepairDiagnostic"]:[]),
  ...(Object.hasOwn(c??{},"executionBudget")?["executionBudget"]:[]),
  ...(Object.hasOwn(c??{},"a2aPolling")?["a2aPolling"]:[]),
  ...(Object.hasOwn(c??{},"internalHttpHosts")?["internalHttpHosts"]:[]),
  ...(Object.hasOwn(c??{},"delegationMechanism")?["delegationMechanism"]:[])];
 // Specialist roster: the required roles plus the optional ones (Documentation,
 // Data, DevOps) the owner provisioned with a token and a port.
 const roles=provisionedSpecialists(c?.workerTokens);
 if(!exact(c,[...standardKeys,...optionalKeys])||
    typeof c.directory!=="string"||!c.directory.startsWith("/")||
    !exact(c.workerTokens,roles)||!exact(c.workerPorts,roles)||
    !Array.isArray(c.childIndices)||c.childIndices.length<1||c.childIndices.length>24||
    typeof c.draftTitle!=="string"||typeof c.draftBody!=="string")
  deny("config_shape");
 // Delegation mechanism of this session (trusted owner manifest only; the
 // Engineer selected it before Planning). Absent: DeleMAS. It fixes the
 // verifier of this session's Gateway and the wallets of its agents.
 const mechanism=c.delegationMechanism??"delemas";
 if(mechanism!=="delemas"&&mechanism!=="capagent")deny("delegation_mechanism");
 // Only the protected 0600 owner manifest may select these bounded budgets.
 const executionBudget=resolveTrustedAuthorityOnlyExecutionBudgets({
  childCount:c.childIndices.length,ownerBudget:c.executionBudget
 });
 const indices=[c.rootIndex,...c.childIndices];
 if(indices.some(i=>typeof i!=="string"||!/^(0|[1-9][0-9]{0,7})$/u.test(i)||
    Number(i)===Number(pins.preliminaryRoot.credential_status.statusListIndex))||
    new Set(indices).size!==indices.length)
  deny("status_indices");
 // Split from the index check (same conditions, same fail-closed outcome) so
 // that the diagnostic code distinguishes the two causes.
 if(new Set(Object.values(c.workerPorts)).size!==roles.length)deny("worker_ports_not_unique");
 if(Object.values(c.workerPorts).some(port=>!Number.isSafeInteger(port)||port<1||port>65535))
  deny("worker_port_range");
 // Optional, owner-config only: plain HTTP to named services of the private
// container network (Compose). Never a dotted or public host name.
 const internalHosts=c.internalHttpHosts??[];
 if(!Array.isArray(internalHosts)||internalHosts.length>8||
    internalHosts.some(h=>typeof h!=="string"||!INTERNAL_HOST.test(h)))
  deny("internal_hosts");
 // Optional, owner-config only: A2A polling of the Orchestrator. Absent: the runtime defaults (500 ms initial, 3000 ms max).
 // It changes only how often the terminal Task state is fetched, never the
 // completion conditions or the deadline.
 let a2aPolling;
 if(Object.hasOwn(c,"a2aPolling")){
  const p=c.a2aPolling;
  if(!exact(p,["initialIntervalMs","maxIntervalMs"])||
     !Number.isSafeInteger(p.initialIntervalMs)||!Number.isSafeInteger(p.maxIntervalMs)||
     p.initialIntervalMs<50||p.maxIntervalMs>5000||p.maxIntervalMs<p.initialIntervalMs)
   deny("a2a_polling");
  a2aPolling=Object.freeze({initialIntervalMs:p.initialIntervalMs,maxIntervalMs:p.maxIntervalMs});
 }
 const giteaUrl=endpoint(c.giteaUrl,internalHosts),runnerUrl=endpoint(c.runnerUrl,internalHosts),
  opaUrl=endpoint(c.opaUrl,internalHosts);
 const [writer,reader,runnerKey,key,...workerTokens]=await Promise.all([
  token(c.giteaWriterFile),token(c.giteaReaderFile),token(c.runnerTokenFile),
  token(c.evidenceKeyFile),...roles.map(role=>token(c.workerTokens[role]))
 ]);
 if(writer===reader||!/^[a-f0-9]{64}$/u.test(key))deny("token_separation_or_evidence_key");
 const model=await loadModelFactory();
 if(typeof model!=="function")deny("model_invalid");
 const repository=pins.snapshot.repository,branch=pins.workBranch;
 const resource=canonicalRepositoryUri(repository);
 const repoName=repository.owner+"/"+repository.repository;
 // The repository's base branch (default "main"): source of the work branch
 // (at the Engineer-pinned commit) and target of the Draft PR.
 const baseBranch=c.baseBranch??"main";
 const gitea=secret=>new GiteaClient({
  baseUrl:giteaUrl,token:secret,owner:repository.owner,repository:repository.repository,baseBranch
 });
 const giteaClient=gitea(writer),independentGiteaClient=gitea(reader);
 // The Runner executes ONLY the phases of the Engineer-approved project
 // profile (validated here; its digest is bound in the signed grant).
 const projectProfile=validateProjectProfile(c.projectProfile);
 const runnerClient=new RunnerClient({baseUrl:runnerUrl,gatewayToken:runnerKey,projectProfile});
 // Accountability: every Gateway decision of this session, including refused
 // requests, is appended and fsync'd to an owner-private file (0700/0600) in
 // the session's execution directory; the Gateway refuses requests if it
 // cannot be written. The in-memory list still feeds the console live view.
 const audit=new DurableAuditSink({directory:join(c.directory,"audit"),
  session_id:pins.snapshot.session_id}),store=new InMemoryRequestStore();
 // Lifecycle: the owner closes the sink when the session ends (console
 // shutdown); an assembly failure after this point closes it here.
 try{
 const rootGateway={audit,verifier:createMechanismVerifier(mechanism,
   ()=>loadDirectCoreRustVerifier({allowGiteaScopeCoverage:true})),
  policy:new OpaPolicyClient({baseUrl:opaUrl}),executor:new GiteaExecutor(giteaClient)};
 const directories=Object.fromEntries([
  "mutationIntent","giteaReceipts","runnerIntent","runnerFailureReceipts","runnerPassReceipts",
  ...(nativeCreateEnabled?["createIntent","createReceipts"]:[]),
  ...(batchWritesEnabled?["writeSetIntent","writeSetReceipts"]:[])
 ].map(name=>[name,join(c.directory,name)]));
 const evidenceKey=Buffer.from(key,"hex");
 const observation={key:evidenceKey,repository:repoName,branch,giteaClient:independentGiteaClient};
 const runnerPassObserver=new AuthenticatedRunnerCompletionObserver({
  ...observation,directory:directories.runnerPassReceipts
 });
 const readObserver=new AuthenticatedGiteaReadCompletionObserver({
  ...observation,directory:directories.giteaReceipts
 });
 const mutationObserver=new AuthenticatedGiteaMutationCompletionObserver({
  ...observation,directory:directories.giteaReceipts
 });
 const createObserver=nativeCreateEnabled
  ?new AuthenticatedGiteaCreateCompletionObserver({
    directory:directories.createReceipts,key:evidenceKey,
    repository:repoName,branch,independentGiteaClient
   }):undefined;
 const completionObserver=new TrustedAuthorityOnlyCompletionObserver({
  async readVerifiedCompletion(expected){
   switch(store.get(expected.request_id)?.request.tool){
    case "run_tests":return runnerPassObserver.observe(expected);
    case "read_file":case "read_files":return readObserver.observe(expected);
    case "create_file":
     // CREATE has no old blob. Never accept the UPDATE receipt schema for
     // an effect which must independently prove old-file absence.
     if(!createObserver)deny("create_observer_missing");
     return createObserver.observe(expected);
    case "update_file":return mutationObserver.observe(expected);
    default:deny("completion_tool_unknown");
   }
  }
 });
 let authorization;
 const gatewayUrl=new URL(pins.gateway.gatewayBaseUrl).origin;
 // Experimental live Gateway probes (scripted sessions only, opt-in): the
 // owner observes the worker channels (prepare bodies and responses, execute
 // bodies) and, right after the Test agent's run_tests is allowed and
 // executed, submits adversarial variants through the SAME in-process
 // Gateway functions. Nothing is changed in the Gateway; every probe is a
 // request an attacker holding that material could send.
 const probeSeen=experimentGatewayProbe?new Map():undefined; // request_id -> {role,body,challenge}
 const probeExec=experimentGatewayProbe?new Map():undefined; // role -> {request_id,signed_vp,challenge,body}
 let probeDone=false;
 const probeConfig=(role,extra={})=>({audience:"cloud-access-gateway",
  request_ttl_ms:role==="test"?1200000:120000,repository,...extra});
 async function attempt(name,expected,fn){
  const t0=Date.now();
  try{
   const r=await fn();
   const status=r instanceof Response?r.status:200;
   const json=r instanceof Response?await r.clone().json().catch(()=>({})):r;
   const accepted=status>=200&&status<300&&(json?.decision===undefined||json.decision==="allow");
   return {probe:name,expected,accepted,status,decision:json?.decision??null,
    reason:json?.reason??json?.error??null,ms:Date.now()-t0};
  }catch(error){
   return {probe:name,expected,accepted:false,status:error?.status??null,
    error:String(error?.code??error?.reason??error?.message??error).slice(0,160),ms:Date.now()-t0};
  }
 }
 async function runGatewayProbes(own){
  const out=[];
  const other=[...probeExec.entries()].find(([r])=>r!==own.role&&r!=="orchestrator")?.[1];
  const branch=own.body?.arguments?.branch;
  // (a) Replay of the consumed request with its own valid presentation.
  out.push(await attempt("replay","rejected",()=>executeAuthorization(
   {request_id:own.request_id,signed_vp:own.signed_vp},{...authorization})));
  // (b) Request binding, challenge: a fresh request for the SAME Task,
  // operation and resource; the presentation signs the old challenge.
  let fresh;
  out.push(await attempt("challenge_binding","rejected",async()=>{
   fresh=prepareAuthorization(own.body,probeConfig(own.role),authorization);
   return executeAuthorization({request_id:fresh.request_id,signed_vp:own.signed_vp},{...authorization});
  }));
  // (c) Request binding, audience: same challenge, another audience.
  out.push(await attempt("audience_binding","rejected",async()=>{
   const p=prepareAuthorization(own.body,probeConfig(own.role,{audience:"probe-foreign-gateway"}),
    {...authorization,challenge:()=>own.challenge});
   return executeAuthorization({request_id:p.request_id,signed_vp:own.signed_vp},{...authorization});
  }));
  // (d) Holder binding: another agent's valid presentation (its own
  // challenge) submitted for a request of this agent.
  out.push(other?await attempt("holder_binding","rejected",async()=>{
   const p=prepareAuthorization(own.body,probeConfig(own.role),{...authorization,challenge:()=>other.challenge});
   return executeAuthorization({request_id:p.request_id,signed_vp:other.signed_vp},{...authorization});
  }):{probe:"holder_binding",expected:"rejected",accepted:null,skipped:"no presentation of another role"});
  // (e) Channel binding: this agent's request executed on another agent's channel.
  out.push(other&&fresh?await attempt("channel_binding","rejected",()=>workerFetch(other.role)(gatewayUrl+"/v1/authorization/execute",
   {method:"POST",body:JSON.stringify({request_id:fresh.request_id,signed_vp:own.signed_vp})})):
   {probe:"channel_binding",expected:"rejected",accepted:null,skipped:"no other role or fresh request"});
  // (f) Scope containment: a resource outside the Task, the grant and the Root.
  out.push(await attempt("out_of_scope_resource","rejected",()=>workerFetch(own.role)(gatewayUrl+"/v1/authorization/prepare",
   {method:"POST",body:JSON.stringify({task_id:own.body.task_id,agent_role:own.role,tool:"read_file",
    arguments:{branch,path:"security/src/password.ts"}})})));
  // (g) Operation outside the Task: an update the Task does not carry.
  out.push(await attempt("operation_outside_task","rejected",()=>workerFetch(own.role)(gatewayUrl+"/v1/authorization/prepare",
   {method:"POST",body:JSON.stringify({task_id:own.body.task_id,agent_role:own.role,tool:"update_file",
    arguments:{branch,path:"apps/backend/src/app.ts",content:"probe"}})})));
  // (h) Task binding: another agent's runtime Task presented on this channel.
  const otherPath=other?.body?.arguments?.path??other?.body?.arguments?.paths?.[0]??
   other?.body?.arguments?.changes?.[0]?.path;
  out.push(other&&otherPath?await attempt("task_binding","rejected",()=>workerFetch(own.role)(gatewayUrl+"/v1/authorization/prepare",
   {method:"POST",body:JSON.stringify({task_id:other.body.task_id,agent_role:own.role,tool:"read_file",
    arguments:{branch,path:otherPath}})})):{probe:"task_binding",expected:"rejected",accepted:null,skipped:"no other Task"});
  return out;
 }
 const observeProbe=async(role,url,body,response)=>{
  if(!probeSeen)return response;
  const route=String(url).slice(gatewayUrl.length);
  const json=await response.clone().json().catch(()=>undefined);
  if(route==="/v1/authorization/prepare"&&json?.request_id)
   probeSeen.set(json.request_id,{role,body,challenge:json.challenge});
  else if((route==="/v1/authorization/prepare-read-batch"||route==="/v1/authorization/prepare-write-batch")&&Array.isArray(json?.items)){
   for(const it of json.items){if(it?.request_id)probeSeen.set(it.request_id,{role,body,challenge:json.challenge});}
  }else if(route==="/v1/authorization/execute"&&json?.decision==="allow"){
   const seen=probeSeen.get(body.request_id);
   if(seen){
    const rec={role,request_id:body.request_id,signed_vp:body.signed_vp,challenge:seen.challenge,body:seen.body};
    probeExec.set(role,rec);
    if(!probeDone&&role==="test"&&seen.body?.tool==="run_tests"){
     probeDone=true;
     const started=new Date().toISOString();
     const results=await runGatewayProbes(rec);
     try{await experimentGatewayProbe({started_at:started,finished_at:new Date().toISOString(),
      trigger:{role,tool:"run_tests"},results});}catch{/* recording only */}
    }
   }
  }
  return response;
 };
 const workerFetch=role=>async(url,init)=>{
  const response=await workerFetchInner(role)(url,init);
  if(!probeSeen||!(response instanceof Response))return response;
  let body;try{body=JSON.parse(String(init.body));}catch{return response;}
  return observeProbe(role,url,body,response);
 };
 const workerFetchInner=role=>async(url,init)=>{
  if(!authorization||init?.method!=="POST")deny("worker_fetch_before_authorization");
  let body;
  try{body=JSON.parse(String(init.body));}
  catch(error){
   // Malformed body on the worker's own channel: recorded, never parsed further.
   recordRejection("transport",undefined,error,audit,Date.now(),{channel_role:role,reason:"invalid_json"});
   throw error;
  }
  if(String(url)===gatewayUrl+"/v1/authorization/prepare"&&body.agent_role===role)
   return Response.json(prepareAuthorization(body,{
    audience:"cloud-access-gateway",request_ttl_ms:role==="test"?1200000:120000,repository
   },authorization),{status:201});
  // Same role binding as the single Prepare; never the Root/Orchestrator.
  if(readBatches&&String(url)===gatewayUrl+"/v1/authorization/prepare-read-batch"&&
     body.agent_role===role&&role!=="orchestrator")
   return Response.json(prepareReadBatch(body,{
    audience:"cloud-access-gateway",request_ttl_ms:role==="test"?1200000:120000,repository
   },{...authorization,batches:readBatches}),{status:201});
  // Write sets: same role binding; only when the native write-set path is installed.
  if(batchWritesEnabled&&authorization.writeBatches&&
     String(url)===gatewayUrl+"/v1/authorization/prepare-write-batch"&&
     body.agent_role===role&&role!=="orchestrator")
   return Response.json(prepareWriteBatch(body,{
    audience:"cloud-access-gateway",request_ttl_ms:role==="test"?1200000:120000,repository
   },{...authorization,batches:authorization.writeBatches}),{status:201});
  if(String(url)===gatewayUrl+"/v1/authorization/execute"&&
     store.get(body.request_id)?.agent_role===role)
   return Response.json(await executeAuthorization(body,{...authorization,signal:init.signal}));
  // Unknown route, unknown request or a request prepared for another role:
  // refused on the worker's channel before the Gateway; recorded with the
  // channel role (the in-process worker binding), never as a verified identity.
  const known=typeof body?.request_id==="string"?store.get(body.request_id):undefined;
  try{deny("worker_route_or_role");}
  catch(error){
   const route=String(url).startsWith(gatewayUrl)?String(url).slice(gatewayUrl.length):"<external>";
   recordRejection("transport",body,error,audit,Date.now(),{channel_role:role,
    reason:known?"request_prepared_for_another_role":
     route==="/v1/authorization/execute"?"unknown_request":"worker_route_denied",
    status:403,
    ...(known?{task_id:known.task_id,agent_role:known.agent_role,tool:known.request.tool,
     resource_uri:known.required_permission.resource,operation:known.required_permission.operation,
     ...(known.verified_attribution?{original:known.verified_attribution}:{})}:{})});
   throw error;
  }
 };
 const reservationDirectory=join(c.directory,"status-reservations");
 const list=pins.preliminaryRoot.credential_status.statusListCredential;
 let nextIndex=0;
 return {
  journalDirectory:join(c.directory,"journals"),
  orchestratorTokenFile:c.orchestratorTokenFile,completionObserver,rootGateway,
  ...(mechanism!=="delemas"?{delegationMechanism:mechanism}:{}),
  rootReservation:{directory:reservationDirectory,index:c.rootIndex,validitySeconds:7200},
  nativeEffects:{store,giteaClient,independentGiteaClient,runnerClient,runnerPassObserver,
   readObserver,directories,evidenceKey,
   ...(batchWritesEnabled?{verifier:rootGateway.verifier}:{}),
   ...(batchWritesEnabled&&experimentWriteSetProbe?{writeSetProbe:async ctx=>experimentWriteSetProbe({...ctx,
    // What an agent's own tools could do with the staging ref: the SAME
    // role-bound in-process Gateway routes the worker uses (expected: refused).
    async attemptAgentStagingAccess(role){
     const out=[];
     const tries=[["/v1/authorization/prepare",{tool:"read_file",arguments:{branch:ctx.staging_ref,path:"README.md"}}],
      ["/v1/authorization/prepare",{tool:"update_file",arguments:{branch:ctx.staging_ref,path:"README.md",content:"x"}}],
      ["/v1/authorization/prepare-write-batch",{tool:"write_files",arguments:{branch:ctx.staging_ref,changes:[
       {path:"README.md",operation:"update_file",content:"x"},{path:"w4-probe.txt",operation:"create_file",content:"x"}]}}]];
     for(const [route,req] of tries){
      try{
       const r=await workerFetch(role)(gatewayUrl+route,{method:"POST",
        body:JSON.stringify({task_id:ctx.runtime_task_id,agent_role:role,...req})});
       out.push({route,tool:req.tool,refused:!(r.status>=200&&r.status<300),status:r.status});
      }catch(error){out.push({route,tool:req.tool,refused:true,error:String(error?.message??error).slice(0,200)});}
     }
     return out;
    }})}:{}),
   installAuthorization(deps){authorization=Object.freeze({...rootGateway,...deps,repository,
    ...(readBatches?{readBatches}:{})});}},
  localWorkers:{directory:c.directory,projectTestSourceProfile:testSourceProfileOf(projectProfile),
   ...(a2aPolling?{a2aPolling}:{}),
   workers:Object.fromEntries(roles.map((role,i)=>[
   role,{port:c.workerPorts[role],adk:{model:model(),gatewayBaseUrl:gatewayUrl,
    adapterToken:workerTokens[i],fetchFn:workerFetch(role),
    gatewayTimeoutMs:role==="test"?900000:60000,
    ...(mechanism!=="delemas"?{delegationMechanism:mechanism}:{}),
    ...(batchReadsEnabled?{batchReads:true}:{}),
    ...(batchWritesEnabled?{batchWrites:true}:{})}}
  ]))},
  workflow:{
   createBranch:{model:model(),branch,baseBranch,permission:{resource,operation:"create_branch"}},
   adaptive:{model:model(),maxSteps:executionBudget.maxDecisions,
    maxVerifiedFailures:executionBudget.maxVerifiedFailures,
    ...(requireVerifiedRepairDiagnostic?{requireVerifiedRepairDiagnostic:true}:{}),
    async nextChildParameters(task){
    const validity_seconds=childValiditySeconds(task?.not_after);
    const index=c.childIndices[nextIndex++];
    if(index===undefined)deny("child_indices_exhausted");
    const credential_id="urn:operational-child:"+randomUUID();
    await persistStatusIndexReservation(reservationDirectory,list,index,{
     version:1,session_id:pins.snapshot.session_id,credential_id,status_list:list,index
    });
    return {credential_id,validity_seconds,
     credential_status:{type:"BitstringStatusListEntry",statusPurpose:"revocation",
      statusListCredential:list,statusListIndex:index}};
   }},
   draftPullRequest:{model:model(),headBranch:branch,baseBranch,
    title:c.draftTitle,body:c.draftBody,permission:{resource,operation:"create_pull_request"}}
  }
 };
 }catch(error){audit.close();throw error;}
}
