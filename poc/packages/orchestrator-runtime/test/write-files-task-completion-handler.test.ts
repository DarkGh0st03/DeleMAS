/**
 * Task completion after recoverable local write_files errors, on the PRODUCTION path
 *   ADK model (scripted) -> real write_files FunctionTool -> real
 *   GatewayControlledToolClient -> real agent Task registry -> real
 *   authenticated Unix IPC -> owner write-set stager -> real Gateway
 *   write-batch Prepare/Execute, admissions, executor (ChangeFiles + HEAD-CAS)
 *   and per-file evidence over the in-memory Gitea -> real
 *   createAdkA2ATaskHandler -> adk_task_outcome / adk_role_timing.
 * Simulated, as in the Phase W harness: the Rust VP verifier (fixture with a
 * revocation switch), OPA (allow fixture), the wallet signer and Gitea
 * (FakeGitea). The handler is never re-implemented here.
 * Without the recoverable-refusal accounting, the recovery cases reproduce
 * the false Task failure that motivated it.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {randomBytes} from "node:crypto";
import {mkdtemp,writeFile,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {BaseLlm,type BaseLlmConnection,type LlmRequest,type LlmResponse} from "@google/adk";
import {SAMPLE_TEST_SOURCES} from "../../plan-contracts/test/fixtures/test-sources.mjs";
import {setup,p,N1,N2,branch} from "./fixtures/write-set-harness.ts";
import {createAdkA2ATaskHandler} from "../../agent-runtime/src/adk-a2a-handler.ts";
import {TrustedEffectStagingTaskRegistry} from "../../agent-runtime/src/trusted-effect-staging-task-registry.ts";
import {TrustedOwnerEffectStagingRegistry,createTrustedOwnerEffectStagingServer,
 connectTrustedOwnerEffectStagingClient,createTrustedEffectAgentBindingServer,
 connectTrustedEffectAgentBindingClient} from "../../agent-runtime/src/trusted-effect-staging-unix-ipc.ts";
import {TrustedAuthorityOnlySequentialWriteSetStager}
 from "../../../apps/gateway/src/trusted-authority-only-sequential-write-set-stager.ts";
import type {AgentTaskContext} from "../../agent-runtime/src/contracts.ts";

const RT="dispatch_"+"V".repeat(22);
const role="backend" as const;
type Call={name:string;args:Record<string,unknown>};
type Turn=Call[]|string;

/** Scripted model: each turn is a list of function calls (same response) or a text reply. */
class Script extends BaseLlm{
 readonly requests:LlmRequest[]=[];
 readonly turns:Turn[];
 constructor(turns:Turn[]){super({model:"write-files-scripted-offline"});this.turns=turns;}
 override async *generateContentAsync(request:LlmRequest):AsyncGenerator<LlmResponse,void>{
  this.requests.push(request);
  const t=this.turns[this.requests.length-1]??"report";
  if(typeof t==="string"){yield {content:{role:"model",parts:[{text:t}]}};return;}
  yield {content:{role:"model",parts:t.map((c,i)=>({functionCall:{id:`wf-${this.requests.length}-${i}`,name:c.name,args:c.args}}))}};
 }
 override connect(_r:LlmRequest):Promise<BaseLlmConnection>{return Promise.reject(Error("offline only"));}
}
const write=(changes:{path:string;operation:string;content:string}[]):Call=>({name:"write_files",args:{branch,changes}});
const VALID=()=>write([{path:N1,operation:"create_file",content:"export const n1 = 1;\n"},
 {path:N2,operation:"create_file",content:"export const n2 = 2;\n"}]);
const VALID_B=()=>write([{path:N1,operation:"create_file",content:"export const n1 = 10;\n"},
 {path:N2,operation:"create_file",content:"export const n2 = 20;\n"}]);
// Locally refused, model-correctable write-sets (closed-list reasons), never forwarded.
const DUPLICATE=()=>write([{path:N1,operation:"create_file",content:"a\n"},{path:N1,operation:"create_file",content:"b\n"}]);
const WRONG_OP=()=>write([{path:N1,operation:"update_file",content:"a\n"},{path:N2,operation:"create_file",content:"b\n"}]);

type GatewayMode={deny?:boolean;timeoutExecute?:boolean;dropFileFromReceipt?:boolean};
async function chain(mode:GatewayMode={}){
 const permissions=[p("create_file",N1),p("create_file",N2)];
 const h=await setup({permissions,runtimeTaskId:RT});
 const dir=await mkdtemp(join(tmpdir(),"wf-ipc-"));
 const bindSecret=join(dir,"bind.hex"),stageSecret=join(dir,"stage.hex");
 for(const f of [bindSecret,stageSecret])await writeFile(f,randomBytes(32).toString("hex")+"\n",{mode:0o600,flag:"wx"});
 const native=await TrustedAuthorityOnlySequentialWriteSetStager.begin({store:h.store,admissions:h.gate,
  batches:h.writeBatches,preflight:h.preflight,observer:h.wsObserver,planTaskId:"task-ws",
  runtimeTaskId:RT,expectedHeadSha:h.hash,nowMs:()=>h.clock.now});
 const ownerRegistry=new TrustedOwnerEffectStagingRegistry();
 ownerRegistry.bindTask(RT,native,role);
 const agentRegistry=new TrustedEffectStagingTaskRegistry({projectTestSourceProfile:SAMPLE_TEST_SOURCES});
 const stageSocket=join(dir,"stage.sock"),bindSocket=join(dir,"bind.sock");
 const ownerServer=await createTrustedOwnerEffectStagingServer({socketPath:stageSocket,secretFile:stageSecret,
  registry:ownerRegistry,expectedRole:role});
 await ownerServer.start();
 const ownerStage=await connectTrustedOwnerEffectStagingClient({socketPath:stageSocket,secretFile:stageSecret});
 const agentServer=await createTrustedEffectAgentBindingServer({socketPath:bindSocket,secretFile:bindSecret,
  registry:agentRegistry,ownerStageClient:ownerStage,expectedRole:role});
 await agentServer.start();
 const binder=await connectTrustedEffectAgentBindingClient({projectTestSourceProfile:SAMPLE_TEST_SOURCES,
  socketPath:bindSocket,secretFile:bindSecret});
 await binder.bindTask({runtimeTaskId:RT,planTaskId:"task-ws",role,childCredentialId:"urn:w:child",
  presenterId:"did:example:backend",branch,operation:"read_then_write_set"});
 if(mode.deny)(h.verifier as unknown as {revoked:boolean}).revoked=true;
 const routes:string[]=[],signed:unknown[]=[];
 const fetchFn=(async(input:unknown,init?:RequestInit)=>{
  const url=String(input),body=JSON.parse(String(init?.body));
  try{
   if(url.endsWith("/v1/authorization/prepare-write-batch")){
    routes.push("prepare_write_batch");
    if(body.agent_role!==role||body.task_id!==RT)return Response.json({error:"role"},{status:403});
    return Response.json(h.prepareBatch(body.arguments.changes),{status:201});
   }
   if(url.endsWith("/v1/authorization/execute")){
    routes.push("execute");
    if(mode.timeoutExecute){
     // The request reached the Gateway: no answer before the client deadline (uncertain outcome).
     await new Promise((_resolve,reject)=>init?.signal?.addEventListener("abort",
      ()=>reject(init.signal!.reason??Error("aborted")),{once:true}));
    }
    const out=await h.execute(body.request_id,body.signed_vp) as {execution?:{performed?:boolean;files?:unknown[]}};
    // The Gateway published the commit, but the final receipt the agent receives
    // does not cover the whole signed write-set (receipt objects are frozen: copy).
    if(mode.dropFileFromReceipt&&out.execution?.performed===true&&Array.isArray(out.execution.files))
     return Response.json({...out,execution:{...out.execution,files:out.execution.files.slice(0,1)}});
    return Response.json(out);
   }
  }catch(error){
   return Response.json({error:(error as {code?:string}).code??"error",message:(error as Error).message},
    {status:(error as {statusCode?:number}).statusCode??500});
  }
  throw Error("unexpected fixture URL "+url);
 }) as typeof fetch;
 const close=async()=>{await Promise.allSettled([agentServer.close(),ownerServer.close()]);
  await rm(dir,{recursive:true,force:true});await h.close();};
 return {h,agentRegistry,native,fetchFn,routes,signed,close};
}

const context=():AgentTaskContext=>({task_id:"a2a-wf",context_id:"ctx-wf",role,trusted_gateway_task_id:RT,
 subtask:{subtask_id:"task-ws",branch,instruction:"Create the two approved files",relevant_paths:[N1,N2],
  approved_file_permissions:[{path:N1,operation:"create_file"},{path:N2,operation:"create_file"}],
  approved_run_tests:false},
 delegation_evidence:{credential:"OFFLINE_CHILD",credential_id:"urn:w:child",presenter_id:"did:example:backend"}});

type Ev=Record<string,unknown>&{event:string};
/** Runs the REAL handler once and captures the structured telemetry it writes. */
async function run(turns:Turn[],mode:GatewayMode={},alter:{context?:Partial<AgentTaskContext>;signal?:AbortSignal;turns?:number}={}){
 const c=await chain(mode);
 const model=new Script(turns);
 const handler=createAdkA2ATaskHandler({model,gatewayBaseUrl:"http://gateway.fixture.invalid",
  adapterToken:"OFFLINE",maxModelTurns:alter.turns??6,batchWrites:true,trustedEffectTaskRegistry:c.agentRegistry,
  ...(mode.timeoutExecute?{gatewayTimeoutMs:300}:{}),
  presentationSigner:async(request:unknown)=>{c.signed.push(request);return "OFFLINE_WRITE_VP";},
  fetchFn:c.fetchFn});
 const events:Ev[]=[];
 const capture=(stream:NodeJS.WriteStream)=>{
  const orig=stream.write.bind(stream);
  (stream as {write:unknown}).write=(chunk:unknown,...rest:unknown[])=>{
   for(const line of String(chunk).split("\n")){
    const i=line.indexOf('{"event"');
    if(i>=0){try{events.push(JSON.parse(line.slice(i)));continue;}catch{/* not ours */}}
   }
   return (orig as (...a:unknown[])=>boolean)(chunk,...rest);
  };
  return ()=>{(stream as {write:unknown}).write=orig;};
 };
 const restoreOut=capture(process.stdout),restoreErr=capture(process.stderr);
 let result:unknown,error:Error|undefined;
 try{result=await handler({...context(),...alter.context} as AgentTaskContext,alter.signal);}
 catch(e){error=e as Error;}
 finally{restoreOut();restoreErr();}
 const head=c.h.fake.head(branch);
 const out={c,model,result:result as Record<string,unknown>|undefined,error,events,head,base:c.h.hash,
  ev:(name:string)=>events.filter(e=>e.event===name),
  writeTimings:events.filter(e=>e.event==="adk_tool_timing"&&e.tool==="write_files")};
 await c.close();
 return out;
}

// ---------- 0. Valid write-set at the first call ----------
test("0. valid write-set at the first call -> Task completed, one presentation, one commit",async()=>{
 const r=await run([[VALID()]]);
 assert.deepEqual(r.c.routes,["prepare_write_batch","execute","execute"]);
 assert.equal(r.c.signed.length,1);
 assert.notEqual(r.head,r.base);
 assert.equal(r.error,undefined,`Task must complete, got: ${r.error?.message}`);
 assert.equal(r.ev("adk_task_outcome").length,0);
 assert.deepEqual(r.ev("adk_role_timing").map(e=>e.outcome),["completed"]);
 assert.deepEqual(r.writeTimings.map(e=>[e.success,e.attempt_consumed]),[[true,true]]);
});

// ---------- 1. Correct recovery ----------
for(const [label,refused,reason] of [["duplicate path",DUPLICATE,"write_set_duplicate_path"],
  ["operation not granted",WRONG_OP,"operation_not_granted"]] as const){
 test(`1. recovery (${label}): local refusal, then a valid write-set published and verified -> Task completed`,async()=>{
  const r=await run([[refused()],[VALID()]]);
  // The refused call reached nothing; the corrected one is the single forwarded write-set.
  assert.deepEqual(r.c.routes,["prepare_write_batch","execute","execute"]);
  assert.equal(r.c.signed.length,1,"one presentation for the whole write-set");
  assert.notEqual(r.head,r.base,"one commit published on the work branch");
  assert.equal(r.error,undefined,`Task must complete, got: ${r.error?.message}`);
  assert.deepEqual([...(r.result!.files_created as string[])].sort(),[N1,N2].sort());
  assert.equal(r.result!.commit_sha,r.head,"the Task result carries the Gateway-confirmed commit");
  assert.deepEqual(r.result!.errors,[]);
  assert.equal(r.ev("adk_task_outcome").length,0,"no failure outcome");
  assert.equal(r.ev("adk_role_timing").length,1,"one completed-Task event");
  assert.equal(r.model.requests.length,2,"the successful write-set ends the run");
  void reason;
 });
}

// ---------- 2. Incomplete recovery ----------
test("2. incomplete recovery: local refusal, no later valid write-set -> Task failed, nothing published",async()=>{
 const r=await run([[DUPLICATE()],"I could not write the files."]);
 assert.deepEqual(r.c.routes,[],"nothing reached the Gateway");
 assert.equal(r.head,r.base);
 assert.match(r.error?.message??"",/ADK controlled task failed: invalid_tool_call/u);
 const o=r.ev("adk_task_outcome");
 assert.equal(o.length,1);
 assert.equal(o[0]!.category,"controlled_tool_failures");
 assert.deepEqual(o[0]!.failed_error_kinds,["invalid_tool_call"]);
 assert.deepEqual(r.ev("adk_role_timing").map(e=>[e.outcome,e.failure_category,typeof e.duration_ms]),
  [["failed","controlled_tool_failures","number"]]);
});
test("2b. two local refusals and no valid write-set -> Task failed",async()=>{
 const r=await run([[DUPLICATE()],[WRONG_OP()],"Giving up."]);
 assert.deepEqual(r.c.routes,[]);
 assert.match(r.error?.message??"",/ADK controlled task failed: invalid_tool_call/u);
 assert.equal(r.ev("adk_task_outcome").length,1);
});

// ---------- 3. Gateway denial ----------
test("3. Gateway denial of the forwarded write-set -> Task failed, no retry, nothing published",async()=>{
 const r=await run([[VALID()],[VALID_B()],"done"],{deny:true});
 assert.deepEqual(r.c.routes,["prepare_write_batch","execute"],"one forwarded write-set, refused at Execute");
 assert.equal(r.head,r.base);
 assert.match(r.error?.message??"",/ADK controlled task failed: .*authorization_denied/u);
 const w=r.writeTimings;
 assert.equal(w[0]!.attempt_consumed,true);
 assert.equal(w[1]!.reason,"write_set_already_used","the retry after a denial is refused locally");
 assert.equal(w[1]!.recoverable_local_refusal,undefined,"a refusal after forwarding is never recoverable");
 assert.equal(r.ev("adk_task_outcome").length,1);
});
test("3b. local refusal, then a forwarded write-set denied by the Gateway -> Task failed",async()=>{
 const r=await run([[DUPLICATE()],[VALID()],"done"],{deny:true});
 assert.deepEqual(r.c.routes,["prepare_write_batch","execute"]);
 assert.equal(r.head,r.base);
 assert.match(r.error?.message??"",/authorization_denied/u);
});

// ---------- 4. Timeout (uncertain outcome) ----------
test("4. timeout after forwarding (uncertain outcome) -> Task failed, no retry",async()=>{
 const r=await run([[VALID()],[VALID_B()],"done"],{timeoutExecute:true});
 assert.deepEqual(r.c.routes,["prepare_write_batch","execute"]);
 assert.match(r.error?.message??"",/ADK controlled task failed: .*tool_unavailable/u);
 const w=r.writeTimings;
 assert.equal(w[0]!.error_kind,"tool_unavailable");
 assert.equal(w[0]!.attempt_consumed,true);
 assert.equal(w[1]!.reason,"write_set_already_used");
 assert.equal(w[1]!.recoverable_local_refusal,undefined);
});
test("4b. local refusal, then a forwarded write-set that times out -> Task failed",async()=>{
 const r=await run([[DUPLICATE()],[VALID()],"done"],{timeoutExecute:true});
 assert.match(r.error?.message??"",/tool_unavailable/u);
 assert.deepEqual(r.ev("adk_role_timing").map(e=>e.outcome),["failed"]);
});

// ---------- 5. Partial write / evidence not satisfying the requirements ----------
test("5. published commit whose final receipt does not cover the signed write-set -> Task failed",async()=>{
 const r=await run([[VALID()],"done"],{dropFileFromReceipt:true});
 assert.deepEqual(r.c.routes,["prepare_write_batch","execute","execute"]);
 assert.notEqual(r.head,r.base,"the provider effect exists");
 assert.match(r.error?.message??"",/ADK controlled task failed: authorization_denied/u);
 assert.deepEqual(r.ev("adk_role_timing").map(e=>e.outcome),["failed"]);
});
test("5b. local refusal, then a published commit with insufficient evidence -> Task failed",async()=>{
 const r=await run([[DUPLICATE()],[VALID()],"done"],{dropFileFromReceipt:true});
 assert.match(r.error?.message??"",/authorization_denied/u);
 assert.deepEqual(r.ev("adk_role_timing").map(e=>e.outcome),["failed"]);
});

// ---------- 6. Concurrency ----------
test("6. two valid write-sets in the same model response -> exactly one forwarded, Task failed (unchanged)",async()=>{
 const r=await run([[VALID(),VALID_B()],"done"]);
 assert.equal(r.c.routes.filter(x=>x==="prepare_write_batch").length,1,"one write-set forwarded");
 assert.equal(r.c.signed.length,1);
 const reasons=r.writeTimings.map(w=>w.reason??null).sort();
 assert.deepEqual(reasons,[null,"write_set_already_used"]);
 assert.ok(r.writeTimings.every(w=>w.recoverable_local_refusal===undefined));
 assert.match(r.error?.message??"",/ADK controlled task failed: invalid_tool_call/u);
});
test("6b. a locally refused and a valid write-set in the same response -> one forwarded, Task completed",async()=>{
 const r=await run([[DUPLICATE(),VALID()]]);
 assert.equal(r.c.routes.filter(x=>x==="prepare_write_batch").length,1);
 assert.equal(r.c.signed.length,1);
 assert.equal(r.error,undefined,`Task must complete, got: ${r.error?.message}`);
 assert.equal(r.result!.commit_sha,r.head);
});

// ---------- 9. Diagnostics ----------
test("9. the first refusal stays recorded when the Task completes",async()=>{
 const r=await run([[DUPLICATE()],[VALID()]]);
 assert.equal(r.error,undefined,`Task must complete, got: ${r.error?.message}`);
 const [first,second]=r.writeTimings;
 assert.equal(first!.success,false);
 assert.equal(first!.reason,"write_set_duplicate_path");
 assert.equal(first!.attempt_consumed,false);
 assert.equal(first!.recoverable_local_refusal,true);
 assert.equal(second!.success,true);
 assert.equal(second!.attempt_consumed,true);
 const done=r.ev("adk_role_timing")[0]!;
 assert.equal(done.local_write_refusals,1);
 assert.deepEqual(done.local_write_refusal_reasons,["write_set_duplicate_path"]);
 assert.equal(done.successful_writes,2);
 assert.equal(done.failed_writes,2,"per-file refused outcomes stay counted");
 // No content or path in the telemetry lines.
 const text=JSON.stringify([...r.writeTimings,done]);
 for(const secret of ["export const",N1,N2,"OFFLINE_WRITE_VP","urn:w:child"])
  assert.equal(text.includes(secret),false,secret);
});
test("9b. an unrecovered refusal is reported in the failure outcome",async()=>{
 const r=await run([[WRONG_OP()],"stop"]);
 const o=r.ev("adk_task_outcome")[0]!;
 assert.equal(o.local_write_refusals,1);
 assert.deepEqual(o.local_write_refusal_reasons,["operation_not_granted"]);
});

// ---------- Role timing: one event per started role, whatever its end ----------
test("role timing: turn limit and interruption are told apart from a plain failure, one event each",async()=>{
 const limit=await run([[DUPLICATE()],[DUPLICATE()],[DUPLICATE()],[DUPLICATE()]],{},{turns:2});
 assert.deepEqual(limit.ev("adk_role_timing").map(e=>[e.outcome,e.failure_category]),[["failed","model_turn_budget"]]);
 const stop=new AbortController();stop.abort();
 const cut=await run([[VALID()]],{},{signal:stop.signal});
 assert.ok(cut.error);
 assert.deepEqual(cut.ev("adk_role_timing").map(e=>e.outcome),["interrupted"]);
 assert.equal(cut.ev("adk_role_not_started").length,0);
});
test("role timing: a Task that ends before its role starts reports no duration",async()=>{
 const r=await run([[VALID()]],{},{context:{subtask:{...context().subtask,approved_file_permissions:undefined} as never}});
 assert.ok(r.error);
 assert.equal(r.ev("adk_role_timing").length,0);
 const none=r.ev("adk_role_not_started");
 assert.deepEqual(none.map(e=>[e.role,typeof e.task_ref,"duration_ms" in e]),[["backend","string",false]]);
 assert.equal(r.model.requests.length,0);
});
