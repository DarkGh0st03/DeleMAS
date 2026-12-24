/**
 * A specialist Task that ends without its signed writes is never completed.
 * Before any write it is fenced and reported as unfinished; after a write was
 * forwarded, or without proof, it stays a terminal failure.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {createHash,randomUUID} from "node:crypto";
import {setup,p,A,B,N1,branch,initialFiles} from "./fixtures/write-set-harness.ts";
import {runTask,read,RT,role,type Turn} from "./fixtures/task-end-harness.ts";
import {ProtectedA2ATaskFailedError} from "../../agent-runtime/src/orchestrator.ts";
import {TrustedOwnerEffectStagingRegistry} from "../../agent-runtime/src/trusted-effect-staging-unix-ipc.ts";
import {TrustedAuthorityOnlySequentialWriteSetStager}
 from "../../../apps/gateway/src/trusted-authority-only-sequential-write-set-stager.ts";
import {unfinishedTaskObservation,isUnfinishedTaskObservation,describesTask}
 from "../src/trusted-authority-only-unfinished-task.mjs";

const WRITE_SET=[p("read_file",A),p("read_file",B),p("update_file",A),p("create_file",N1)];
const CREATE=[p("read_file",A),p("read_file",B),p("create_file",N1)];
const UPDATE=[p("read_file",A),p("read_file",B),p("update_file",A)];
const TEXT="I did not write anything: a definition I need is in no file I was allowed to read.";
const change=(path:string,operation:string,content:string)=>({path,operation,content});
const ALL=[change(A,"update_file","export const a=2;\n"),change(N1,"create_file","export const n=1;\n")];
const writeFiles=(changes:unknown[])=>[{name:"write_files",args:{branch,changes}}];
const NOT_COMPLETED=/mixed Task lacks independently finalized read and CAS evidence/u;
type Run=Awaited<ReturnType<typeof runTask>>;

/** One role event and one A2A event, joined by the Task reference only. */
function outcomes(r:Run,roleOutcome:string,a2a:string){
 assert.equal(r.roleEvents.length,1);assert.equal(r.a2aEvents.length,1);
 assert.match(r.roleEvents[0].task_ref,/^[a-f0-9]{16}$/u);
 assert.equal(r.roleEvents[0].task_ref,r.a2aEvents[0].task_ref);
 assert.equal(r.roleEvents[0].outcome,roleOutcome);assert.equal(r.a2aEvents[0].outcome,a2a);
}
function notPublished(r:Run){assert.equal(r.published,false);assert.match(r.gateway,NOT_COMPLETED);}
function recoverable(r:Run,attested:string[]){
 assert.ok(r.error instanceof ProtectedA2ATaskFailedError);notPublished(r);
 assert.equal(r.fence.status,"sequential_task_fenced_before_write");
 assert.equal(r.fence.gateway_task_completed,false);assert.equal(r.fence.recovery_authorized,false);
 assert.equal(r.fence.read_revision,r.head);assert.deepEqual(r.fence.attested_read_paths,attested);
}

for(const [name,kind,grant] of [["write set","read_then_write_set",WRITE_SET],
 ["single creation","read_then_create",CREATE]] as const){
 test(name+": all reads, no write -> incomplete, fenced, never completed",async()=>{
  const r=await runTask(kind,grant,[[read(A)],[read(B)],TEXT]);
  outcomes(r,"incomplete","failed");recoverable(r,[A,B]);
  assert.ok(!r.routes.some(x=>/write/u.test(x)));
 });
 test(name+": only one of two reads -> the observation names only the attested one",async()=>{
  const r=await runTask(kind,grant,[[read(B)],TEXT]);
  outcomes(r,"incomplete","failed");recoverable(r,[B]);
  const u=unfinishedTaskObservation({taskId:"task-ws",agentId:role,permissions:grant,fence:r.fence});
  assert.deepEqual(u.granted_reads,[A,B]);assert.deepEqual(u.attested_reads,[B]);
  assert.deepEqual(u.missing_writes,kind==="read_then_create"?[N1]:[A,N1]);
  assert.equal(JSON.stringify(u).includes("definition"),false,"no model text");
 });
 test(name+": no attested read -> terminal, nothing to recover",async()=>{
  const r=await runTask(kind,grant,[TEXT]);
  outcomes(r,"failed","failed");notPublished(r);assert.equal(r.fence,undefined);
 });
 test(name+": the model call fails after a read -> terminal",async()=>{
  const r=await runTask(kind,grant,[[read(A)],Error("provider lost")]);
  outcomes(r,"failed","failed");notPublished(r);assert.equal(r.fence,undefined);
 });
}
test("read-only Task: completed on its reads, not an unfinished Task",async()=>{
 const r=await runTask("read_file",[p("read_file",A)],[[read(A)],"Read."]);
 assert.equal(r.error,undefined);outcomes(r,"completed","completed");
 assert.equal(r.fence,undefined);assert.equal(r.published,false);
});
test("single-file edit: the existing no-change outcome is unchanged, whatever the text says",async()=>{
 for(const text of ["No change needed.",TEXT]){
  const r=await runTask("read_then_update",UPDATE,[[read(B)],[read(A)],text]);
  outcomes(r,"no_change","failed");recoverable(r,[A,B]);
  assert.throws(()=>unfinishedTaskObservation({taskId:"task-ws",agentId:role,permissions:UPDATE,fence:r.fence}),
   /only a fenced Task/u);
 }
});
test("write set published: completed and attested, nothing to recover",async()=>{
 const r=await runTask("read_then_write_set",WRITE_SET,[[read(A)],[read(B)],writeFiles(ALL)],{after:async({h,native})=>{
  assert.throws(()=>native.fenceBeforeWrite(),/pre-write fence/u);
  assert.throws(()=>h.gate.fenceTrustedSequentialTaskBeforeWrite("task-ws",RT),/pre-write fence/u);}});
 assert.equal(r.error,undefined);outcomes(r,"completed","completed");
 assert.equal(r.published,true);assert.equal(r.gateway,"completed");assert.equal(r.fence,undefined);
});
// A refused partial set leaves no tool outcome; refused contents leave a failed
// one. Either way the Task is not completed and nothing reached the Gateway.
for(const [name,changes,outcome] of [["partial set",[ALL[0]],"incomplete"],
 ["unchanged content",[change(A,"update_file",(initialFiles as Record<string,string>)[A]!),ALL[1]],"failed"]] as const)
 test("write refused locally ("+name+"), then text: never forwarded, fenced, not completed",async()=>{
  const r=await runTask("read_then_write_set",WRITE_SET,[[read(A)],[read(B)],writeFiles([...changes]),TEXT]);
  outcomes(r,outcome,"failed");recoverable(r,[A,B]);
  assert.ok(!r.routes.some(x=>/write/u.test(x)));
 });
test("write forwarded and denied: terminal, never recoverable",async()=>{
 const r=await runTask("read_then_write_set",WRITE_SET,[[read(A)],[read(B)],writeFiles(ALL),TEXT],{denyExecute:true,
  after:async({h,native})=>{
   assert.throws(()=>native.fenceBeforeWrite(),/pre-write fence/u);
   assert.throws(()=>h.gate.fenceTrustedSequentialTaskBeforeWrite("task-ws",RT),/pre-write fence/u);}});
 assert.ok(r.routes.includes("execute:write_batch"));
 outcomes(r,"failed","failed");notPublished(r);assert.equal(r.fence,undefined);
});
for(const fault of ["closed","refused"] as const)
 test("private channel "+fault+" at the report: terminal, no owner record",async()=>{
  const r=await runTask("read_then_write_set",WRITE_SET,[[read(A)],[read(B)],TEXT],{reportFault:fault});
  outcomes(r,"failed","failed");notPublished(r);assert.equal(r.fence,undefined);
 });
test("lost acknowledgement: only the owner's own fence counts, and it still holds",async()=>{
 const r=await runTask("read_then_write_set",WRITE_SET,[[read(A)],[read(B)],TEXT],{reportFault:"acknowledgement_lost"});
 outcomes(r,"failed","failed");recoverable(r,[A,B]);
});
test("A2A transport loss is not the authenticated failure that allows recovery",async()=>{
 const {DeterministicA2AOrchestrator}=await import("../../agent-runtime/src/orchestrator.ts");
 await assert.rejects(new DeterministicA2AOrchestrator({deadlineMs:500}).sendProtectedTask({
  agent_base_url:"http://127.0.0.1:9",trusted_gateway_task_id:RT} as never),
  (e:unknown)=>!(e instanceof ProtectedA2ATaskFailedError));
});
test("after the fence no late operation passes and the Task cannot be reused",async()=>{
 const r=await runTask("read_then_write_set",WRITE_SET,[[read(A)],[read(B)],TEXT],{after:async({h,native,owner})=>{
  assert.throws(()=>h.prepareBatch(ALL),/fenced before write/u);
  for(const x of [["read_file",A],["update_file",A,"x\n"],["create_file",N1,"x\n"]])
   assert.throws(()=>h.prepare(x[0],x[1],x[2],"late-"+x[0]));
  await assert.rejects(()=>native.stage("req-0"));
  await assert.rejects(()=>native.stageWriteSet("wbatch_"+randomUUID()));
  await assert.rejects(()=>native.reportNoChange("req-1"),/pre-write fence/u);
  assert.throws(()=>h.gate.fenceTrustedSequentialTaskBeforeWrite("task-ws",RT),/pre-write fence/u);
  await assert.rejects(()=>owner.reportNoChange(RT,"req-1",role));
  assert.equal(h.fake.head(branch),h.hash);
 }});
 recoverable(r,[A,B]);
});
test("a batch prepared before the fence cannot be staged after it",async()=>{
 const h=await setup({permissions:WRITE_SET,runtimeTaskId:RT});
 try{
  const s=await TrustedAuthorityOnlySequentialWriteSetStager.begin({store:h.store,admissions:h.gate,
   batches:h.writeBatches,preflight:h.preflight,observer:h.wsObserver,planTaskId:"task-ws",runtimeTaskId:RT,
   expectedHeadSha:h.hash,nowMs:()=>h.clock.now} as never);
  let last="";
  for(const path of [A,B]){
   const q=h.prepare("read_file",path,undefined,"c-"+path);await s.stage(q.request_id);
   assert.throws(()=>s.fenceBeforeWrite(),/pre-write fence/u); // a read is still in flight
   h.readEvidence.set(q.request_id,createHash("sha256").update(path).digest("hex"));
   await s.attest(q.request_id,"read_file");last=q.request_id;
  }
  const batch=h.prepareBatch(ALL) as unknown as {batch_id:string};
  await assert.rejects(()=>s.reportNoChange("req-other"),/last attested read/u);
  await s.reportNoChange(last);
  await assert.rejects(()=>s.stageWriteSet(batch.batch_id));
  await assert.rejects(()=>h.stageBatch(batch.batch_id));
  assert.equal(h.fake.head(branch),h.hash);
 }finally{await h.close();}
});
test("the private channel refuses another role, another request, a missing or pending read, and a staged batch",async()=>{
 let reports=0;
 const port:any={stagedTool:"read_then_write_set",plannedReads:1,stage:async()=>({}),attest:async()=>{},
  stageWriteSet:async()=>({}),attestWriteSet:async()=>{},reportNoChange:async()=>{reports++;}};
 const id="req-1",bound=()=>{const r=new TrustedOwnerEffectStagingRegistry();r.bindTask(RT,{...port},role);return r;};
 const reg=bound();
 await assert.rejects(()=>reg.reportNoChange(RT,id,role));
 await reg.stage(RT,id,role);await assert.rejects(()=>reg.reportNoChange(RT,id,role));
 await reg.attest(RT,id,"read_file",role);
 await assert.rejects(()=>reg.reportNoChange(RT,id,"frontend"));
 await assert.rejects(()=>reg.reportNoChange(RT,id));
 await assert.rejects(()=>reg.reportNoChange(RT,"req-2",role));
 await assert.rejects(()=>reg.reportNoChange("dispatch_"+"W".repeat(22),id,role));
 assert.equal(reports,0);
 await reg.stageWriteSet(RT,"wbatch_"+randomUUID(),role);
 await assert.rejects(()=>reg.reportNoChange(RT,id,role));assert.equal(reports,0);
 const again=bound();await again.stage(RT,id,role);await again.attest(RT,id,"read_file",role);
 await again.reportNoChange(RT,id,role);await assert.rejects(()=>again.reportNoChange(RT,id,role));
 assert.equal(reports,1);
});
test("the owner observation is bound to the signed grant and to the Gateway fence",()=>{
 const fence={status:"sequential_task_fenced_before_write",task_id:"task-ws",runtime_task_id:RT,
  read_revision:"a".repeat(40),read_evidence_sha256:"b".repeat(64),attested_read_paths:[A],
  gateway_task_completed:false,recovery_authorized:false};
 const make=(x={},permissions=WRITE_SET)=>unfinishedTaskObservation({taskId:"task-ws",agentId:role,permissions,fence:{...fence,...x}});
 const u=make();
 assert.equal(isUnfinishedTaskObservation(u),true);
 const task={task_id:"task-ws",agent_id:role,permissions:WRITE_SET};
 assert.equal(describesTask(u,task,"a".repeat(40)),true);
 assert.equal(describesTask(u,task,"c".repeat(40)),false);
 assert.equal(describesTask(u,{...task,task_id:"other"},"a".repeat(40)),false);
 assert.equal(describesTask(u,{...task,agent_id:"frontend"},"a".repeat(40)),false);
 assert.equal(describesTask(u,{...task,permissions:CREATE},"a".repeat(40)),false);
 for(const x of [{attested_read_paths:[]},{attested_read_paths:undefined},{attested_read_paths:[N1]},
  {attested_read_paths:[A,A]},{gateway_task_completed:true},{recovery_authorized:true},{task_id:"x"},
  {read_revision:"zz"},{read_evidence_sha256:""}])assert.throws(()=>make(x as never));
 assert.throws(()=>make({},[p("read_file",A)]));
 for(const bad of [{...u,reason:"text"},{...u,attested_reads:["x.ts"]},{...u,missing_writes:[]},{...u,granted_reads:["../x"]}])
  assert.equal(isUnfinishedTaskObservation(bad),false);
});
