import test from "node:test";
import assert from "node:assert/strict";
import {BaseLlm} from "@google/adk";
import {createHash} from "node:crypto";
import {
 BudgetedGeminiModel,
 SessionModelUsageBudget,
 PRIVATE_GEMINI_SESSION_LIMITS
} from "../src/gemini-session-budget.mjs";

const DENY=/Gemini request budget NO-GO/u;
const reported=(input,output,total=input+output)=>({
 promptTokenCount:input,candidatesTokenCount:output,totalTokenCount:total
});
const response=(text,usageMetadata)=>({
 content:{role:"model",parts:[{text}]},
 ...(usageMetadata?{usageMetadata}:{})
});
class OfflineDelegate extends BaseLlm{
 calls=0;
 constructor(generator){
  super({model:"offline-gemini-budget-test-no-provider"});
  this.generator=generator;
 }
 async *generateContentAsync(request,stream,signal){
  this.calls++;
  yield* this.generator(request,stream,signal);
 }
 connect(){throw Error("No provider should be connected");}
}
const wrapped=(delegate,options={})=>new BudgetedGeminiModel({
 delegate,phase:"backend",maxCalls:2,maxReportedTokens:40,
 maxPerCallTokens:24,writeBranch:"feature/session-work",...options
});
async function collect(model){
 const out=[];
 for await(const chunk of model.generateContentAsync({contents:[]}))out.push(chunk);
 return out;
}

test("ADK budget releases complete responses only after final monotonic usage",async()=>{
 const delegate=new OfflineDelegate(async function*(){
  yield response("first protected chunk",reported(5,5));
  yield response("second protected chunk",reported(6,8));
 });
 const model=wrapped(delegate);
 const out=await collect(model);
 assert.equal(out.length,2);
 assert.equal(out[0].content.parts[0].text,"first protected chunk");
 assert.equal(model.publicSummary().calls_started,1);
 assert.equal(model.publicSummary().reported_total_tokens,14);
 assert.equal(model.publicSummary().reported_input_tokens,6);
 assert.equal(model.publicSummary().reported_output_tokens,8);
 assert.equal(model.publicSummary().blocked,false);
 assert.equal(model.publicSummary().monetary_cap_enforced,false);
 assert.equal(delegate.calls,1);
});

test("call cap is global to this model instance, not reset between tasks",async()=>{
 const delegate=new OfflineDelegate(async function*(){
  yield response("irrelevant",reported(1,2));
 });
 const model=wrapped(delegate,{maxCalls:1});
 await collect(model);
 await assert.rejects(collect(model),DENY);
 assert.equal(delegate.calls,1);
 assert.equal(model.publicSummary().calls_started,1);
});

test("over-budget reported tokens never release source or tool actions",async()=>{
 const delegate=new OfflineDelegate(async function*(){
  yield response("MUST-NOT-REACH-AGENT",reported(16,12));
 });
 const model=wrapped(delegate,{maxPerCallTokens:20});
 const out=[];
 await assert.rejects(async()=>{
  for await(const chunk of model.generateContentAsync({}))out.push(chunk);
 },DENY);
 assert.equal(out.length,0);
 assert.equal(model.publicSummary().blocked,true);
 await assert.rejects(collect(model),DENY);
 assert.equal(delegate.calls,1);
});

test("unknown or decreasing provider usage denies instead of treating billing as zero",async()=>{
 const variants=[
  async function*(){yield response("unmetered");},
  async function*(){
   yield response("first",reported(7,8));
   yield response("regressed",reported(6,8));
  },
  async function*(){yield response("broken",{
   promptTokenCount:-1,candidatesTokenCount:3,totalTokenCount:2
  });}
 ];
 for(const generator of variants){
  const model=wrapped(new OfflineDelegate(generator));
  const out=[];
  await assert.rejects(async()=>{
   for await(const item of model.generateContentAsync({}))out.push(item);
  },DENY);
  assert.deepEqual(out,[]);
  assert.equal(model.publicSummary().blocked,true);
 }
});

test("provider exception after an early proposal does not admit any partial action",async()=>{
 const delegate=new OfflineDelegate(async function*(){
  yield response("delegate this tool",reported(1,2));
  throw Error("Synthetic provider failed mid-stream");
 });
 const model=wrapped(delegate),out=[];
 await assert.rejects(async()=>{
  for await(const item of model.generateContentAsync({}))out.push(item);
 },/Synthetic provider failed mid-stream/u);
 assert.deepEqual(out,[]);
 assert.equal(model.publicSummary().blocked,true);
});

test("simultaneous ADK requests on one specialist terminally fence both outputs",async()=>{
 let unblock;
 const wait=new Promise(resolve=>{unblock=resolve;});
 const delegate=new OfflineDelegate(async function*(){
  await wait;
  yield response("MUST-NOT-REACH-AGENT",reported(3,4));
 });
 const model=wrapped(delegate);
 const first=model.generateContentAsync({}),second=model.generateContentAsync({});
 const firstNext=first.next();
 await assert.rejects(second.next(),DENY);
 assert.equal(delegate.calls,1);
 unblock();
 await assert.rejects(firstNext,DENY);
 assert.equal(model.publicSummary().reported_total_tokens,0);
 assert.equal(model.publicSummary().blocked,true);
 await assert.rejects(collect(model),DENY);
});

test("aborted provider and explicit provider errors block all outputs and further calls",async()=>{
 const controller=new AbortController();
 controller.abort();
 const model=wrapped(new OfflineDelegate(async function*(){
  yield response("should never appear",reported(1,2));
 }));
 const results=[];
 await assert.rejects(async()=>{
  for await(const x of model.generateContentAsync({},false,controller.signal))
   results.push(x);
 },DENY);
 assert.deepEqual(results,[]);
 assert.equal(model.publicSummary().blocked,true);
 const failed=wrapped(new OfflineDelegate(async function*(){
  yield {errorCode:"RESOURCE_EXHAUSTED",errorMessage:"simulated secret provider error"};
 }));
 await assert.rejects(collect(failed),DENY);
 assert.equal(failed.publicSummary().blocked,true);
});

test("session role ceilings are fixed and do not expose billing or secret data",()=>{
 // Planning, Orchestrator Execution and one ceiling per registry specialist.
 assert.deepEqual(Object.keys(PRIVATE_GEMINI_SESSION_LIMITS).sort(),[
  "adaptive-execution","backend","data","devops","docs","frontend","planning","test"
 ]);
 for(const [phase,limit] of Object.entries(PRIVATE_GEMINI_SESSION_LIMITS)){
  assert.equal(Object.isFrozen(limit),true,phase);
  assert.ok(limit.maxCalls>0&&limit.maxPerCallTokens<=limit.maxReportedTokens);
 }
 assert.throws(()=>wrapped(new OfflineDelegate(async function*(){yield 1;}),
  {maxCalls:0}),DENY);
 const model=wrapped(new OfflineDelegate(async function*(){
  yield response("hidden",reported(1,2));
 }));
 const snapshot=JSON.stringify(model.publicSummary());
 for(const secret of ["BEGIN PRIVATE KEY","GEMINI_API_KEY","gateway bearer",
  "hidden","MODEL_RESPONSE","original workbranch"])
  assert.equal(snapshot.includes(secret),false,secret);
 assert.throws(()=>model.connect(),DENY);
});


test("a single private-session call budget is shared across Planner, Orchestrator and every worker",async()=>{
 const budget=new SessionModelUsageBudget();
 const model=phase=>new BudgetedGeminiModel({
  delegate:new OfflineDelegate(async function*(){
   yield response("verified only after metered",reported(7,8));
  }),
  phase,maxCalls:20,maxReportedTokens:200000,
  maxPerCallTokens:32000,sessionBudget:budget
 });
 const planner=model("planning"),adaptive=model("adaptive-execution"),
  backend=model("backend"),frontend=model("frontend"),workerTest=model("test");
 for(const each of [planner,adaptive,backend,frontend,workerTest]){
  const out=await collect(each);
  assert.equal(out.length,1);
 }
 assert.equal(budget.publicSummary().calls_started,5);
 assert.equal(budget.publicSummary().reported_total_tokens,75);
 assert.equal(budget.publicSummary().blocked,false);
 assert.equal(budget.publicSummary().max_calls,160);
 assert.equal(budget.publicSummary().max_reported_tokens,1_250_000);
 assert.equal(budget.publicSummary().monetary_cap_enforced,false);
});

test("global session reported token cap rejects even across alternating roles",async()=>{
 const budget=new SessionModelUsageBudget();
 const mk=phase=>new BudgetedGeminiModel({
  delegate:new OfflineDelegate(async function*(){
   yield response("never execute unverified proposal",reported(64000,0));
  }),
  phase,maxCalls:32,maxReportedTokens:1_000_000,
  maxPerCallTokens:65536,sessionBudget:budget
 });
 const planner=mk("planning"),backend=mk("backend");
 for(let i=0;i<19;i++){
  const out=await collect(i%2?backend:planner);
  assert.equal(out.length,1);
 }
 const forbidden=[];
 await assert.rejects(async()=>{
  for await(const event of backend.generateContentAsync({}))
   forbidden.push(event);
 },DENY);
 assert.deepEqual(forbidden,[]);
 assert.equal(budget.publicSummary().calls_started,20);
 assert.equal(budget.publicSummary().reported_total_tokens,1216000);
 assert.equal(budget.publicSummary().blocked,true);
 await assert.rejects(collect(planner),DENY);
});

test("global call cap stops switching roles after 160 calls even when each model is below its local cap",async()=>{
 const budget=new SessionModelUsageBudget();
 const build=phase=>new BudgetedGeminiModel({
  delegate:new OfflineDelegate(async function*(){
   yield response("normal",reported(1,0));
  }),
  phase,maxCalls:64,maxReportedTokens:250000,
  maxPerCallTokens:60000,sessionBudget:budget
 });
 const models=["planning","adaptive-execution","backend","frontend","test"].map(build);
 for(let i=0;i<160;i++)await collect(models[i%5]);
 assert.equal(budget.publicSummary().calls_started,160);
 assert.equal(budget.publicSummary().reported_total_tokens,160);
 await assert.rejects(collect(models[0]),DENY);
 assert.equal(models[0].publicSummary().blocked,true);
});

test("an ambiguous provider failure blocks all other original roles in the same session",async()=>{
 const budget=new SessionModelUsageBudget();
 const failed=new BudgetedGeminiModel({
  delegate:new OfflineDelegate(async function*(){
   yield response("partial call",reported(1,2));
   throw Error("synthetic provider connection lost");
  }),
  phase:"backend",maxCalls:2,maxReportedTokens:2000,
  maxPerCallTokens:1000,sessionBudget:budget
 });
 const healthy=new BudgetedGeminiModel({
  delegate:new OfflineDelegate(async function*(){
   yield response("no more provider charges",reported(1,2));
  }),
  phase:"test",maxCalls:2,maxReportedTokens:2000,
  maxPerCallTokens:1000,sessionBudget:budget
 });
 await assert.rejects(collect(failed),/synthetic provider connection lost/u);
 assert.equal(budget.publicSummary().blocked,true);
 await assert.rejects(collect(healthy),DENY);
 assert.equal(healthy.publicSummary().calls_started,0);
});

test("cross-role overlap permanently invalidates both private Gemini requests",async()=>{
 const budget=new SessionModelUsageBudget();
 let unblock;
 const signal=new Promise(resolve=>{unblock=resolve;});
 const waiting=new BudgetedGeminiModel({
  delegate:new OfflineDelegate(async function*(){
   await signal;
   yield response("MUST-NOT-REACH-AGENT",reported(1,2));
  }),
  phase:"adaptive-execution",maxCalls:2,
  maxReportedTokens:1000,maxPerCallTokens:100,sessionBudget:budget
 });
 const competing=new BudgetedGeminiModel({
  delegate:new OfflineDelegate(async function*(){
   yield response("second model",reported(1,2));
  }),
  phase:"frontend",maxCalls:2,
  maxReportedTokens:1000,maxPerCallTokens:100,sessionBudget:budget
 });
 const flight=waiting.generateContentAsync({}),pending=flight.next();
 await assert.rejects(collect(competing),DENY);
 assert.equal(budget.publicSummary().calls_started,1);
 assert.equal(budget.publicSummary().blocked,true);
 unblock();
 await assert.rejects(pending,DENY);
 assert.equal(budget.publicSummary().reported_total_tokens,0);
 await assert.rejects(collect(waiting),DENY);
 await assert.rejects(collect(competing),DENY);
});

test("same-model overlap poisons the shared budget for every other original role",async()=>{
 const budget=new SessionModelUsageBudget();
 let release;
 const waiting=new Promise(resolve=>{release=resolve;});
 const backend=wrapped(new OfflineDelegate(async function*(){
  await waiting;
  yield response("MUST-NOT-REACH-AGENT",reported(1,2));
 }),{sessionBudget:budget});
 const workerTest=wrapped(new OfflineDelegate(async function*(){
  yield response("MUST-NOT-BE-CHARGED",reported(1,2));
 }),{phase:"test",sessionBudget:budget});
 const active=backend.generateContentAsync({}).next();
 await assert.rejects(backend.generateContentAsync({}).next(),DENY);
 assert.equal(budget.publicSummary().blocked,true);
 release();
 await assert.rejects(active,DENY);
 assert.equal(budget.publicSummary().reported_total_tokens,0);
 await assert.rejects(collect(workerTest),DENY);
});

test("non-cooperative provider ignoring cancellation cannot release late ADK output",async()=>{
 let notifyStarted,release;
 const started=new Promise(resolve=>{notifyStarted=resolve;});
 const hold=new Promise(resolve=>{release=resolve;});
 const budget=new SessionModelUsageBudget();
 const controller=new AbortController();
 const delegate=new OfflineDelegate(async function*(){
  notifyStarted();
  await hold; // deliberately ignore the signal passed by the trusted owner
  yield response("MUST-NOT-REACH-AGENT",reported(2,3));
 });
 const model=wrapped(delegate,{sessionBudget:budget});
 const received=[];
 const pending=(async()=>{
  for await(const chunk of model.generateContentAsync(
   {contents:[]},false,controller.signal
  ))received.push(chunk);
 })();
 await started;
 controller.abort();
 await assert.rejects(pending,DENY);
 release();
 assert.deepEqual(received,[]);
 assert.equal(model.publicSummary().blocked,true);
 assert.equal(model.publicSummary().reported_total_tokens,0);
 assert.equal(budget.publicSummary().blocked,true);
 await assert.rejects(collect(model),DENY);
});

test("buffered partial provider decision stays hidden after ignored cancellation",async()=>{
 let notifyWaiting,release;
 const waiting=new Promise(resolve=>{notifyWaiting=resolve;});
 const hold=new Promise(resolve=>{release=resolve;});
 const budget=new SessionModelUsageBudget();
 const controller=new AbortController();
 const delegate=new OfflineDelegate(async function*(){
  yield response("PARTIAL-MUST-NOT-REACH-AGENT",reported(1,2));
  notifyWaiting();
  await hold; // upstream never checks AbortSignal
  yield response("FINAL-MUST-NOT-REACH-AGENT",reported(3,4));
 });
 const model=wrapped(delegate,{sessionBudget:budget});
 const received=[];
 const pending=(async()=>{
  for await(const chunk of model.generateContentAsync(
   {contents:[]},false,controller.signal
  ))received.push(chunk);
 })();
 await waiting;
 controller.abort();
 await assert.rejects(pending,DENY);
 release();
 assert.deepEqual(received,[]);
 assert.equal(model.publicSummary().reported_total_tokens,0);
 assert.equal(budget.publicSummary().blocked,true);
});

test("session worker slots allow repeated original per-Task turn budgets",()=>{
 const limits=PRIVATE_GEMINI_SESSION_LIMITS;
 assert.equal(limits.planning.maxCalls,24);
 assert.equal(limits["adaptive-execution"].maxCalls,27);
 assert.equal(limits.backend.maxCalls,24*20);
 assert.equal(limits.frontend.maxCalls,24*14);
 assert.equal(limits.test.maxCalls,24*10);
 assert.equal(limits.backend.maxPerCallTokens,65536);
 const summary=new SessionModelUsageBudget().publicSummary();
 assert.equal(summary.max_calls,160);
 assert.equal(summary.max_reported_tokens,1_250_000);
 assert.equal(limits["adaptive-execution"].maxReportedTokens,650000);
 assert.equal(limits.planning.maxReportedTokens,450000);
 assert.equal(limits.planning.maxPerCallTokens,65536);
 assert.equal(summary.monetary_cap_enforced,false);
});

test("complete metered ADK write records only SHA-256, not source code or fake Gitea provenance",async()=>{
 const source="export const accountSuspended = true;\n";
 const write={content:{role:"model",parts:[{functionCall:{
  id:"not-logged",name:"update_file",
  args:{branch:"feature/session-work",
   path:"apps/backend/src/users/user.service.ts",content:source}
 }}]},usageMetadata:reported(3,5)};
 const model=wrapped(new OfflineDelegate(async function*(){yield write;}));
 assert.deepEqual(model.proposedSourceWriteFingerprints(),[]);
 const received=await collect(model);
 assert.equal(received.length,1);
 const [record]=model.proposedSourceWriteFingerprints();
 assert.deepEqual(Object.keys(record).sort(),[
  "branch","call_index","operation","path","role","source_bytes",
  "source_sha256"
 ]);
 assert.equal(record.role,"backend");
 assert.equal(record.call_index,1);
 assert.equal(record.operation,"update_file");
 assert.equal(record.branch,"feature/session-work");
 assert.equal(record.source_bytes,Buffer.byteLength(source,"utf8"));
 assert.equal(record.source_sha256,
  createHash("sha256").update(source,"utf8").digest("hex"));
 assert.equal(Object.isFrozen(record),true);
 assert.equal(Object.isFrozen(model.proposedSourceWriteFingerprints()),true);
 assert.equal(model.publicSummary().model_proposed_write_fingerprints,1);
 assert.equal(model.publicSummary().independently_attested_gitea_mutations,0);
 assert.equal(model.publicSummary().real_generated_source_proven,false);
 assert.equal(model.publicSummary().monetary_cap_enforced,false);
 const logged=JSON.stringify(model.publicSummary())+
  JSON.stringify(model.proposedSourceWriteFingerprints());
 assert.ok(!logged.includes(source));
 assert.ok(!logged.includes("not-logged"));
});

test("unmetered or aborted tool proposal is never recorded as a completed model output",async()=>{
 const proposed={content:{role:"model",parts:[{functionCall:{
  name:"update_file",args:{branch:"feature/session-work",
   path:"apps/frontend/src/api/users-api.ts",content:"attempted"}
 }}]}};
 for(const failure of ["missing-usage","provider-exception"]){
  const model=wrapped(new OfflineDelegate(async function*(){
   yield proposed;
   if(failure==="provider-exception")throw Error("provider interrupted");
  }));
  await assert.rejects(collect(model),
   failure==="provider-exception"?/provider interrupted/u:DENY);
  assert.deepEqual(model.proposedSourceWriteFingerprints(),[]);
  assert.equal(model.publicSummary().model_proposed_write_fingerprints,0);
  assert.equal(model.publicSummary().blocked,true);
 }
});

test("invalid model write arguments and orchestrator writes deny before any ADK tool effect",async()=>{
 const good={branch:"feature/session-work",
  path:"packages/shared/src/account-status.ts",content:"valid"};
 const variants=[
  {phase:"backend",args:{...good,branch:"main"}},
  {phase:"backend",args:{...good,path:"../exfiltrate"}},
  {phase:"backend",args:{...good,path:"apps"+String.fromCharCode(92)+"backend"}},
  {phase:"backend",args:{...good,path:"apps/unsafe"+String.fromCharCode(0)+"file"}},
  {phase:"backend",args:{...good,extra:"unreviewed"}},
  {phase:"backend",args:{...good,content:45}},
  {phase:"adaptive-execution",args:good}
 ];
 for(const testCase of variants){
  const model=wrapped(new OfflineDelegate(async function*(){
   yield {content:{role:"model",parts:[{functionCall:{
    name:"update_file",args:testCase.args
   }}]},usageMetadata:reported(1,2)};
  }),{phase:testCase.phase});
  await assert.rejects(collect(model),DENY);
  assert.deepEqual(model.proposedSourceWriteFingerprints(),[]);
  assert.equal(model.publicSummary().blocked,true);
 }
});

test("late MAX_TOKENS, safety and malformed finish reasons fence an earlier model write",async()=>{
 const proposal={content:{role:"model",parts:[{functionCall:{
  id:"must-not-be-executed",name:"update_file",
  args:{branch:"feature/session-work",
   path:"apps/backend/src/users/user.service.ts",
   content:"export const attempted = true;\n"}
 }}]},usageMetadata:reported(3,4)};
 for(const finishReason of [
  "MAX_TOKENS","SAFETY","MALFORMED_FUNCTION_CALL","OTHER",
  "UNEXPECTED_TOOL_CALL","INVENTED_STATUS",42
 ]){
  const model=wrapped(new OfflineDelegate(async function*(){
   yield proposal;
   yield {finishReason,usageMetadata:reported(4,6)};
  }));
  const out=[];
  await assert.rejects(async()=>{
   for await(const event of model.generateContentAsync({}))out.push(event);
  },DENY,String(finishReason));
  assert.deepEqual(out,[]);
  assert.deepEqual(model.proposedSourceWriteFingerprints(),[]);
  assert.equal(model.publicSummary().reported_total_tokens,0);
  assert.equal(model.publicSummary().blocked,true);
 }
});

test("successful STOP remains permitted only after full provider-reported usage",async()=>{
 const model=wrapped(new OfflineDelegate(async function*(){
  yield {content:{role:"model",parts:[{text:"bounded"}]},
   usageMetadata:reported(2,3)};
  yield {finishReason:"STOP",usageMetadata:reported(3,4)};
 }));
 const out=await collect(model);
 assert.equal(out.length,2);
 assert.equal(model.publicSummary().reported_total_tokens,7);
 assert.equal(model.publicSummary().blocked,false);
});

test("owner cancellation interrupts a non-cooperative in-flight model without releasing provider output",async()=>{
 let started;
 const entered=new Promise(resolve=>{started=resolve;});
 const delegate=new OfflineDelegate(async function*(){
  started();
  await new Promise(()=>{}); // The provider intentionally ignores abort.
  yield response("NEVER RELEASE TO ADK",reported(3,4));
 });
 const model=wrapped(delegate);
 const next=model.generateContentAsync({contents:[]}).next();
 await entered;
 model.fenceOwnerCancellation();
 await assert.rejects(next,DENY);
 assert.equal(model.publicSummary().blocked,true);
 assert.equal(model.publicSummary().reported_total_tokens,0);
 await assert.rejects(collect(model),DENY);
});

test("owner model cancellation blocks all models sharing the private session budget",async()=>{
 const shared=new SessionModelUsageBudget();
 const a=new OfflineDelegate(async function*(){
  yield response("planning",reported(2,3));
 });
 const b=new OfflineDelegate(async function*(){
  yield response("backend",reported(2,3));
 });
 const planner=wrapped(a,{phase:"planning",sessionBudget:shared});
 const backend=wrapped(b,{phase:"backend",sessionBudget:shared});
 planner.fenceOwnerCancellation();
 planner.fenceOwnerCancellation();
 assert.equal(shared.publicSummary().blocked,true);
 await assert.rejects(collect(planner),DENY);
 await assert.rejects(collect(backend),DENY);
 assert.equal(a.calls,0);
 assert.equal(b.calls,0);
});

// The gate's first refusal is recorded as a static label and changes nothing else.
test("each refusal of the gate records its own cause, once, with the same denial",async()=>{
 const stop=(finishReason,usageMetadata=reported(5,5))=>async function*(){
  yield {...response("answer",usageMetadata),...(finishReason?{finishReason}:{})};};
 const run=async({generator,options={},before=0,rounds=1})=>{
  const budget=new SessionModelUsageBudget();
  let n=0;
  const model=new BudgetedGeminiModel({delegate:new OfflineDelegate(async function*(...a){
    n++;yield* (n<=before?stop("STOP"):generator)(...a);}),
   phase:"backend",maxCalls:4,maxReportedTokens:40,maxPerCallTokens:24,
   writeBranch:"feature/session-work",sessionBudget:budget,...options});
  for(let i=0;i<before;i++)await collect(model);
  for(let i=0;i<rounds;i++)await assert.rejects(collect(model));
  const s=budget.publicSummary();
  return [s.stop?.cause,s.stop?.phase,s.stop?.calls_started,s.reported_total_tokens];
 };
 assert.deepEqual(await run({generator:stop("STOP",reported(20,5))}),["call_tokens","backend",1,0]);
 assert.deepEqual(await run({generator:stop("STOP",reported(15,6)),before:2}),["phase_tokens","backend",3,20]);
 assert.deepEqual(await run({generator:stop("STOP"),before:4,options:{maxReportedTokens:1000}}),["phase_calls","backend",4,40]);
 assert.deepEqual(await run({generator:stop("MAX_TOKENS"),rounds:2}),["answer_truncated","backend",1,0]);
 assert.deepEqual(await run({generator:stop("SAFETY")}),["answer_blocked","backend",1,0]);
 assert.deepEqual(await run({generator:async function*(){yield {errorCode:"X"};}}),["provider_error","backend",1,0]);
 assert.deepEqual(await run({generator:async function*(){throw Error("socket");}}),["provider_error","backend",1,0]);
 assert.deepEqual(await run({generator:async function*(){yield response("no usage");}}),["usage_missing_or_invalid","backend",1,0]);
 assert.deepEqual(await run({generator:async function*(){yield {finishReason:"STOP",usageMetadata:reported(5,5),
  content:{role:"model",parts:[{functionCall:{name:"update_file",args:{branch:"main",path:"a",content:"b"}}}]}};}}),
  ["write_proposal_refused","backend",1,0]);
});

test("session ceilings of 160 calls and 1.25M tokens: exact boundary and recorded cause",async()=>{
 const make=(budget,each)=>new BudgetedGeminiModel({delegate:new OfflineDelegate(async function*(){
   yield response("ok",reported(each,0));}),phase:"backend",maxCalls:480,maxReportedTokens:1_000_000,maxPerCallTokens:65536,sessionBudget:budget});
 const calls=new SessionModelUsageBudget(),a=make(calls,1);
 for(let i=0;i<160;i++)await collect(a);
 assert.equal(calls.publicSummary().stop,null);
 await assert.rejects(collect(a),DENY);
 assert.equal(calls.publicSummary().stop.cause,"session_calls");
 // 20 x 62,500 = exactly 1,250,000: the last answer is accepted, the next call refused.
 const tokens=new SessionModelUsageBudget(),b=make(tokens,62_500),c=make(tokens,62_500);
 for(let i=0;i<20;i++)await collect(i%2?b:c);
 assert.equal(tokens.publicSummary().reported_total_tokens,1_250_000);
 assert.equal(tokens.publicSummary().blocked,false);
 await assert.rejects(collect(b),DENY);
 assert.equal(tokens.publicSummary().stop.cause,"session_tokens");
});

test("approved phase ceilings: Planning 65,536 per call and Adaptive 650,000 in total, others unchanged",async()=>{
 const L=PRIVATE_GEMINI_SESSION_LIMITS;
 assert.deepEqual(Object.fromEntries(Object.entries(L).map(([k,v])=>[k,[v.maxCalls,v.maxReportedTokens,v.maxPerCallTokens]])),{
  planning:[24,450000,65536],"adaptive-execution":[27,650000,48000],
  backend:[480,1000000,65536],frontend:[336,1000000,65536],test:[240,1000000,65536],
  docs:[120,500000,65536],data:[120,500000,65536],devops:[120,500000,65536]});
 const of=(phase,tokens)=>{const budget=new SessionModelUsageBudget();
  return {budget,model:new BudgetedGeminiModel({delegate:new OfflineDelegate(async function*(){
   yield response("ok",reported(tokens(),0));}),phase,...L[phase],sessionBudget:budget})};};
 const ok=of("planning",()=>65536);await collect(ok.model);
 const over=of("planning",()=>65537);await assert.rejects(collect(over.model),DENY);
 assert.equal(over.budget.publicSummary().stop.cause,"call_tokens");
 let left=650000;const adaptive=of("adaptive-execution",()=>{const n=Math.min(48000,left);left-=n;return n;});
 while(left>0)await collect(adaptive.model);
 assert.equal(adaptive.model.publicSummary().reported_total_tokens,650000);
 await assert.rejects(collect(adaptive.model),DENY);
 assert.deepEqual([adaptive.budget.publicSummary().stop.cause,adaptive.budget.publicSummary().stop.phase],["phase_tokens","adaptive-execution"]);
});
