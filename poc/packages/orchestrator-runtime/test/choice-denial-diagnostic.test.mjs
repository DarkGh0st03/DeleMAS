/**
 * Diagnostics only: a denied Orchestrator Task choice records the exact
 * failed check and the redacted proposal, while the REAL proposer's verdicts
 * and messages are unchanged. No model billing.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {BaseLlm} from "@google/adk";
import {SAMPLE_TEST_SOURCES} from "../../plan-contracts/test/fixtures/test-sources.mjs";
import {TrustedAuthorityOnlyAdkDecisionProposer as Proposer}
 from "../src/trusted-authority-only-adk-decision-proposer.mjs";
import {CHOICE_DENIAL_CHECKS,choiceDenialOf,redactChoiceText,recordOrchestratorChoiceDenial}
 from "../src/trusted-authority-only-choice-diagnostic.mjs";

const branch="feature/sample-change";
const root="gitea://gitea.local/thesis/sample-app/branches/feature%2Fsample-change";
const repo="gitea://gitea.local/thesis/sample-app";
const F=root+"/files/";
const p=(operation,path)=>({resource:F+path,operation});
const A="apps/backend/a.ts",B="apps/backend/b.ts",N="apps/backend/n.ts",T="tests/backend/a.test.ts";
const EXTRA=Array.from({length:14},(_,i)=>`apps/backend/x${i}.ts`);
const commit="a".repeat(40);
const DENIED="Authority-only model Task choice denied";

/** Scripted model: returns `text` (string) or JSON of `choice`; or misbehaves. */
class Scripted extends BaseLlm{
 constructor(reply,{mode}={}){super({model:"choice-diagnostic-scripted"});this.reply=reply;this.mode=mode;this.calls=0;}
 async *generateContentAsync(){
  this.calls++;
  if(this.mode==="throw")throw Error("provider exploded");
  if(this.mode==="error"){yield {errorCode:"500",errorMessage:"provider error"};return;}
  if(this.mode==="tool"){yield {content:{role:"model",parts:[{functionCall:{name:"x",args:{}}}]}};return;}
  const text=typeof this.reply==="string"?this.reply:JSON.stringify(this.reply);
  yield {content:{role:"model",parts:[{text}]}};
 }
 connect(){throw Error("No external model connections");}
}
const roots=[{resource:repo,operation:"create_branch"},{resource:repo,operation:"create_pull_request"},
 p("read_file",A),p("read_file",B),p("update_file",A),p("update_file",B),p("create_file",N),
 p("read_file",T),p("update_file",T),...EXTRA.map(x=>p("read_file",x)),{resource:root,operation:"run_tests"}];
function config(reply,{kind="adaptive",batchWrites=true,mode}={}){
 const adaptive=kind==="adaptive";
 const previousTasks=adaptive?[{task_id:"t1",agent_id:"orchestrator"}]:[];
 return {model:new Scripted(reply,{mode}),requirement:"Ledger: record each change",branch,rootPermissions:roots,
  agents:{orchestrator:{capabilities:["create_branch","create_pull_request"]},
   backend:{capabilities:["read_file","update_file","create_file"]},
   test:{capabilities:["read_file","update_file","create_file","run_tests"]}},
  previousTasks,nextEpoch:previousTasks.length+1,decisionKind:kind,
  ...(adaptive?{executionProgress:{current_head_sha:commit,completed_work:[{task_id:"t1",agent_id:"orchestrator",
   operation:"create_branch",instruction:"Independently completed signed Task"}]}}:{}),
  projectTestSourceProfile:SAMPLE_TEST_SOURCES,maxVerifiedFailures:2,batchWrites};
}
const task=(over={})=>({task_id:"t2",agent_id:"backend",depends_on:["t1"],
 permissions:[p("read_file",A),p("update_file",A)],instruction:"Edit a.ts",...over});
const delegate=over=>({action:"delegate",task:task(over)});

/** Run the real proposer; capture the structured log lines. */
async function run(reply,opts){
 const lines=[];const write=process.stdout.write;
 process.stdout.write=(chunk,...rest)=>{if(String(chunk).includes('"orchestrator_choice_denied"'))lines.push(String(chunk));
  else return write.call(process.stdout,chunk,...rest);return true;};
 try{
  const result=await new Proposer(config(reply,opts)).propose();
  return {result,lines};
 }catch(error){return {error,lines};}
 finally{process.stdout.write=write;}
}

const CASES=[
 // [label, reply, options, expected check, expected message (v3)]
 ["json",'{"action":"delegate",',{},"json_parse",DENIED],
 ["terminal reason empty",{action:"ready_for_pr",reason:" "},{},"terminal_reason_invalid",DENIED],
 ["action shape",{action:"delegate",task:task(),note:"x"},{},"action_shape",DENIED],
 ["task fields",{action:"delegate",task:{...task(),extra:1}},{},"task_fields",DENIED],
 ["task id format",delegate({task_id:"bad id!"}),{},"task_id_format",DENIED],
 ["agent unknown",delegate({agent_id:"planner"}),{},"agent_unknown",DENIED],
 ["instruction",delegate({instruction:"x".repeat(4001)}),{},"instruction_invalid",DENIED],
 ["depends not list",delegate({depends_on:{a:1}}),{},"depends_on_not_list",DENIED],
 ["depends too many",delegate({depends_on:["t1","t0"]}),{},"depends_on_too_many",DENIED],
 ["depends id",delegate({depends_on:["bad id!"]}),{},"depends_on_id_format",DENIED],
 ["permissions not list",delegate({permissions:"all"}),{},"permissions_not_list",DENIED],
 ["permissions empty",delegate({permissions:[]}),{},"permissions_empty",DENIED],
 ["over 16",delegate({permissions:[p("read_file",A),p("update_file",A),p("read_file",B),
   ...EXTRA.map(x=>p("read_file",x))]}),{},"permissions_over_limit",DENIED],
 ["reused",delegate({task_id:"t1"}),{},"task_id_reused",DENIED+": Task ID already used"],
 ["dependency",delegate({depends_on:["t9"]}),{},"dependency_not_completed",DENIED+": depends on a Task that is not completed"],
 ["permission shape",delegate({permissions:[{...p("read_file",A),note:1},p("update_file",A)]}),{},"permission_shape",DENIED],
 ["duplicate",delegate({permissions:[p("read_file",A),p("update_file",A),p("read_file",A)]}),{},"permission_duplicate",DENIED],
 ["operation",delegate({permissions:[{resource:root,operation:"run_tests"}]}),{},"operation_not_allowed_for_agent",DENIED],
 ["outside root",delegate({permissions:[p("read_file","apps/backend/zz.ts"),p("update_file",A)]}),{},"permission_outside_root",
  DENIED+": permission not in the signed Root (read_file apps/backend/zz.ts): a new Engineer approval is needed"],
 ["test write outside",delegate({agent_id:"test",permissions:[p("read_file",A),p("update_file",A)]}),{},"test_write_outside_test_sources",
  DENIED+": the Test agent may only write project test sources (update_file apps/backend/a.ts; test sources are tests/backend, tests/frontend (.test.ts, .test.tsx))"],
 ["shape",delegate({permissions:[p("update_file",A),p("update_file",B)]}),{},"task_shape",
  DENIED+": a Task needs one edited file (plus its reads), one write-set of 2-8 files of one specialist (each update with its read), or one test run"],
 ["shape no W",delegate({permissions:[p("read_file",A),p("read_file",B),p("update_file",A),p("update_file",B)]}),{batchWrites:false},"task_shape",
  DENIED+": a Task needs exactly one edited file (plus its reads) or one test run"],
 ["branch shape",{task_id:"t1",agent_id:"orchestrator",depends_on:[],permissions:[{resource:repo,operation:"create_pull_request"}],
  instruction:"Branch"},{kind:"branch"},"branch_task_shape",DENIED],
 ["PR shape",{task_id:"t9",agent_id:"orchestrator",depends_on:[],permissions:[{resource:repo,operation:"create_branch"}],
  instruction:"PR"},{kind:"pull_request"},"pull_request_task_shape",DENIED],
 // The ADK runner turns a provider exception or a denied response into an error event.
 ["model throws",null,{mode:"throw"},"model_event_error",DENIED],
 ["model error event",null,{mode:"error"},"model_event_error",DENIED],
 ["tool call",null,{mode:"tool"},"tool_call_in_decision",DENIED],
 ["empty",'   ',{},"empty_response",DENIED],
 ["too long",JSON.stringify(delegate({instruction:"y".repeat(3000)}))+" ".repeat(1)+"z".repeat(16000),{},"response_too_long",DENIED]
];

for(const [label,reply,opts,check,message] of CASES){
 test(`choice diagnostic: ${label} -> ${check??"no record (not a choice denial)"}`,async()=>{
  const {error,result,lines}=await run(reply,opts);
  assert.equal(result,undefined,"denied");
  assert.equal(error.message,message,"message unchanged");
  const record=choiceDenialOf(error);
  if(check===null){assert.equal(record,undefined);assert.equal(lines.length,0);return;}
  assert.ok(record,"record attached");
  assert.equal(record.check,check);
  assert.ok(CHOICE_DENIAL_CHECKS.includes(record.check));
  assert.equal(record.message,message);
  assert.equal(Object.keys(error).includes("orchestratorChoiceDenial"),false,"non-enumerable");
  assert.equal(lines.length,1);
  assert.deepEqual(JSON.parse(lines[0]),JSON.parse(JSON.stringify(record)));
  if(reply!==null&&(record.stage==="validation"||record.stage==="response")){
   const text=typeof reply==="string"?reply.trim():JSON.stringify(reply);
   if(text){assert.equal(record.proposal.text_length,text.length);
    assert.equal(record.proposal.text,text.slice(0,16000));}
  }
 });
}

test("choice diagnostic: a provider failure is recorded at the response stage without a proposal",async()=>{
 const {error}=await run(null,{mode:"error"});
 const r=choiceDenialOf(error);
 assert.equal(r.stage,"response");assert.equal(r.proposal,null);
});

test("choice diagnostic: accepted choices record nothing and are unchanged",async()=>{
 for(const [reply,opts] of [[delegate(),{}],[{action:"ready_for_pr",reason:"PASS verified"},{}],
  ["```json\n"+JSON.stringify(delegate())+"\n```",{}],[{...delegate(),task:{...task(),depends_on:"t1"}},{}],
  [delegate({permissions:[p("read_file",A),p("read_file",B),p("update_file",A),p("update_file",B),p("create_file",N)]}),{}]]){
  const {result,error,lines}=await run(reply,opts);
  assert.equal(error,undefined);assert.ok(result);assert.equal(lines.length,0);
 }
});

test("choice diagnostic: a fenced proposal is recorded with the raw text and the fence flag",async()=>{
 const raw="```json\n"+JSON.stringify(delegate({permissions:[p("read_file",A),p("update_file",A),p("read_file",A)]}))+"\n```";
 const {error}=await run(raw);
 const r=choiceDenialOf(error);
 assert.equal(r.check,"permission_duplicate");assert.equal(r.proposal.fenced,true);
 assert.equal(r.detail.index,2);assert.equal(r.detail.permission,"read_file apps/backend/a.ts");
 assert.equal(r.proposal.summary.permission_count,3);assert.equal(r.proposal.summary.agent_id,"backend");
});

test("choice diagnostic: confidential-looking values are redacted; the hash identifies the raw text",async()=>{
 const key="AIza"+"S".repeat(35),jws="eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ4eHh4eHh4In0.c2lnbmF0dXJlLXNpZ25hdHVyZQ";
 const hex="f".repeat(64),pem="-----BEGIN PRIVATE KEY-----\nMIIEv\n-----END PRIVATE KEY-----";
 const reply=delegate({instruction:`use ${key} and ${jws} and ${hex} and Bearer abcdefghijklmnopqrstuvwxyz and ${pem}`,
  permissions:[p("read_file",A),p("update_file",A),p("read_file",A)]});
 const {error}=await run(reply);
 const r=choiceDenialOf(error);const text=r.proposal.text;
 for(const secret of [key,jws,hex,"abcdefghijklmnopqrstuvwxyz","MIIEv"])assert.equal(text.includes(secret),false,secret);
 assert.deepEqual(r.proposal.redactions,{api_key:1,pem:1,jws:1,bearer:1,hex_secret:1});
 assert.match(r.proposal.text_sha256,/^[a-f0-9]{64}$/u);
 assert.equal(JSON.stringify(r).includes(key),false);
 // A commit SHA (40 hex) and ordinary paths are kept.
 assert.equal(redactChoiceText("sha "+"a".repeat(40)).text,"sha "+"a".repeat(40));
});

test("choice diagnostic: recording never throws, never replaces the error, records each error once",()=>{
 const error=Error(DENIED);
 const broken={get decisionKind(){throw Error("bug");}};
 assert.equal(recordOrchestratorChoiceDenial(broken,{stage:"validation",value_text:"{}"},error,{write:()=>{}}),undefined);
 assert.equal(choiceDenialOf(error),undefined);
 const other=Error("Gateway refused");
 assert.equal(recordOrchestratorChoiceDenial({},{stage:"model"},other,{write:()=>{}}),undefined);
 const frozen=Object.freeze(Error(DENIED));
 assert.ok(recordOrchestratorChoiceDenial({decisionKind:"adaptive",previous:[]},{stage:"model"},frozen,{write:()=>{}}));
 assert.equal(choiceDenialOf(frozen),undefined,"a frozen error is left untouched");
 const wrapped=Error("outer",{cause:Object.assign(Error(DENIED))});
 recordOrchestratorChoiceDenial({decisionKind:"adaptive",previous:[]},{stage:"model"},wrapped.cause,{write:()=>{}});
 assert.equal(choiceDenialOf(wrapped).check,"model_call_failed","found through the cause chain");
});

test("choice diagnostic: fuzzed choices — every denial is explained, every acceptance records nothing",async()=>{
 let seed=20261205;const rnd=n=>{seed=(Math.imul(seed,1103515245)+12345)>>>0;return (seed>>>8)%n;};
 const bases=[
  task(),
  task({permissions:[p("read_file",A),p("read_file",B),p("update_file",A),p("update_file",B),p("create_file",N)]}),
  task({permissions:[p("read_file",B),p("create_file",N)]}),
  task({agent_id:"test",permissions:[p("read_file",A),p("read_file",T),p("update_file",T)]}),
  task({agent_id:"test",permissions:[{resource:root,operation:"run_tests"}]}),
  task({permissions:[p("read_file",A)]})];
 const mutations=[
  t=>{delete t.instruction;},t=>{t.extra=1;},t=>{t.permissions.push({...t.permissions[0]});},
  t=>{t.permissions.push(p("read_file","apps/backend/zz.ts"));},t=>{t.agent_id="planner";},
  t=>{t.agent_id="orchestrator";},t=>{t.agent_id="test";},t=>{t.agent_id="backend";},
  t=>{t.permissions[0]={...t.permissions[0],operation:"delete_file"};},
  t=>{t.permissions.push(...EXTRA.map(x=>p("read_file",x)));},t=>{t.permissions=[];},
  t=>{t.depends_on=["t7"];},t=>{t.depends_on="t1";},t=>{t.task_id="t1";},t=>{t.task_id="bad id";},
  t=>{t.permissions[0]={...t.permissions[0],note:1};},t=>{t.permissions.push({resource:root,operation:"run_tests"});},
  t=>{t.permissions.push(p("update_file",B));},t=>{t.permissions.push(p("create_file",N));},
  t=>{t.permissions.reverse();},t=>{t.permissions.splice(0,1);},t=>{t.instruction="";}];
 let denied=0,accepted=0;const checks=new Set();
 for(let i=0;i<600;i++){
  const t=structuredClone(bases[rnd(bases.length)]);
  for(let m=rnd(3);m>0;m--)mutations[rnd(mutations.length)](t);
  const wrap=rnd(12)?{action:"delegate",task:t}:{action:"delegate",task:t,why:"x"};
  const {error,result,lines}=await run(wrap,{batchWrites:!!rnd(4)});
  if(result){accepted++;assert.equal(lines.length,0);continue;}
  denied++;const r=choiceDenialOf(error);
  assert.ok(r,"record for "+error.message);
  assert.notEqual(r.check,"unexplained",JSON.stringify(wrap));
  checks.add(r.check);
 }
 assert.ok(denied>150&&accepted>100,`denied ${denied}, accepted ${accepted}`);
 assert.ok(checks.size>=12,[...checks].join(","));
});
