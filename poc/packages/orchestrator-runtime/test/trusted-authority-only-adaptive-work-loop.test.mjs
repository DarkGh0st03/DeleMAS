/** Actual ADK loop; owner hooks below are explicit offline simulations.
 * These tests verify control flow, not native provider/credential evidence. */
import test from 'node:test';
import assert from 'node:assert/strict';
import {BaseLlm} from '@google/adk';
import {readFileSync} from 'node:fs';
import {extractJunitFailures} from '../../../apps/test-runner-controller/src/junit-failure-report.ts';
import {exactFilePath} from '../../plan-contracts/src/gitea-permission-containment.mjs';
import {runTrustedAuthorityOnlyAdaptiveWorkLoop as runLoop} from '../src/trusted-authority-only-adaptive-work-loop.mjs';
import {SAMPLE_TEST_SOURCES} from '../../plan-contracts/test/fixtures/test-sources.mjs';
/** Test default: the sample repository test-source profile. */
const runTrustedAuthorityOnlyAdaptiveWorkLoop=options=>runLoop({projectTestSourceProfile:SAMPLE_TEST_SOURCES,...options});
import {selectTrustedRepairDiagnosticRead} from '../src/trusted-authority-only-repair-diagnostic-gate.mjs';
const branch='feature/sample-change',repo='gitea://gitea.local/thesis/sample-app';
const grant=role=>({operation:role==='test'?'run_tests':'update_file',
 resource:repo+'/branches/feature%2Fsample-change'+(role==='test'?'':'/files/apps/'+role+'.ts')});
const diagnosticRead=()=>({operation:'read_file',
 resource:repo+'/branches/feature%2Fsample-change/files/apps/backend.ts'});
const candidate=(role,index,permissions=[grant(role)])=>({action:'delegate',task:{
 task_id:'task-'+index,agent_id:role,depends_on:index?['task-'+(index-1)]:[],permissions,
 instruction:'Perform '+role+' approved work'}});
class Decisions extends BaseLlm{
 calls=0;requests=[];
 constructor(sequence,onTurn){super({model:'r355-free-scripted-adaptive-adk'});this.sequence=sequence;this.onTurn=onTurn;}
 async *generateContentAsync(req){this.requests.push(req);const turn=this.calls++;this.onTurn?.(turn);
  const response=this.sequence[this.calls-1];
  yield {content:{role:'model',parts:[{text:JSON.stringify(response)}]}};
 }
 connect(){throw Error('Paid models forbidden');}
}
function fixture({a2aOnly=false,failTask=false}={}){
 const verified=[],events=[];let head='a'.repeat(40),retired=false;
 const hooks={
  async readContext(){if(retired)throw Error('retired');return {requirement:'Implement User Export',branch,
   rootPermissions:['backend','frontend','test'].map(grant),
   agents:Object.fromEntries(['backend','frontend','test'].map(agent_id=>[agent_id,{capabilities:[grant(agent_id).operation]}])),
   previousTasks:verified.map(p=>({task_id:p.task_id,agent_id:p.agent_id})),nextEpoch:verified.length+1,
   executionProgress:{current_head_sha:head,completed_work:verified.map(p=>({task_id:p.task_id,agent_id:p.agent_id,
    operation:grant(p.agent_id).operation,instruction:p.instruction}))}};},
  async beforeDecision(){events.push('decision');},
  async executeTask(task){
   events.push('dispatch:'+task.agent_id);
   if(failTask)throw Error('original provider failed');
   if(a2aOnly)return {status:'a2a_completed',provider_completion_attested:true};
   if(task.agent_id!=='test')head=(verified.length+11).toString(16).repeat(40).slice(0,40);
   verified.push({...task,tested:task.agent_id==='test'?head:undefined});events.push('gateway_attested:'+task.agent_id);
  },
  async confirmReady(){
   events.push('independent_current_test');
   const last=verified.filter(p=>p.agent_id==='test').at(-1);
   if(!last||last.tested!==head)throw Error('no independent current Test');
   return {status:'owner_verified_tested_head_not_pr_authorized',tested_commit_sha:head,
    task_id:last.task_id,runtime_task_id:'runtime-'+last.task_id};
  },
  async retire(){retired=true;events.push('retire');}
 };
 return {hooks,verified,events,move:()=>{head='f'.repeat(40);},get retired(){return retired;}};
}
for(const roles of [['frontend','backend','test'],['backend','test']]){
 test('model selects work order '+roles.join(' -> '),async()=>{
  const f=fixture(),model=new Decisions([...roles.map((r,i)=>candidate(r,i)),{action:'ready_for_pr',reason:'Validation is complete'}]);
  const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks});
  assert.equal(result.status,'owner_adaptive_work_ready_for_pr');assert.equal(result.pr_created,false);
  assert.equal(result.executed_tasks,roles.length);assert.equal(f.retired,false);
  assert.deepEqual(f.events.filter(x=>x.startsWith('dispatch:')),roles.map(r=>'dispatch:'+r));
  assert.equal(model.calls,roles.length+1);
  for(let i=0;i<roles.length;i++)assert.ok(f.events.indexOf('gateway_attested:'+roles[i])<f.events.lastIndexOf('decision'));
  assert.equal(JSON.stringify(model.requests).includes('private-child-token'),false);
 });
}
for(const mode of ['premature','stale-test','a2a-only','provider-failed','scope-escalation','branch-child','head-race','budget','aborted','extra-fields']){
 test('adaptive loop fails closed '+mode,async()=>{
  const f=fixture({a2aOnly:mode==='a2a-only',failTask:mode==='provider-failed'}),abort=new AbortController();
  let sequence=[candidate('backend',0),{action:'ready_for_pr',reason:'Request PR'}];
  if(mode==='premature')sequence=[{action:'ready_for_pr',reason:'Premature'}];
  if(mode==='stale-test')sequence=[candidate('test',0),candidate('backend',1),{action:'ready_for_pr',reason:'Old test'}];
  if(mode==='scope-escalation')sequence=[candidate('backend',0,[{operation:'update_file',resource:repo+'/branches/main/files/secrets.ts'}])];
  if(mode==='branch-child')sequence=[candidate('backend',0,[{operation:'create_branch',resource:repo}])];
  if(mode==='extra-fields')sequence=[{...candidate('backend',0),root_credential_id:'untrusted-root'}];
  const model=new Decisions(sequence,()=>{if(mode==='head-race')f.move();if(mode==='aborted')abort.abort();});
  await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks,
   maxSteps:mode==='budget'?1:8,signal:abort.signal}));
  assert.equal(f.retired,true);assert.equal(f.events.at(-1),'retire');
  if(['premature','scope-escalation','branch-child','head-race','aborted','extra-fields'].includes(mode))
   assert.equal(f.verified.length,0);
  if(mode==='a2a-only')assert.equal(model.calls,1,'unattested A2A output cannot unlock another model turn');
 });
}
test('one adaptive owner can modify three different files via distinct signed Child Tasks and retest latest HEAD',async()=>{
 const f=fixture();
 const backendSecondary={operation:'update_file',
  resource:repo+'/branches/feature%2Fsample-change/files/apps/backend-handler.ts'};
 const original=f.hooks.readContext;
 f.hooks.readContext=async()=>{
  const ctx=await original();
  ctx.rootPermissions.push(backendSecondary);
  return ctx;
 };
 const actions=[
  candidate('backend',0),
  candidate('backend',1,[backendSecondary]),
  candidate('frontend',2),
  candidate('test',3),
  {action:'ready_for_pr',reason:'All three exact-file Tasks and final Test independently completed'}
 ];
 const model=new Decisions(actions);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({
  model,hooks:f.hooks,maxSteps:5
 });
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.executed_tasks,4);
 assert.equal(result.source_test_task_id,'task-3');
 assert.equal(result.pr_created,false,
  'signed Test proof is not a model-authorized PR');
 assert.deepEqual(f.verified.map(t=>t.task_id),
  ['task-0','task-1','task-2','task-3']);
 assert.deepEqual(f.verified.slice(0,3).map(t=>t.permissions[0].resource),
  [grant('backend').resource,backendSecondary.resource,
   grant('frontend').resource]);
 assert.deepEqual(f.verified.map(t=>t.permissions.length),[1,1,1,1],
  'each Child holds only its own signed single native effect');
 assert.equal(new Set(f.verified.slice(0,3)
  .map(t=>t.permissions[0].resource)).size,3);
 assert.equal(f.retired,false);
 assert.equal(model.calls,5);
 assert.deepEqual(f.events.filter(e=>e.startsWith('dispatch:')),
  ['dispatch:backend','dispatch:backend','dispatch:frontend','dispatch:test']);
});

for(const mode of ['two-writes','read-foreign-then-write',
 'write-then-read-foreign','read-and-run-tests']){
 test('adaptive model cannot mix unrelated native effects: '+mode,async()=>{
  const f=fixture(),base=grant('backend');
  const foreign={operation:'update_file',
   resource:repo+'/branches/feature%2Fsample-change/files/apps/backend-other.ts'};
  const readSame={operation:'read_file',resource:base.resource};
  const readForeign={operation:'read_file',resource:foreign.resource};
  // CREATE has its own authorized, single-effect test below.
  const cases={
   'two-writes':[base,foreign],
   'read-foreign-then-write':[readForeign,base],
   'write-then-read-foreign':[base,readForeign],
   'read-and-run-tests':[readSame,grant('test')]
  };
  const original=f.hooks.readContext;
  f.hooks.readContext=async()=>{
   const ctx=await original();
   ctx.rootPermissions.push(foreign,readSame,readForeign);
   ctx.agents.backend.capabilities.push('read_file','run_tests');
   return ctx;
  };
  const model=new Decisions([candidate('backend',0,cases[mode])]);
  await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({
   model,hooks:f.hooks,maxSteps:2
  }),/Task choice denied/u);
  assert.equal(f.verified.length,0,
   'no mixed-effect proposal may reach a real Child/Task');
  assert.equal(f.retired,true);
  assert.equal(model.calls,1);
 });
}

test('model can stop blocked without fabricating completion',async()=>{
 const f=fixture(),model=new Decisions([{action:'blocked',reason:'Required authority is unavailable'}]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks});
 assert.equal(result.status,'owner_adaptive_work_blocked');assert.equal(result.executed_tasks,0);
 assert.equal(f.retired,true);assert.equal(result.pr_created,false);
});

/** The simulated owner is the ONLY party allowed to convert the
 * original controlled Runner FAIL into an authenticated observation. The
 * scripted LLM cannot provide a digest, change the root or complete the FAIL. */
function verifiedFailureFixture({forgery,failRole='test',throwTest=false,failCount=1,failAfter=0,failingTestFiles,testFailures,maxVerifiedFailures=2}={}){
 const done=[],events=[],history=[];let epoch=1,head='a'.repeat(40),failure,retired=false,failedAttempts=0;
 const permission=grant;
 const hooks={
  async readContext(){if(retired)throw Error('retired');
   return {
    requirement:'Implement User Export',branch,maxVerifiedFailures,
    rootPermissions:[...['backend','frontend','test'].map(permission),diagnosticRead()],
    agents:Object.fromEntries(['backend','frontend','test'].map(agent_id=>[
     agent_id,{capabilities:[permission(agent_id).operation,
      ...(agent_id==='backend'?['read_file']:[])]}])),
    previousTasks:done.map(p=>({task_id:p.task_id,agent_id:p.agent_id})),
    nextEpoch:epoch,
    executionProgress:{current_head_sha:head,completed_work:done.map(p=>({
     task_id:p.task_id,agent_id:p.agent_id,
     operation:p.permissions.find(g=>['update_file','create_file','run_tests'].includes(g.operation))?.operation??'read_file',
     instruction:p.instruction}))},
    ...(failure?{verifiedFailure:{failed_phase:failure.failed_phase,
     source_evidence_sha256:failure.source_evidence_sha256,
     ...(failure.failing_test_files?{failing_test_files:failure.failing_test_files}:{}),
     ...(failure.test_failures?{test_failures:failure.test_failures}:{})},
     verifiedFailureHistory:history.map(f=>({
      failed_task_id:f.failed_task_id,failed_phase:f.failed_phase,
      source_evidence_sha256:f.source_evidence_sha256,
      tested_commit_sha:f.tested_commit_sha
     }))}:{})
   };
  },
  async beforeDecision(){events.push('decision');},
  async executeTask(task){
   events.push('dispatch:'+task.task_id);epoch++;
   const runsTests=task.permissions.some(g=>g.operation==='run_tests');
   if(task.agent_id===failRole&&(failRole!=='test'||runsTests)&&
      done.length>=failAfter&&failedAttempts<failCount){
    failedAttempts++;
    events.push('original-runner-fail');
    if(task.agent_id!=='test'||throwTest)
     throw Error('A2A Test FAILED: untrusted error is NOT proof');
    return {status:'owner_verified_native_test_failure_preflight_only'};
   }
   if(task.permissions.some(g=>['update_file','create_file'].includes(g.operation)))
    head='b'.repeat(40);
   done.push({...task,tested:runsTests?head:undefined});
   events.push('gateway_attested:'+task.task_id);
  },
  async observeVerifiedTestFailure({task,context}){
   events.push('original-owner-observe-runner-fail');
   if(failedAttempts>maxVerifiedFailures)
    throw Error('trusted owner recovery attempt budget exhausted');
   const original={status:'owner_verified_native_test_failure_preflight_only',
    failed_task_id:task.task_id,
    failed_runtime_task_id:'dispatch_'+'F'.repeat(22),
    gateway_task_completed:false,recovery_authorized:false,
    tested_commit_sha:context.executionProgress.current_head_sha,
    failed_phase:failingTestFiles?'frontend_tests':'typecheck',
    ...(failingTestFiles?{failing_test_files:failingTestFiles}:{}),
    ...(testFailures?{test_failures:testFailures}:{}),
    source_evidence_sha256:String.fromCharCode(98+failedAttempts).repeat(64)};
   if(forgery==='wrong-status')return {...original,status:'a2a_claimed_test_fail'};
   if(forgery==='wrong-head')return {...original,tested_commit_sha:'f'.repeat(40)};
   if(forgery==='wrong-digest')return {...original,source_evidence_sha256:'not-a-digest'};
   failure=original;
   history.push(original);
   return original;
  },
  async confirmReady(){events.push('independent_latest_runner_pass');
   const test=done.filter(p=>p.tested!==undefined).at(-1);
   if(!test||test.tested!==head)throw Error('no verified current Test');
   return {status:'owner_verified_tested_head_not_pr_authorized',
    task_id:test.task_id,runtime_task_id:'dispatch_'+'P'.repeat(22),
    tested_commit_sha:test.tested};
  },
  async retire(){retired=true;events.push('retire');}
 };
 return {hooks,done,events,get retired(){return retired;}};
}
test('independently verified Test FAIL is observable, not a completed dependency',async()=>{
 const f=verifiedFailureFixture();
 const backend=candidate('backend',1);
 backend.task.depends_on=[];
 const model=new Decisions([candidate('test',0),backend,candidate('test',2),
  {action:'ready_for_pr',reason:'The replacement Test PASS is independently attested'}]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks});
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.executed_tasks,2,'original FAIL cannot count as completion');
 assert.equal(result.source_test_task_id,'task-2');
 assert.equal(result.pr_created,false);
 assert.equal(f.retired,false);
 assert.equal(f.events.filter(x=>x==='original-owner-observe-runner-fail').length,1);
 assert.equal(f.done.length,2);
 assert.equal(f.done.some(x=>x.task_id==='task-0'),false);
 assert.deepEqual(f.done.map(x=>x.task_id),['task-1','task-2']);
 const prompts=JSON.stringify(model.requests);
 assert.match(prompts,/independent_runner_failure/u);
 assert.match(prompts,/typecheck/u);
 assert.equal(prompts.includes('A2A Test FAILED: untrusted error'),false);
 assert.ok(f.events.indexOf('original-owner-observe-runner-fail')<
  f.events.indexOf('dispatch:task-1'));
});
for(const forgery of ['wrong-status','wrong-head','wrong-digest']){
 test('forged Test FAIL cannot unlock model continuation: '+forgery,async()=>{
  const f=verifiedFailureFixture({forgery});
  const model=new Decisions([candidate('test',0),candidate('backend',1)]);
  await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks}),
   /not independently verified/u);
  assert.equal(model.calls,1);
  assert.equal(f.retired,true);
  assert.equal(f.done.length,0);
 });
}
test('Backend tool failure cannot masquerade as recoverable Test FAIL',async()=>{
 const f=verifiedFailureFixture({failRole:'backend'});
 const model=new Decisions([candidate('backend',0),candidate('test',1)]);
 await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks}),
  /untrusted error is NOT proof/u);
 assert.equal(model.calls,1);
 assert.equal(f.retired,true);
 assert.equal(f.events.includes('original-owner-observe-runner-fail'),false);
});
test('untrusted thrown Test A2A failure cannot invoke recovery observer',async()=>{
 const f=verifiedFailureFixture({throwTest:true});
 const model=new Decisions([candidate('test',0),candidate('backend',1)]);
 await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks}),
  /untrusted error is NOT proof/u);
 assert.equal(model.calls,1);
 assert.equal(f.retired,true);
 assert.equal(f.events.includes('original-owner-observe-runner-fail'),false);
});
test('verified Runner FAIL admits bounded read-only diagnosis before repair',async()=>{
 const f=verifiedFailureFixture();
 const inspect=candidate('backend',1,[diagnosticRead()]);
 inspect.task.depends_on=[];
 const edit=candidate('backend',2);
 edit.task.depends_on=['task-1'];
 const retest=candidate('test',3);
 retest.task.depends_on=['task-2'];
 const model=new Decisions([candidate('test',0),inspect,edit,retest,
  {action:'ready_for_pr',reason:'Latest independently verified Runner PASS'}]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks,maxSteps:5});
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.executed_tasks,3);
 assert.equal(result.source_test_task_id,'task-3');
 assert.deepEqual(f.done.map(x=>x.task_id),['task-1','task-2','task-3']);
 assert.equal(f.retired,false);
 assert.equal(f.events.filter(x=>x==='original-owner-observe-runner-fail').length,1);
 const afterRead=JSON.stringify(model.requests[2]);
 assert.match(afterRead,/read_file/u);
 assert.match(afterRead,/task-1/u);
 assert.match(afterRead,/independently_gateway_completed_tasks/u);
 assert.equal(JSON.stringify(model.requests).includes('A2A Test FAILED'),false);
});
test('strict native repair refuses repair UPDATE with no independently completed diagnostic read',async()=>{
 const f=verifiedFailureFixture();
 let called=0;
 f.hooks.verifyRepairDiagnostic=async()=>{called++;throw Error('original signed diagnostic read missing');};
 const repair=candidate('backend',1);repair.task.depends_on=[];
 const model=new Decisions([candidate('test',0),repair]);
 await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({
  model,hooks:f.hooks,requireVerifiedRepairDiagnostic:true,maxSteps:4
 }),/original signed diagnostic read missing/u);
 assert.equal(called,1);
 assert.equal(f.events.includes('dispatch:task-1'),false,
  'an UPDATE cannot cause provider effects before signed diagnostic evidence');
 assert.equal(f.retired,true,'ambiguous diagnostic source must retire the original root');
});
test('strict native repair accepts separate signed current-HEAD read before Backend correction',async()=>{
 const f=verifiedFailureFixture();
 const inspect=candidate('backend',1,[diagnosticRead()]);inspect.task.depends_on=[];
 const repair=candidate('backend',2);repair.task.depends_on=['task-1'];
 const retest=candidate('test',3);retest.task.depends_on=['task-2'];
 const resource=grant('backend').resource;
 let calls=0;
 f.hooks.verifyRepairDiagnostic=async({task,context})=>{
  calls++;
  const read=f.done.find(p=>p.task_id==='task-1');
  return selectTrustedRepairDiagnosticRead({
   repairTask:task,failedEpoch:1,
   currentHead:context.executionProgress.current_head_sha,
   readRecords:read?[{
    task_id:read.task_id,agent_id:read.agent_id,epoch:2,
    revision:context.executionProgress.current_head_sha,resource,
    signed_permissions:read.permissions,gateway_task_completed:true,
    evidence_sha256:'c'.repeat(64),gateway_evidence_sha256:'c'.repeat(64)
   }]:[]
  });
 };
 const model=new Decisions([candidate('test',0),inspect,repair,retest,
  {action:'ready_for_pr',reason:'Authenticated retest independently accepted'}]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({
  model,hooks:f.hooks,maxSteps:5,requireVerifiedRepairDiagnostic:true
 });
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.source_test_task_id,'task-3');
 assert.deepEqual(f.done.map(p=>p.task_id),['task-1','task-2','task-3']);
 assert.equal(calls,1);
 assert.equal(f.retired,false);
 assert.ok(f.events.indexOf('dispatch:task-1')<f.events.indexOf('dispatch:task-2'));
});
test('strict post-FAIL policy cannot be bypassed through CREATE',async()=>{
 const f=verifiedFailureFixture();
 let called=0;
 f.hooks.verifyRepairDiagnostic=async()=>{called++;throw Error('not applicable');};
 const fresh=candidate('backend',1,[{operation:'create_file',
  resource:repo+'/branches/feature%2Fsample-change/files/apps/new-handler.ts'}]);
 fresh.task.depends_on=[];
 const original=f.hooks.readContext;
 f.hooks.readContext=async()=>{const x=await original();
  x.rootPermissions.push(...fresh.task.permissions);
  x.agents.backend.capabilities.push('create_file');
  return x;
 };
 const model=new Decisions([candidate('test',0),fresh]);
 await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({
  model,hooks:f.hooks,requireVerifiedRepairDiagnostic:true
 }),/strict post-FAIL CREATE needs a separate authenticated investigation policy/u);
 assert.equal(called,0);
 assert.equal(f.events.includes('dispatch:task-1'),false);
 assert.equal(f.retired,true);
});
test('missing owner verifier is rejected before first model or Child',async()=>{
 const f=verifiedFailureFixture();
 const model=new Decisions([candidate('test',0)]);
 await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({
  model,hooks:f.hooks,requireVerifiedRepairDiagnostic:true
 }),/invalid original owner loop configuration/u);
 assert.equal(model.calls,0);
 assert.equal(f.events.length,0);
});
test('strict diagnostic policy does not invent a read requirement before the first failure',async()=>{
 const f=verifiedFailureFixture({failCount:0});
 let called=0;
 f.hooks.verifyRepairDiagnostic=async()=>{called++;throw Error('not expected for D0');};
 const model=new Decisions([candidate('backend',0),candidate('test',1),
  {action:'ready_for_pr',reason:'Independently verified initial Test'}]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({
  model,hooks:f.hooks,requireVerifiedRepairDiagnostic:true
 });
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(called,0);
 assert.equal(f.retired,false);
});

test('independently attested source excerpt reaches next ADK repair decision only at current HEAD',async()=>{
 const f=verifiedFailureFixture();
 const read=f.hooks.readContext;
 const excerpt='export const accountPending = true; // untrusted source DATA';
 f.hooks.readContext=async()=>{
  const state=await read();
  if(state.executionProgress.current_head_sha==='a'.repeat(40)&&
     state.previousTasks.some(row=>row.task_id==='task-1'))
   state.executionProgress.source_observations=[{
    task_id:'task-1',agent_id:'backend',path:'apps/backend.ts',
    revision:state.executionProgress.current_head_sha,
    source_sha256:'d'.repeat(64),source_bytes:excerpt.length,
    excerpt,excerpt_truncated:false,evidence_sha256:'e'.repeat(64)
   }];
  return state;
 };
 const inspect=candidate('backend',1,[diagnosticRead()]);inspect.task.depends_on=[];
 const repair=candidate('backend',2);repair.task.depends_on=['task-1'];
 const retest=candidate('test',3);retest.task.depends_on=['task-2'];
 const model=new Decisions([candidate('test',0),inspect,repair,retest,
  {action:'ready_for_pr',reason:'Latest independently verified Test PASS'}]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks,maxSteps:5});
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.executed_tasks,3);
 assert.equal(result.source_test_task_id,'task-3');
 assert.equal(f.retired,false);
 const modelRepairInput=JSON.stringify(model.requests[2]);
 assert.match(modelRepairInput,/source_observations/u);
 assert.ok(modelRepairInput.includes(excerpt),'repair can use owner-attested read result');
 assert.ok(!JSON.stringify(model.requests[3]).includes(excerpt),
  'stale diagnostic bytes cannot follow a mutation to a different HEAD');
});
for(const kind of ['foreign-task','wrong-head','bad-digest','over-budget']){
 test('malformed source observation cannot reach ADK: '+kind,async()=>{
  const f=verifiedFailureFixture();
  const orig=f.hooks.readContext;
  f.hooks.readContext=async()=>{
   const state=await orig();
   if(state.previousTasks.some(p=>p.task_id==='task-1')){
    const item={
     task_id:kind==='foreign-task'?'foreign':'task-1',
     agent_id:'backend',path:'apps/backend.ts',
     revision:kind==='wrong-head'?'f'.repeat(40):state.executionProgress.current_head_sha,
     source_sha256:kind==='bad-digest'?'nonsense':'a'.repeat(64),
     source_bytes:50,excerpt:kind==='over-budget'?'x'.repeat(4097):'bounded diagnostic',
     excerpt_truncated:false,evidence_sha256:'b'.repeat(64)
    };
    state.executionProgress.source_observations=[item];
   }
   return state;
  };
  const inspect=candidate('backend',1,[diagnosticRead()]);inspect.task.depends_on=[];
  const repair=candidate('backend',2);repair.task.depends_on=['task-1'];
  const model=new Decisions([candidate('test',0),inspect,repair]);
  await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({
   model,hooks:f.hooks,maxSteps:3
  }),/Task choice denied|not bound to a signed read/u);
  assert.equal(model.calls,2);
  assert.deepEqual(f.done.map(x=>x.task_id),['task-1']);
  assert.equal(f.retired,true);
 });
}
test('read-only investigation before any failure informs the next model turn',async()=>{
 const f=verifiedFailureFixture({failCount:0});
 const orig=f.hooks.readContext;
 const excerpt='export function suspendAccount() { return false; }';
 f.hooks.readContext=async()=>{
  const state=await orig();
  if(state.executionProgress.current_head_sha==='a'.repeat(40)&&
     state.previousTasks.some(p=>p.task_id==='task-0'))
   state.executionProgress.source_observations=[{
    task_id:'task-0',agent_id:'backend',path:'apps/backend.ts',
    revision:state.executionProgress.current_head_sha,
    source_sha256:'d'.repeat(64),source_bytes:excerpt.length,
    excerpt,excerpt_truncated:false,evidence_sha256:'e'.repeat(64)
   }];
  return state;
 };
 const inspect=candidate('backend',0,[diagnosticRead()]);
 const edit=candidate('backend',1);
 const verify=candidate('test',2);
 const model=new Decisions([inspect,edit,verify,
  {action:'ready_for_pr',reason:'Independent Test is current'}]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks,maxSteps:4});
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.executed_tasks,3);
 assert.deepEqual(f.done.map(p=>p.task_id),['task-0','task-1','task-2']);
 assert.equal(f.retired,false);
 assert.equal(f.events.some(e=>e==='original-owner-observe-runner-fail'),false);
 const next=JSON.stringify(model.requests[1]);
 assert.match(next,/source_observations/u);
 assert.ok(next.includes(excerpt),'model sees private independently attested read DATA');
 assert.ok(!JSON.stringify(model.requests[2]).includes(excerpt),
  'new HEAD invalidates prior source observation');
 // Context DATA only: the system instruction names the field to explain it.
 assert.ok(!JSON.stringify(model.requests.map(r=>r.contents)).includes('independently_verified_test_failures'),
  'no failure can be fabricated to authorize an investigation');
});
test('pre-failure read outside signed Engineer root is denied',async()=>{
 const f=fixture();
 const read=f.hooks.readContext;
 f.hooks.readContext=async()=>{
  const ctx=await read();
  ctx.agents.backend.capabilities.push('read_file');
  // No read_file in the signed root: advertised capability cannot grant it.
  return ctx;
 };
 const model=new Decisions([candidate('backend',0,[diagnosticRead()])]);
 await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks}),
  /Task choice denied/u);
 assert.equal(model.calls,1);
 assert.equal(f.verified.length,0);
 assert.equal(f.retired,true);
});
test('Test agent reads its signed project test source before any failure, then only a real Test run proves PR readiness',async()=>{
 const f=verifiedFailureFixture({failCount:0});
 const testPath='tests/backend/account.test.ts';
 const resource=repo+'/branches/feature%2Fsample-change/files/'+testPath;
 const readGrant={operation:'read_file',resource};
 const original=f.hooks.readContext;
 const excerpt='test("user export", () => { assert.equal(1, 2); });';
 f.hooks.readContext=async()=>{
  const ctx=await original();
  ctx.rootPermissions.push(readGrant);
  ctx.agents.test.capabilities.push('read_file');
  if(ctx.previousTasks.some(p=>p.task_id==='task-0')){
   ctx.executionProgress.source_observations=[{
    task_id:'task-0',agent_id:'test',path:testPath,
    revision:ctx.executionProgress.current_head_sha,
    source_sha256:'f'.repeat(64),
    source_bytes:excerpt.length,excerpt,excerpt_truncated:false,
    evidence_sha256:'e'.repeat(64)
   }];
  }
  return ctx;
 };
 const inspect=candidate('test',0,[readGrant]);
 const testRun=candidate('test',1);
 const model=new Decisions([inspect,testRun,
  {action:'ready_for_pr',reason:'Current independent project Test passed'}]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({
  model,hooks:f.hooks,maxSteps:3
 });
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.executed_tasks,2);
 assert.equal(result.source_test_task_id,'task-1',
  'a Test read is not an independently completed run_tests');
 assert.deepEqual(f.done.map(row=>row.permissions.map(p=>p.operation)),
  [['read_file'],['run_tests']]);
 assert.equal(f.retired,false);
 const next=JSON.stringify(model.requests[1]);
 assert.match(next,/source_observations/u);
 assert.match(next,/user export/u,
  'the independently observed project test body reaches the next ADK decision');
 // JSON encodes quote marks in the LLM request twice; do not compare
 // the raw unescaped TypeScript source to the serialized request bytes.
 assert.equal(f.events.includes('original-owner-observe-runner-fail'),false);
});

for(const mode of ['missing-signed-root','missing-test-capability','directory-scope']){
 test('Test read cannot bypass '+mode,async()=>{
  const f=verifiedFailureFixture({failCount:0});
  // The Test agent reads ONE exact signed file, never a whole directory.
  const readGrant={operation:'read_file',resource:repo+'/branches/feature%2Fsample-change/'+
   (mode==='directory-scope'?'directories/apps':'files/tests/backend/account.test.ts')};
  const original=f.hooks.readContext;
  f.hooks.readContext=async()=>{
   const ctx=await original();
   if(mode!=='missing-signed-root')ctx.rootPermissions.push(readGrant);
   if(mode!=='missing-test-capability')ctx.agents.test.capabilities.push('read_file');
   return ctx;
  };
  const model=new Decisions([candidate('test',0,[readGrant])]);
  await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks}),
   /Task choice denied/u);
  assert.equal(f.done.length,0,'no unsigned read Task can be marked complete');
  assert.equal(f.retired,true);
 });
}

test('forged Test source observation cannot reach a later ADK decision',async()=>{
 const f=verifiedFailureFixture({failCount:0});
 const target='tests/backend/account.test.ts';
 const readGrant={operation:'read_file',
  resource:repo+'/branches/feature%2Fsample-change/files/'+target};
 const original=f.hooks.readContext;
 f.hooks.readContext=async()=>{
  const ctx=await original();
  ctx.rootPermissions.push(readGrant);
  ctx.agents.test.capabilities.push('read_file');
  if(ctx.previousTasks.length){
   // The first actual Child read is completed, but this untrusted
   // observation tries to replace the independently authenticated
   // application test source with a different path.
   ctx.executionProgress.source_observations=[{
    task_id:'task-0',agent_id:'test',path:'apps/backend.ts',
    revision:ctx.executionProgress.current_head_sha,
    source_sha256:'f'.repeat(64),source_bytes:5,
    excerpt:'false',excerpt_truncated:false,evidence_sha256:'e'.repeat(64)
   }];
  }
  return ctx;
 };
 const model=new Decisions([
  candidate('test',0,[readGrant]),
  candidate('test',1),
  {action:'ready_for_pr',reason:'untrusted proof'}
 ]);
 await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({
  model,hooks:f.hooks,maxSteps:3
 }),/not bound to a signed read of a completed Task/u);
 assert.equal(model.calls,1,'the forged source was rejected before a model retry');
 assert.deepEqual(f.done.map(p=>p.task_id),['task-0']);
 assert.equal(f.retired,true);
});

test('Test agent may read a signed application source to write tests for it',async()=>{
 const f=verifiedFailureFixture({failCount:0});
 const original=f.hooks.readContext;
 f.hooks.readContext=async()=>{
  const ctx=await original();
  ctx.agents.test.capabilities.push('read_file');
  return ctx;
 };
 const model=new Decisions([candidate('test',0,[diagnosticRead()]),candidate('test',1),
  {action:'ready_for_pr',reason:'Current independent project Test passed'}]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks,maxSteps:3});
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.deepEqual(f.done.map(row=>row.permissions.map(p=>p.operation)),
  [['read_file'],['run_tests']]);
 assert.equal(f.retired,false);
});
test('a Test-role read cannot replace signed run_tests authority',async()=>{
 const f=verifiedFailureFixture();
 const original=f.hooks.readContext;
 f.hooks.readContext=async()=>{
  const ctx=await original();
  ctx.agents.test.capabilities.push('read_file');
  return ctx;
 };
 // After a verified FAIL, reading a file is not a new Test PASS.
 const inspect=candidate('test',1,[diagnosticRead()]);
 inspect.task.depends_on=[];
 const model=new Decisions([candidate('test',0),inspect,
  {action:'ready_for_pr',reason:'the read proves nothing'}]);
 await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks,maxSteps:3}),
  /requires a new independently completed Test/u);
 assert.equal(model.calls,3);
 assert.equal(f.retired,true);
});
test('diagnostic read outside immutable Engineer root is denied',async()=>{
 const f=verifiedFailureFixture();
 const inspect=candidate('backend',1,[{
  operation:'read_file',resource:repo+'/branches/main/files/private.ts'}]);
 inspect.task.depends_on=[];
 const model=new Decisions([candidate('test',0),inspect]);
 await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks}),
  /Task choice denied/u);
 assert.equal(model.calls,2);
 assert.equal(f.done.length,0);
 assert.equal(f.retired,true);
});
test('adaptive Test FAIL twice, two different corrections, final Test PASS',async()=>{
 const f=verifiedFailureFixture({failCount:2});
 const backend=candidate('backend',1);
 backend.task.depends_on=[];
 const frontend=candidate('frontend',3);
 frontend.task.depends_on=['task-1'];
 const model=new Decisions([
  candidate('test',0),backend,candidate('test',2),frontend,
  candidate('test',4),
  {action:'ready_for_pr',reason:'Last independent Test passes on current SHA'}
 ]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks,
  maxSteps:6});
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.source_test_task_id,'task-4');
 assert.equal(result.executed_tasks,3);
 assert.equal(f.retired,false);
 assert.equal(model.calls,6);
 assert.equal(f.events.filter(x=>x==='original-owner-observe-runner-fail').length,2);
 assert.deepEqual(f.done.map(x=>x.task_id),['task-1','task-3','task-4']);
 const second=JSON.stringify(model.requests[1]);
 const fourth=JSON.stringify(model.requests[3]);
 assert.ok(second.includes('c'.repeat(64)));
 assert.ok(fourth.includes('d'.repeat(64)));
 assert.ok(fourth.includes('c'.repeat(64)),'prior failure remains visible in bounded history');
 // Context DATA only: the system instruction names the field to explain it.
 assert.ok(JSON.stringify(model.requests[3].contents).includes('independently_verified_test_failures'));
 assert.equal(JSON.stringify(model.requests).includes('A2A Test FAILED'),false);
});
test('owner permits three verified FAILs, distinct repairs and latest-head retest',async()=>{
 const f=verifiedFailureFixture({failCount:3,maxVerifiedFailures:3});
 const b1=candidate('backend',1);b1.task.depends_on=[];
 const f2=candidate('frontend',3);f2.task.depends_on=['task-1'];
 const b3=candidate('backend',5);b3.task.depends_on=['task-3'];
 const model=new Decisions([
  candidate('test',0),b1,candidate('test',2),f2,candidate('test',4),b3,
  candidate('test',6),
  {action:'ready_for_pr',reason:'Independent final Test PASS on current HEAD'}
 ]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({
  model,hooks:f.hooks,maxSteps:8
 });
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.source_test_task_id,'task-6');
 assert.equal(result.executed_tasks,4);
 assert.equal(result.pr_created,false);
 assert.equal(f.retired,false);
 assert.equal(model.calls,8);
 assert.equal(f.events.filter(e=>e==='original-owner-observe-runner-fail').length,3);
 assert.deepEqual(f.done.map(p=>p.task_id),['task-1','task-3','task-5','task-6']);
 assert.ok(JSON.stringify(model.requests[5]).includes('e'.repeat(64)));
 assert.equal(JSON.stringify(model.requests).includes('A2A Test FAILED'),false);
});
test('third Test FAIL exceeds owner recovery budget and retires root',async()=>{
 const f=verifiedFailureFixture({failCount:3});
 const backend=candidate('backend',1);
 backend.task.depends_on=[];
 const frontend=candidate('frontend',3);
 frontend.task.depends_on=['task-1'];
 const model=new Decisions([candidate('test',0),backend,
  candidate('test',2),frontend,candidate('test',4),
  {action:'ready_for_pr',reason:'Do not reach readiness'}]);
 await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({
  model,hooks:f.hooks,maxSteps:6}),/recovery attempt budget exhausted/u);
 assert.equal(f.retired,true);
 assert.equal(model.calls,5);
 assert.deepEqual(f.done.map(x=>x.task_id),['task-1','task-3']);
 assert.equal(f.events.filter(x=>x==='original-owner-observe-runner-fail').length,3);
});
for(const [field,value] of [
 ['source_evidence_sha256','not-an-authenticated-digest'],
 ['failed_task_id','other-test'],
 ['tested_commit_sha','f'.repeat(40)]
]){
 test('owner proof must match appended failure history: '+field,async()=>{
  const f=verifiedFailureFixture();
  const read=f.hooks.readContext;
  f.hooks.readContext=async()=>{
   const data=await read();
   if(data.verifiedFailureHistory)data.verifiedFailureHistory[0][field]=value;
   return data;
  };
  const model=new Decisions([candidate('test',0)]);
  await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks}),
   /FAIL history differs from the original owner proof/);
  assert.equal(model.calls,1);
  assert.equal(f.retired,true);
 });
}
test('recovery cannot reuse a failed Task ID',async()=>{
 const f=verifiedFailureFixture();
 const model=new Decisions([candidate('test',0),candidate('backend',0)]);
 await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks}),
  /Task choice denied/);
 assert.equal(f.events.filter(x=>x==='dispatch:task-0').length,1);
 assert.equal(f.retired,true);
});
test('a newer FAIL invalidates an earlier PASS on the same HEAD',async()=>{
 const f=verifiedFailureFixture({failAfter:1});
 const model=new Decisions([candidate('test',0),candidate('test',1),
  {action:'ready_for_pr',reason:'Use the earlier PASS'}]);
 await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks}),
  /verified Test FAIL requires a new independently completed Test/);
 assert.deepEqual(f.done.map(p=>p.task_id),['task-0']);
 assert.equal(f.events.includes('independent_latest_runner_pass'),false);
 assert.equal(f.retired,true);
});
// No PR readiness from an older/forged Test receipt or a HEAD
// change while the original owner awaits independent verification.
for(const mode of ['foreign-test-id','wrong-tested-head','head-moved-during-proof',
 'missing-runtime-task-id']){
 test('adaptive ready proof stays bound to latest Test and current owner: '+mode,async()=>{
  const f=fixture();
  const original=f.hooks.confirmReady;
  f.hooks.confirmReady=async()=>{
   const proof=await original();
   if(mode==='foreign-test-id')return {...proof,task_id:'foreign-test'};
   if(mode==='wrong-tested-head')return {...proof,tested_commit_sha:'f'.repeat(40)};
   if(mode==='missing-runtime-task-id')return {...proof,runtime_task_id:''};
   f.move();
   return proof;
  };
  const model=new Decisions([candidate('test',0),
   {action:'ready_for_pr',reason:'Independent current Test required'}]);
  await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({
   model,hooks:f.hooks
  }),/independent current Test proof or original owner context changed/u);
  assert.equal(f.retired,true);
  assert.equal(model.calls,2);
  assert.equal(f.verified.length,1,'valid prior Test stays in the completion ledger');
 });
}
test('retirement failure is reported as unconfirmed',async()=>{
 const f=fixture(),model=new Decisions([{action:'ready_for_pr',reason:'Premature'}]);
 f.hooks.retire=async()=>{throw Error('native unavailable');};
 await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks}),/retirement unconfirmed/);
});

test('owner can complete 15 separately verified decisions without widening any Task',async()=>{
 const f=fixture();
 const sequence=[
  ...Array.from({length:13},(_,i)=>candidate('backend',i)),
  candidate('test',13),
  {action:'ready_for_pr',reason:'The latest real Test proof is independent'}
 ];
 const model=new Decisions(sequence);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks,maxSteps:15});
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.executed_tasks,14);
 assert.equal(model.calls,15);
 assert.equal(f.verified.length,14);
 assert.equal(f.retired,false);
 assert.equal(result.pr_created,false);
});
test('owner can allocate twenty separate changes plus final Test and readiness',async()=>{
 const f=fixture();
 const tasks=[...Array.from({length:20},(_,i)=>candidate('backend',i)),
  candidate('test',20),{action:'ready_for_pr',reason:'Test PASS independently attested'}];
 const model=new Decisions(tasks);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks,maxSteps:22});
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.executed_tasks,21);
 assert.equal(model.calls,22);
 assert.equal(f.verified.length,21);
 assert.equal(f.retired,false);
});
test('original owner admits 24 signed Tasks then a separate terminal readiness decision',async()=>{
 const f=fixture();
 const sequence=[...Array.from({length:23},(_,i)=>candidate('backend',i)),
  candidate('test',23),
  {action:'ready_for_pr',reason:'Only the original owner verifies current Test HEAD'}];
 const model=new Decisions(sequence);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks,maxSteps:25});
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.executed_tasks,24);
 assert.equal(result.pr_created,false);
 assert.equal(result.source_test_task_id,'task-23');
 assert.equal(model.calls,25);
 assert.equal(f.verified.length,24);
 assert.equal(f.retired,false);
});
test('original adaptive owner rejects unbudgeted 26th decision',async()=>{
 const f=fixture();
 const model=new Decisions([candidate('backend',0)]);
 await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({
  model,hooks:f.hooks,maxSteps:26
 }),/invalid original owner loop configuration/u);
 assert.equal(model.calls,0);
 assert.equal(f.verified.length,0);
});

test('verified FAIL can select a separate signed Test repair and then retest',async()=>{
 const f=verifiedFailureFixture();
 const resource=repo+'/branches/feature%2Fsample-change/files/tests/backend/account.test.ts';
 const permissions=['read_file','update_file'].map(operation=>({resource,operation}));
 const read=f.hooks.readContext;
 f.hooks.readContext=async()=>{
  const ctx=await read();
  ctx.rootPermissions.push(...permissions);
  ctx.agents.test.capabilities.push('read_file','update_file');
  return ctx;
 };
 const repair=candidate('test',1,permissions);
 repair.task.depends_on=[];
 const model=new Decisions([candidate('test',0),repair,candidate('test',2),
  {action:'ready_for_pr',reason:'The separate retest passed'}]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks});
 assert.equal(result.source_test_task_id,'task-2');
 assert.deepEqual(f.done.map(p=>[p.task_id,p.tested!==undefined]),
  [['task-1',false],['task-2',true]]);
});


for(const authorized of [true,false]){
 test('ADK Vitest path requires an original signed read: '+authorized,async()=>{
  const path='tests/frontend/account.test.tsx';
  const f=verifiedFailureFixture({failingTestFiles:[path]});
  const read=f.hooks.readContext;
  f.hooks.readContext=async()=>{
   const ctx=await read();
   if(authorized)ctx.rootPermissions.push({
    resource:grant('test').resource+'/files/'+path,operation:'read_file'
   });
   return ctx;
  };
  const model=new Decisions([candidate('test',0),{action:'blocked',reason:'Stop after diagnosis'}]);
  const run=runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks});
  if(authorized){
   assert.equal((await run).status,'owner_adaptive_work_blocked');
   assert.match(JSON.stringify(model.requests[1]),/failing_test_files/u);
   assert.match(JSON.stringify(model.requests[1]),/account\.test\.tsx/u);
  }else{
   await assert.rejects(run,/Task choice denied/u);
   assert.equal(model.calls,1);
  }
 });
}

for(const valid of [true,false]){
 test('Orchestrator receives the failed tests with their error message: '+valid,async()=>{
  const path='tests/frontend/account.test.tsx';
  const failed={file:path,test:'account > suspends the user',
   message:"AssertionError: expected 'ACTIVE' to be 'SUSPENDED'"};
  const f=verifiedFailureFixture({failingTestFiles:[path],
   testFailures:valid?[failed]:[{...failed,file:'tests/frontend/unreported.test.tsx'}]});
  const read=f.hooks.readContext;
  f.hooks.readContext=async()=>{
   const ctx=await read();
   ctx.rootPermissions.push({resource:grant('test').resource+'/files/'+path,operation:'read_file'});
   return ctx;
  };
  const model=new Decisions([candidate('test',0),{action:'blocked',reason:'Stop after diagnosis'}]);
  const run=runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks});
  if(valid){
   assert.equal((await run).status,'owner_adaptive_work_blocked');
   const prompt=JSON.stringify(model.requests[1]);
   assert.match(prompt,/failed_tests/u);
   assert.match(prompt,/account > suspends the user/u);
   assert.match(prompt,/expected 'ACTIVE' to be 'SUSPENDED'/u);
  }else{
   // A message for a file the Runner did not report as failing is refused.
   await assert.rejects(run,/Task choice denied/u);
   assert.equal(model.calls,1);
  }
 });
}

for(const mode of ['recover','changed-head','reuse-task','depend-on-incomplete','premature-pr']){
 test('adaptive specialist no-change '+mode,async()=>{
  const f=fixture();
  const update=grant('backend'),read={...update,operation:'read_file'};
  const task=candidate('backend',0,[read,update]);
  const repair=candidate('backend',1,[read,update]);
  repair.task.depends_on=[];
  const ready={action:'ready_for_pr',reason:'Request verified PR readiness'};
  const originalRead=f.hooks.readContext,originalExecute=f.hooks.executeTask;
  let stop;
  f.hooks.readContext=async()=>{
   const context=await originalRead();
   context.rootPermissions.push(read);
   context.agents.backend.capabilities.push('read_file');
   if(stop){
    context.nextEpoch++;
    context.specialistNoChanges=[stop];
   }
   return context;
  };
  f.hooks.executeTask=async(choice,before)=>{
   if(stop)return originalExecute(choice);
   stop={task_id:choice.task_id,agent_id:choice.agent_id,edited_path:'apps/backend.ts',
    read_revision:before.executionProgress.current_head_sha,
    read_evidence_sha256:'e'.repeat(64)};
   if(mode==='changed-head')f.move();
   return {status:'owner_verified_specialist_no_change',observation:stop,
    gateway_task_completed:false,recovery_authorized:false};
  };
  if(mode==='reuse-task')repair.task.task_id='task-0';
  if(mode==='depend-on-incomplete')repair.task.depends_on=['task-0'];
  const model=new Decisions([task,mode==='premature-pr'?ready:repair,candidate('test',2),ready]);
  const result=runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks});
  if(mode==='recover'){
   assert.equal((await result).source_test_task_id,'task-2');
   assert.deepEqual(f.verified.map(p=>p.task_id),['task-1','task-2']);
   assert.match(JSON.stringify(model.requests[1]),/independently_verified_specialist_no_change/u);
  }else{
   await assert.rejects(result,mode==='changed-head'?/did not preserve/:
    mode==='premature-pr'?/new independently completed Test/:/Task choice denied/);
   assert.equal(f.retired,true);
   assert.equal(f.verified.length,0);
  }
 });
}

/** Owner decision is only a recommendation. A real CREATE still
 * requires prebound native Child, pinned absent path, Rust VP,
 * OPA, Gitea CAS, independent MAC and completion before a Test can run.
 * This fixture simulates owner hook completions; it is NOT an E2E proof.
 */
test('adaptive owner permits exactly one signed CREATE Task followed by new Test on created HEAD',async()=>{
 const f=fixture();
 const create={operation:'create_file',
  resource:repo+'/branches/feature%2Fsample-change/files/apps/backend-created.ts'};
 const original=f.hooks.readContext;
 f.hooks.readContext=async()=>{
  const ctx=await original();
  ctx.rootPermissions.push(create);
  ctx.agents.backend.capabilities.push('create_file');
  ctx.executionProgress.completed_work=ctx.executionProgress.completed_work.map((p,i)=>({
   ...p,operation:f.verified[i].permissions[0].operation
  }));
  return ctx;
 };
 const decisions=[
  candidate('backend',0,[create]),
  candidate('test',1),
  {action:'ready_for_pr',reason:'Current post-create HEAD independently tested'}
 ];
 const model=new Decisions(decisions);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({
  model,hooks:f.hooks,maxSteps:3
 });
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.executed_tasks,2);
 assert.equal(result.source_test_task_id,'task-1');
 assert.equal(result.pr_created,false);
 assert.deepEqual(f.verified.map(x=>x.permissions[0].operation),
  ['create_file','run_tests']);
 assert.deepEqual(f.events.filter(x=>x.startsWith('gateway_attested:')),
  ['gateway_attested:backend','gateway_attested:test']);
 assert.equal(f.retired,false);
});
for(const mode of [
 'no-signed-create','no-role-capability','test-cannot-create',
 'two-creates','create-plus-update','create-plus-read','create-wrong-branch'
]){
 test('adaptive model CREATE is denied before any owner effect: '+mode,async()=>{
  const f=fixture(),original=f.hooks.readContext;
  const create={operation:'create_file',
   resource:repo+'/branches/feature%2Fsample-change/files/apps/backend-created.ts'};
  const create2={operation:'create_file',
   resource:repo+'/branches/feature%2Fsample-change/files/apps/backend-created2.ts'};
  const read={operation:'read_file',resource:create.resource};
  const update={operation:'update_file',resource:create.resource};
  f.hooks.readContext=async()=>{
   const ctx=await original();
   if(mode!=='no-signed-create')
    ctx.rootPermissions.push(create,create2,read,update);
   if(mode!=='no-role-capability'){
    ctx.agents.backend.capabilities.push('create_file','read_file');
    ctx.agents.test.capabilities.push('create_file');
   }
   return ctx;
  };
  let choice=candidate('backend',0,[create]);
  if(mode==='test-cannot-create')choice=candidate('test',0,[create]);
  if(mode==='two-creates')choice=candidate('backend',0,[create,create2]);
  if(mode==='create-plus-update')choice=candidate('backend',0,[create,update]);
  if(mode==='create-plus-read')choice=candidate('backend',0,[read,create]);
  if(mode==='create-wrong-branch')choice=candidate('backend',0,[{
   operation:'create_file',
   resource:repo+'/branches/feature%2Fforeign/files/apps/backend-created.ts'
  }]);
  const model=new Decisions([choice]);
  await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({
   model,hooks:f.hooks,maxSteps:1
  }),/Task choice denied/u);
  assert.equal(f.verified.length,0);
  assert.equal(f.retired,true);
  assert.deepEqual(f.events.filter(x=>x.startsWith('dispatch:')),[]);
 });
}

test('adaptive CREATE selected after independently authenticated Test FAIL requires new Test before PR readiness',async()=>{
 const f=verifiedFailureFixture();
 const created={operation:'create_file',
  resource:repo+'/branches/feature%2Fsample-change/files/apps/backend-new-d1.ts'};
 const original=f.hooks.readContext;
 f.hooks.readContext=async()=>{
  const ctx=await original();
  ctx.rootPermissions.push(created);
  ctx.agents.backend.capabilities.push('create_file');
  return ctx;
 };
 const repair=candidate('backend',1,[created]);
 repair.task.depends_on=[]; // failed Test is NOT a completed dependency
 const retest=candidate('test',2);
 const model=new Decisions([
  candidate('test',0),
  repair,
  retest,
  {action:'ready_for_pr',reason:'New HEAD retested with independent Runner PASS'}
 ]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({
  model,hooks:f.hooks,maxSteps:4
 });
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.executed_tasks,2,'failed Test is not a completed Task');
 assert.equal(result.source_test_task_id,'task-2');
 assert.equal(result.tested_commit_sha,'b'.repeat(40));
 assert.equal(result.pr_created,false);
 assert.deepEqual(f.done.map(row=>row.task_id),['task-1','task-2']);
 assert.deepEqual(f.done.map(row=>row.permissions[0].operation),
  ['create_file','run_tests']);
 assert.equal(f.events.filter(x=>x==='original-owner-observe-runner-fail').length,1);
 assert.ok(f.events.indexOf('original-owner-observe-runner-fail')<
  f.events.indexOf('dispatch:task-1'));
 assert.ok(f.events.indexOf('gateway_attested:task-1')<
  f.events.indexOf('dispatch:task-2'));
 const prompts=JSON.stringify(model.requests);
 assert.match(prompts,/independent_runner_failure/u);
 assert.match(prompts,/create_file/u);
 assert.equal(prompts.includes('A2A Test FAILED: untrusted error'),false);
 assert.equal(f.retired,false);
});

/** owner-hook simulation, not native provider evidence. Real CREATE
 * still requires independent signed Root/Child, VP/OPA, absent file and CAS. */
test('adaptive Test CREATE uses one exact project-test source Task then retests',async()=>{
 const f=verifiedFailureFixture({failCount:0});
 const create={operation:'create_file',
  resource:repo+'/branches/feature%2Fsample-change/files/tests/backend/new-account.test.ts'};
 const original=f.hooks.readContext;
 f.hooks.readContext=async()=>{
  const ctx=await original();
  ctx.rootPermissions.push(create);
  ctx.agents.test.capabilities.push('create_file');
  return ctx;
 };
 const model=new Decisions([
  candidate('test',0,[create]),candidate('test',1),
  {action:'ready_for_pr',reason:'Exact new test source independently tested'}
 ]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({
  model,hooks:f.hooks,maxSteps:3
 });
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.executed_tasks,2);
 assert.equal(result.source_test_task_id,'task-1');
 assert.equal(result.pr_created,false);
 assert.deepEqual(f.done.map(t=>t.permissions[0].operation),['create_file','run_tests']);
 assert.deepEqual(f.events.filter(t=>t.startsWith('gateway_attested:')),
  ['gateway_attested:task-0','gateway_attested:task-1']);
 assert.equal(f.retired,false);
});

test('owner may execute a registered specialist file Task, then only verified Test readiness',async()=>{
 const f=fixture(),role='invoice',source=grant(role);
 const original=f.hooks.readContext;
 f.hooks.readContext=async()=>{
  const ctx=await original();
  ctx.rootPermissions.push(source);
  ctx.agents[role]={capabilities:['update_file']};
  return ctx;
 };
 const model=new Decisions([
  candidate(role,0),candidate('test',1),
  {action:'ready_for_pr',reason:'Independent Test completion on current source HEAD'}
 ]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({
  model,hooks:f.hooks,maxSteps:3
 });
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.executed_tasks,2);
 assert.deepEqual(f.verified.map(p=>p.agent_id),[role,'test']);
 assert.equal(result.source_test_task_id,'task-1');
 assert.equal(result.pr_created,false);
 assert.equal(f.retired,false);
});
test('dynamic specialist no-change never completes a Task or grants Test authority',async()=>{
 for(const invalid of [false,true]){
  const f=fixture(),role='invoice',update=grant(role),read={...update,operation:'read_file'};
  const original=f.hooks.readContext;
  let noChange;
  f.hooks.readContext=async()=>{
   const ctx=await original();
   ctx.rootPermissions.push(update,read);
   ctx.agents[role]={capabilities:['read_file','update_file']};
   if(noChange){ctx.nextEpoch++;ctx.specialistNoChanges=[noChange];}
   return ctx;
  };
  f.hooks.executeTask=async(task,before)=>{
   noChange={task_id:task.task_id,agent_id:role,edited_path:'apps/backend.ts',
    read_revision:before.executionProgress.current_head_sha,
    read_evidence_sha256:'f'.repeat(64)};
   return {status:'owner_verified_specialist_no_change',
    observation:noChange,gateway_task_completed:invalid,recovery_authorized:false};
  };
  const model=new Decisions([
   candidate(role,0,[read,update]),
   {action:'blocked',reason:'No additional verified Test effects'}
  ]);
  if(invalid){
   await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({
    model,hooks:f.hooks,maxSteps:2
   }),/specialist no-change is not bound/u);
   assert.equal(model.calls,1);
  }else{
   const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({
    model,hooks:f.hooks,maxSteps:2
   });
   assert.equal(result.status,'owner_adaptive_work_blocked');
   assert.equal(result.executed_tasks,0);
   assert.equal(model.calls,2);
  }
  assert.equal(f.verified.length,0);
  assert.equal(f.retired,true);
 }
});

/** An owner fixture whose first Task(s) end before any of their signed writes. */
function unfinishedFixture({times=1,tamper=x=>x,move=false}={}){
 const f=fixture(),update=grant('backend'),read={...update,operation:'read_file'};
 const file=(operation,name)=>({operation,resource:update.resource.replace(/[^/]*$/u,name)});
 const extra=file('read_file','routes.ts'),create=file('create_file','new.ts');
 const originalRead=f.hooks.readContext,originalExecute=f.hooks.executeTask,ended=[];
 f.hooks.readContext=async()=>{
  const ctx=await originalRead();
  ctx.rootPermissions.push(read,extra,create);
  ctx.agents.backend.capabilities.push('read_file','create_file');
  ctx.nextEpoch+=ended.length;if(ended.length)ctx.unfinishedTasks=structuredClone(ended);
  return ctx;
 };
 f.hooks.executeTask=async(task,before)=>{
  if(ended.length>=times||task.agent_id==='test')return originalExecute(task);
  const u=tamper({task_id:task.task_id,agent_id:task.agent_id,
   granted_reads:task.permissions.filter(p=>p.operation==='read_file').map(p=>exactFilePath(p.resource)),
   attested_reads:[exactFilePath(read.resource)],
   missing_writes:task.permissions.filter(p=>p.operation!=='read_file').map(p=>exactFilePath(p.resource)),
   read_revision:before.executionProgress.current_head_sha,read_evidence_sha256:'e'.repeat(64)});
  ended.push(u);if(move)f.move();
  return {status:'owner_verified_task_ended_before_write',observation:u,
   gateway_task_completed:false,recovery_authorized:false};
 };
 const task=(i,permissions)=>{const c=candidate('backend',i,permissions);c.task.depends_on=[];return c;};
 return {f,ended,task,first:[read,update,create],wider:[read,extra,update,create]};
}
const prReady={action:'ready_for_pr',reason:'Current independent project Test passed'};
const runUnfinished=(x,sequence)=>{
 const model=new Decisions(sequence);
 return {model,result:runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:x.f.hooks,maxSteps:8,batchWrites:true})};
};
test('unfinished Task: a new Task in the same Root, then a new Test, before the PR',async()=>{
 const x=unfinishedFixture(),retest=candidate('test',2);retest.task.depends_on=['task-1'];
 const {model,result}=runUnfinished(x,[x.task(0,x.first),x.task(1,x.wider),retest,prReady]);
 assert.equal((await result).source_test_task_id,'task-2');
 assert.deepEqual(x.f.verified.map(p=>p.task_id),['task-1','task-2'],'the unfinished Task is never completed work');
 const [before,after]=model.requests.map(r=>JSON.stringify(r));
 assert.equal(before.includes('owner_verified_unfinished_tasks'),false,'ordinary sessions keep the same prompt');
 const seen=JSON.parse(model.requests[1].contents.at(-1).parts[0].text).owner_verified_unfinished_tasks;
 assert.deepEqual(seen,x.ended);
 assert.deepEqual(seen[0].attested_reads,['apps/backend.ts']);
 for(const t of [/NOT \\"no change needed\\"/u,/was not verifiably read/u,/reason is not known/u,/Do not repeat the same Task unchanged/u])
  assert.match(after,t);
});
for(const [name,sequence,error] of [
 ['PR without a new Test',x=>[x.task(0,x.first),prReady],/unfinished Task requires a new independently completed Test/u],
 ['PR after the new write but without a new Test',x=>[x.task(0,x.first),x.task(1,x.wider),prReady],/unfinished Task requires a new independently completed Test/u],
 ['reuse of the Task ID',x=>[x.task(0,x.first),x.task(0,x.wider)],/Task choice denied/u],
 ['dependency on the unfinished Task',x=>{const c=x.task(1,x.wider);c.task.depends_on=['task-0'];return [x.task(0,x.first),c];},/Task choice denied/u],
 ['a permission outside the Root',x=>[x.task(0,x.first),x.task(1,[...x.wider,{...x.first[0],
  resource:x.first[0].resource.replace(/[^/]*$/u,'secret.ts')}])],/Task choice denied/u]
]) test('unfinished Task refuses '+name,async()=>{
 const x=unfinishedFixture();
 await assert.rejects(runUnfinished(x,sequence(x)).result,error);
 assert.equal(x.f.retired,true);
});
for(const [name,options,error] of [
 ['another Task',{tamper:u=>({...u,task_id:'task-9'})},/not bound/u],
 ['another role',{tamper:u=>({...u,agent_id:'frontend'})},/not bound/u],
 ['another revision',{tamper:u=>({...u,read_revision:'9'.repeat(40)})},/not bound/u],
 ['reads that were not granted',{tamper:u=>({...u,attested_reads:['apps/other.ts']})},/not bound/u],
 ['fewer missing writes than signed',{tamper:u=>({...u,missing_writes:u.missing_writes.slice(1)})},/not bound/u],
 ['model text',{tamper:u=>({...u,reason:'all done'})},/not bound/u],
 ['a moved HEAD',{move:true},/did not preserve the original authority/u]
]) test('unfinished Task observation with '+name+' stops the session',async()=>{
 const x=unfinishedFixture(options);
 await assert.rejects(runUnfinished(x,[x.task(0,x.first),{action:'blocked',reason:'unused'}]).result,error);
 assert.equal(x.f.retired,true);assert.equal(x.f.verified.length,0);
});
test('unfinished Task: a single-file edit cannot be presented as unfinished',async()=>{
 const x=unfinishedFixture();
 await assert.rejects(runUnfinished(x,[x.task(0,x.first.slice(0,2)),{action:'blocked',reason:'unused'}]).result,/not bound/u);
});
test('several unfinished Tasks use the ordinary decision limit; blocked closes the session',async()=>{
 const x=unfinishedFixture({times:9});
 const {model,result}=runUnfinished(x,[x.task(0,x.first),x.task(1,x.wider),{action:'blocked',reason:'A definition is in no signed file'}]);
 assert.equal((await result).status,'owner_adaptive_work_blocked');
 assert.equal(model.calls,3);assert.equal(x.f.verified.length,0);assert.equal(x.f.retired,true);
 const y=unfinishedFixture({times:9});
 await assert.rejects(runUnfinished(y,Array.from({length:8},(_,i)=>y.task(i,y.first))).result);
 assert.equal(y.f.retired,true);assert.equal(y.f.verified.length,0);
});

test('several verified "no change needed" outcomes in one session; the Orchestrator may reassign the same file',async()=>{
 const f=fixture();
 const update=grant('backend'),read={...update,operation:'read_file'};
 const original=f.hooks.readContext,originalExecute=f.hooks.executeTask;
 const noChanges=[];
 f.hooks.readContext=async()=>{
  const ctx=await original();
  ctx.rootPermissions.push(read);
  ctx.agents.backend.capabilities.push('read_file');
  ctx.nextEpoch+=noChanges.length;
  if(noChanges.length)ctx.specialistNoChanges=[...noChanges];
  return ctx;
 };
 // The first two edit Tasks end with "no change needed"; the third (same
 // file, more precise instruction from the supervising Orchestrator) writes.
 f.hooks.executeTask=async(choice,before)=>{
  if(choice.agent_id==='backend'&&noChanges.length<2){
   const stop={task_id:choice.task_id,agent_id:'backend',edited_path:'apps/backend.ts',
    read_revision:before.executionProgress.current_head_sha,read_evidence_sha256:'e'.repeat(64)};
   noChanges.push(stop);
   return {status:'owner_verified_specialist_no_change',observation:stop,
    gateway_task_completed:false,recovery_authorized:false};
  }
  return originalExecute(choice);
 };
 const edit=(i)=>{const c=candidate('backend',i,[read,update]);c.task.depends_on=[];return c;};
 const test=candidate('test',3);test.task.depends_on=['task-2'];
 const model=new Decisions([edit(0),edit(1),edit(2),test,
  {action:'ready_for_pr',reason:'Current independent project Test passed'}]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks,maxSteps:6});
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.deepEqual(f.verified.map(p=>p.task_id),['task-2','task-3']);
 const lastContext=JSON.stringify(model.requests[2]);
 assert.match(lastContext,/independently_verified_specialist_no_changes/u);
 assert.match(lastContext,/task-0/u);assert.match(lastContext,/task-1/u);
 assert.match(lastContext,/You supervise these claims/u);
});

test('Orchestrator receives JUnit-derived failed tests (file, name, location, message) unchanged',async()=>{
 // The real Vitest JUnit fixture of the Runner, moved under a profile test folder.
 const xml=readFileSync(new URL('../../../apps/test-runner-controller/test/fixtures/junit/vitest.xml',import.meta.url),'utf8')
  .replaceAll('tests/unit/','tests/frontend/');
 const path='tests/frontend/math.test.ts';
 const junit=extractJunitFailures(xml,[path]);
 assert.deepEqual(junit.files,[path]);
 const f=verifiedFailureFixture({failingTestFiles:junit.files,testFailures:junit.failures});
 const read=f.hooks.readContext;
 f.hooks.readContext=async()=>{
  const ctx=await read();
  ctx.rootPermissions.push({resource:grant('test').resource+'/files/'+path,operation:'read_file'});
  return ctx;
 };
 const model=new Decisions([candidate('test',0),{action:'blocked',reason:'Stop after diagnosis'}]);
 assert.equal((await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks})).status,'owner_adaptive_work_blocked');
 const context=JSON.stringify(model.requests[1].contents);
 assert.match(context,/failed_tests/u);
 assert.match(context,/math > adds/u);
 assert.match(context,/Location: tests\/frontend\/math\.test\.ts:3:36/u);
 assert.match(context,/expected 2 to be 3/u);
});

// Regression for a real session: the Runner passed every phase, but the
// model saw only a completed run_tests Task and declared the work blocked.
// The owner now derives an explicit PASS view; readiness is still re-proved.
class Cautious extends BaseLlm{
 calls=0;requests=[];
 constructor(sequence){super({model:'cautious-offline-adk'});this.sequence=sequence;}
 async *generateContentAsync(req){
  this.requests.push(req);this.calls++;
  const context=JSON.parse(req.contents.at(-1).parts[0].text);
  const next=this.sequence.shift();
  const pass=context.independently_verified_test_pass;
  const out=next??(pass?.tests_current_head===true
   ?{action:'ready_for_pr',reason:'Owner-verified PASS on the current HEAD'}
   :{action:'blocked',reason:'No independently verified PASS on the current HEAD'});
  yield {content:{role:'model',parts:[{text:JSON.stringify(out)}]}};
 }
 connect(){throw Error('Paid models forbidden');}
}
/** Host-equivalent PASS view: latest attested Test, its tested commit, current HEAD. */
function withPassView(f,{forge}={}){
 const original=f.hooks.readContext;
 f.hooks.readContext=async()=>{
  const ctx=await original();
  const last=f.verified.filter(p=>p.agent_id==='test').at(-1);
  if(last)ctx.verifiedTestPass={task_id:last.task_id,tested_commit_sha:last.tested,
   tests_current_head:forge==='head-flag'?true:last.tested===ctx.executionProgress.current_head_sha};
  return ctx;
 };
 return f;
}
test('verified PASS on the current HEAD lets a cautious model reach PR readiness',async()=>{
 const f=withPassView(fixture());
 const model=new Cautious([candidate('backend',0),candidate('test',1)]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks});
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 assert.equal(result.source_test_task_id,'task-1');
 assert.equal(result.pr_created,false,'readiness is not PR authority');
 assert.ok(f.events.includes('independent_current_test'),'the owner re-verifies the Test proof');
 assert.equal(f.retired,false);
 const context=JSON.parse(model.requests.at(-1).contents.at(-1).parts[0].text);
 assert.deepEqual(context.independently_verified_test_pass,
  {task_id:'task-1',tested_commit_sha:f.verified[1].tested,tests_current_head:true});
 assert.match(JSON.stringify(model.requests.at(-1)),/independently_verified_test_pass, when present, is the owner-verified result/u);
});
test('without the PASS view the same cautious model blocks (the observed defect)',async()=>{
 const f=fixture();
 const model=new Cautious([candidate('backend',0),candidate('test',1)]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks});
 assert.equal(result.status,'owner_adaptive_work_blocked');
 assert.equal(f.retired,true,'a blocked loop retires the Root');
});
test('a change after the Test makes the PASS stale: no readiness without a new Test',async()=>{
 const f=withPassView(fixture());
 const model=new Cautious([candidate('test',0),candidate('backend',1)]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks});
 assert.equal(result.status,'owner_adaptive_work_blocked');
 const context=JSON.parse(model.requests.at(-1).contents.at(-1).parts[0].text);
 assert.equal(context.independently_verified_test_pass.tests_current_head,false);
 assert.equal(f.retired,true);
});
test('a forged PASS view is refused before any model turn; a model claim never replaces the owner proof',async()=>{
 const f=withPassView(fixture(),{forge:'head-flag'});
 const model=new Cautious([candidate('test',0),candidate('backend',1)]);
 await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks}));
 assert.equal(model.calls,2,'the inconsistent PASS view is rejected when the proposer is built');
 assert.equal(f.retired,true);
 // Without any Test, ready_for_pr is still denied by the owner proof.
 const g=fixture();
 await assert.rejects(runTrustedAuthorityOnlyAdaptiveWorkLoop({hooks:g.hooks,
  model:new Decisions([{action:'ready_for_pr',reason:'claimed'}])}),/independent/u);
 assert.equal(g.retired,true);
});
test('after a verified FAIL, a later PASS is marked as superseding the recorded failures',async()=>{
 const f=verifiedFailureFixture({failCount:1});
 const read=f.hooks.readContext;
 f.hooks.readContext=async()=>{
  const ctx=await read();
  const passed=ctx.executionProgress.completed_work.filter(w=>w.operation==='run_tests').at(-1);
  if(passed)ctx.verifiedTestPass={task_id:passed.task_id,tested_commit_sha:ctx.executionProgress.current_head_sha,
   tests_current_head:true,...(ctx.verifiedFailureHistory?.length?{later_than_recorded_failures:true}:{})};
  return ctx;
 };
 const backend=candidate('backend',1);backend.task.depends_on=[];
 const model=new Cautious([candidate('test',0),backend,candidate('test',2)]);
 const result=await runTrustedAuthorityOnlyAdaptiveWorkLoop({model,hooks:f.hooks,maxSteps:6});
 assert.equal(result.status,'owner_adaptive_work_ready_for_pr');
 const context=JSON.parse(model.requests.at(-1).contents.at(-1).parts[0].text);
 assert.equal(context.independently_verified_test_pass.later_than_recorded_failures,true);
 assert.ok(context.independent_runner_failure,'the earlier failure stays visible as history');
});
