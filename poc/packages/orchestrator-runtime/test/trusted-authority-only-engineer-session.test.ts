import {issuedValidity} from "./fixtures/credential-validity.ts";
import {SAMPLE_TEST_SOURCES} from "../../plan-contracts/test/fixtures/test-sources.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import {generateKeyPairSync,createHash} from "node:crypto";
import {mkdtemp,chmod,writeFile,rm,mkdir,readdir,readFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {RUST_OPERATIONS} from "../../../apps/gateway/src/operation-catalog.ts";
import {TrustedOperationalSessionStore}
 from "../../../apps/gateway/src/trusted-operational-session-store.ts";
import {TrustedAuthorityOnlyGatewayAdmissions as TrustedAuthorityOnlyGatewayAdmissionsBase}
 from "../../../apps/gateway/src/trusted-authority-only-admissions.ts";
import {GiteaClient} from "../../../apps/gateway/src/gitea-client.ts";
import {GiteaExecutor} from "../../../apps/gateway/src/gitea-executor.ts";
import {DurableAuthorityOnlyGiteaMutationIntentJournal}
 from "../../../apps/gateway/src/trusted-authority-only-mutation-intent-journal.ts";
import {DurableAuthorityOnlyRunnerIntentJournal}
 from "../../../apps/gateway/src/trusted-authority-only-runner-intent-journal.ts";
import {TrustedAuthorityOnlyRunnerPreflight}
 from "../../../apps/gateway/src/trusted-authority-only-runner-preflight.ts";
import {TrustedAuthorityOnlyGiteaMutationPreflight}
 from "../../../apps/gateway/src/trusted-authority-only-mutation-preflight.ts";
import {AuthenticatedGiteaReadCompletionObserver}
 from "../../../apps/gateway/src/trusted-authority-only-gitea-evidence.ts";
import {TrustedGatewayGiteaReadEvidencePublisher}
 from "../../../apps/gateway/src/trusted-authority-only-gitea-publisher.ts";
import {prepareAuthorization,InMemoryRequestStore,InMemoryAuditSink}
 from "../../../apps/gateway/src/prepare.ts";
import {executeAuthorization} from "../../../apps/gateway/src/execute.ts";
import {DurableAuditSink} from "../../../apps/gateway/src/durable-audit-sink.ts";
import {MockExecutor} from "../../../apps/gateway/test/fixtures/mock-executor.ts";
import {VerificationRejectedError} from "../../../apps/gateway/src/errors.ts";
import {signAuthorityOnlyGrant,verifyAuthorityOnlyGrant,
 selectAuthorityOnlyGrant} from "../../../packages/plan-contracts/src/authority-only-approval.mjs";
import {SignedAuthorityOnlyFileStore} from "../src/signed-authority-only-store.ts";
import {DurableAuthorityOnlyActivationJournal}
 from "../src/authority-only-activation-journal.ts";
import {TrustedAuthorityOnlyEngineerSession}
 from "../src/trusted-authority-only-engineer-session.ts";
import {DurableAuthorityTaskJournal}
 from "../src/trusted-authority-task-journal.ts";
import {DurableAuthorityOnlyChildJournal}
 from "../src/trusted-authority-only-child-journal.ts";
import {DurableAuthorityOnlyTaskFenceJournal}
 from "../src/trusted-authority-only-task-fence-journal.ts";
import {DurableAuthorityOnlySequentialEffectJournal}
 from "../src/trusted-authority-only-sequential-effect-journal.ts";
import {TrustedAuthorityOnlyCompletionObserver}
 from "../src/trusted-authority-only-completion-observer.ts";
import {TrustedAuthorityOnlyChildIssuer}
 from "../src/trusted-authority-only-child-issuer.ts";
import type {ExactTrustedChildIssuance,TrustedChildCryptographyPort}
 from "../src/trusted-child-crypto-port.ts";
import {TrustedAuthorityOnlyExecutionCoordinator,
 type AuthorityOnlyTaskProposal}
 from "../src/trusted-authority-only-execution-coordinator.ts";
import type {EngineerCredentialPort,TrustedPlanningSnapshot,RootParameters}
 from "../src/trusted-engineer-authority.ts";
import type {DelegatedPermission} from "../src/delegated-permission.ts";
import type {IssuedDelegationCredential} from "../src/trusted-credential-contracts.ts";

const now="2026-11-05T07:10:00Z",nowMs=Date.parse(now);
const repo={authority:"gitea.local",owner:"thesis",repository:"sample-app"};
const sessionId="authority-session-s1";
const requirement="Implement requested user export with signed limits";
const hash="a".repeat(40);
const root="gitea://gitea.local/thesis/sample-app";
const branch="feature/sample-change";
const file=root+"/branches/feature%2Fsample-change/files/apps/backend/user.ts";
const did="did:example:engineer",keyId="trusted-engineer-1";
const pairs=[
 {resource:root,operation:"create_branch"},
 {resource:file,operation:"read_file"},
 {resource:file,operation:"update_file"}
];
const keys=generateKeyPairSync("ed25519");
const privateKeyPem=keys.privateKey.export({format:"pem",type:"pkcs8"});
const trustedKeys={[keyId]:{engineer_did:did,
 public_key_pem:keys.publicKey.export({format:"pem",type:"spki"})}};
const operations=new Set<string>(RUST_OPERATIONS);
function snapshot():TrustedPlanningSnapshot{
 return {session_id:sessionId,repository:{...repo},base_revision:hash,
  directories:["","apps","apps/backend"],files:["apps/backend/user.ts"]};
}
function params(id:string,index:string,ttl=1800):RootParameters{
 return {credential_id:id,validity_seconds:ttl,
  credential_status:{
   type:"BitstringStatusListEntry",statusPurpose:"revocation",
   statusListCredential:"https://status.example/revocation",
   statusListIndex:index
  }};
}
const preliminary=params("urn:authority:preliminary","201",600);
const operational=params("urn:authority:operational","202",1800);
function signedReceipt({
 selected=pairs,objective=requirement,session=sessionId,expiry="2026-11-05T09:00:00Z"
}:{selected?:typeof pairs;objective?:string;session?:string;expiry?:string}={}){
 const draft={schema_version:"1.0.0",session_id:session,
  repository:{...repo},branch,base_revision:hash,requirement:objective,
  requested_permissions:[...pairs]};
 const grant=selectAuthorityOnlyGrant(draft,selected,{allowedOperations:operations});
 return signAuthorityOnlyGrant({authorization:grant,engineerDid:did,keyId,
  privateKeyPem,issuedAt:"2026-11-05T07:00:00Z",expiresAt:expiry,
  allowedOperations:operations});
}
class Issuer implements EngineerCredentialPort{
 readonly calls:Array<{event:string;id?:string;permissions?:readonly DelegatedPermission[]}>;
 failRevoke=false;
 failOperational=false;
 /** Test hook: replace the validUntil rendered for the operational Root. */
 operationalValidUntil?:string;
 constructor(log:Array<{event:string;id?:string;permissions?:readonly DelegatedPermission[]}>){
  this.calls=log;
 }
 async issueScopedOrchestratorRoot(input:RootParameters&{
  permissions:readonly DelegatedPermission[]
 }):Promise<IssuedDelegationCredential>{
  this.calls.push({event:"issue",id:input.credential_id,
   permissions:structuredClone(input.permissions)});
  if(this.failOperational&&input.credential_id===operational.credential_id)
   throw Error("Rust issuer refused operational root");
  const validity=issuedValidity(nowMs,input.validity_seconds);
  if(this.operationalValidUntil!==undefined&&input.credential_id===operational.credential_id)
   validity.validUntil=this.operationalValidUntil;
  return {id:input.credential_id,...validity,
   credentialSubject:{per:structuredClone(input.permissions)}} as
   unknown as IssuedDelegationCredential;
 }
 async revokeRoot(credentialId:string){
  this.calls.push({event:"revoke",id:credentialId});
  if(this.failRevoke)throw Error("Native Rust revocation unavailable");
 }
}
async function fixture(fn:(x:{
 issuer:Issuer;session:TrustedAuthorityOnlyEngineerSession;
 log:Array<{event:string;id?:string;permissions?:readonly DelegatedPermission[]}>;
 journal:DurableAuthorityOnlyActivationJournal;
 taskJournal:DurableAuthorityTaskJournal;
 gatewayTaskJournal:DurableAuthorityTaskJournal;
 gatewaySessionStore:TrustedOperationalSessionStore;
 childJournal:DurableAuthorityOnlyChildJournal;
 gatewayChildJournal:DurableAuthorityOnlyChildJournal;
 effectFenceJournal:DurableAuthorityOnlyTaskFenceJournal;
 sequentialEffectJournal:DurableAuthorityOnlySequentialEffectJournal;
 evidenceDir:string;
 approvals:SignedAuthorityOnlyFileStore;
 createSession:()=>TrustedAuthorityOnlyEngineerSession;
 save:(receipt?:object)=>Promise<void>
})=>Promise<void>,receipt=signedReceipt()){
 const directory=await mkdtemp(join(tmpdir(),"delemas-r285-"));
 const receiptDir=join(directory,"approvals"),journalDir=join(directory,"journal"),
  taskDir=join(directory,"task-journal"),
  gatewayDir=join(directory,"gateway-sessions"),
  gatewayTaskDir=join(directory,"gateway-tasks"),
  childDir=join(directory,"child-intents"),
  gatewayChildDir=join(directory,"gateway-child-intents"),
  effectFenceDir=join(directory,"gateway-effect-fences"),
  sequentialEffectDir=join(directory,"gateway-sequential-effects"),
  evidenceDir=join(directory,"gateway-read-evidence");
 await mkdir(receiptDir,{mode:0o700});await mkdir(journalDir,{mode:0o700});
 await mkdir(taskDir,{mode:0o700});
 await mkdir(gatewayDir,{mode:0o700});
 await mkdir(gatewayTaskDir,{mode:0o700});
 await mkdir(childDir,{mode:0o700});
 await mkdir(gatewayChildDir,{mode:0o700});
 await mkdir(effectFenceDir,{mode:0o700});
 await mkdir(sequentialEffectDir,{mode:0o700});
 await mkdir(evidenceDir,{mode:0o700});
 const save=async(raw:object=receipt)=>{
  await writeFile(join(receiptDir,sessionId+".json"),JSON.stringify(raw),{mode:0o600});
  await chmod(join(receiptDir,sessionId+".json"),0o600);
 };
 try{
  await save();
  const log:Array<{event:string;id?:string;permissions?:readonly DelegatedPermission[]}>= [];
  const issuer=new Issuer(log);
  const approvals=new SignedAuthorityOnlyFileStore({directory:receiptDir,
   engineerDid:did,trustedKeys,nowMs:()=>nowMs});
  const journal=new DurableAuthorityOnlyActivationJournal(journalDir);
  const taskJournal=new DurableAuthorityTaskJournal(taskDir);
  const gatewayTaskJournal=new DurableAuthorityTaskJournal(gatewayTaskDir);
  const gatewaySessionStore=new TrustedOperationalSessionStore(gatewayDir);
 const childJournal=new DurableAuthorityOnlyChildJournal(childDir);
 const gatewayChildJournal=new DurableAuthorityOnlyChildJournal(gatewayChildDir);
 const effectFenceJournal=new DurableAuthorityOnlyTaskFenceJournal(effectFenceDir);
 const sequentialEffectJournal=new DurableAuthorityOnlySequentialEffectJournal(
  sequentialEffectDir);
  const createSession=()=>new TrustedAuthorityOnlyEngineerSession({
   snapshot:snapshot(),requirement,credentials:issuer,approvals,journal,
   authenticatedEngineerDid:did,nowMs:()=>nowMs,
   planningRevisions:{
    async begin(taskId,ttlMs){
     log.push({event:"revision.begin",id:taskId});
     assert.ok(ttlMs>0);
     return {task_id:sessionId,base_revision:hash,
      expires_at:"2026-11-05T07:50:00Z"};
    },
    async end(taskId){log.push({event:"revision.end",id:taskId});}
   }
  });
  await fn({issuer,session:createSession(),log,journal,taskJournal,
   gatewayTaskJournal,gatewaySessionStore,childJournal,gatewayChildJournal,
   effectFenceJournal,sequentialEffectJournal,evidenceDir,approvals,createSession,save});
 }finally{await rm(directory,{recursive:true,force:true});}
}
test("only authority pairs are issued after confirmed Planning retirement and Rust revocation",async()=>{
 await fixture(async({session,log})=>{
  const planned=await session.startPlanning(preliminary);
  assert.equal(planned.phase,"planning");
  assert.ok(planned.permissions.every(p=>["read_repository","read_file","list_directory"]
   .includes(p.operation)));
  const issued=await session.approveAndIssueOperationalRoot(operational);
  assert.equal(issued.phase,"operational");
  assert.match(issued.authority_digest,/^[a-f0-9]{64}$/u);
  assert.deepEqual(issued.permissions,pairs);
  assert.deepEqual(log.map(x=>x.event),[
   "revision.begin","issue","revision.end","revoke","issue"
  ]);
  assert.deepEqual(log.filter(x=>x.event==="issue").map(x=>x.id),[
   preliminary.credential_id,operational.credential_id
  ]);
  assert.notEqual(planned.credential_id,issued.credential_id);
  assert.equal("plan_digest" in issued,false);
  assert.equal("approved_task_ids" in issued,false);
  await assert.rejects(session.approveAndIssueOperationalRoot(params(
   "urn:authority:reissue","203",120)),/active preliminary root missing/);
 });
});
test("journal prevents replay after process reconstruction, even after successful issuance",async()=>{
 await fixture(async({session,createSession,log})=>{
  await session.startPlanning(preliminary);
  await assert.rejects(createSession().startPlanning(preliminary),/EEXIST/u);
  await session.approveAndIssueOperationalRoot(operational);
  await assert.rejects(createSession().startPlanning(params(
   "urn:authority:other-preliminary","230",600)),/EEXIST/u);
  assert.deepEqual(log.map(x=>x.event).filter(x=>x==="issue"),["issue","issue"]);
 });
});
test("failed native preliminary revocation never issues an operational root and cannot retry",async()=>{
 await fixture(async({session,issuer,log})=>{
  await session.startPlanning(preliminary);
  issuer.failRevoke=true;
  await assert.rejects(session.approveAndIssueOperationalRoot(operational),
   /revocation or Gateway retirement unconfirmed/);
  assert.equal(session.phase,"failed_closed");
  assert.deepEqual(log.map(x=>x.event),[
   "revision.begin","issue","revision.end","revoke"
  ]);
  await assert.rejects(session.approveAndIssueOperationalRoot(operational),
   /active preliminary root missing/);
 });
});
test("modified root status, stale root or overlong authority lifetime is denied BEFORE revocation",async()=>{
 await fixture(async({session,log})=>{
  await session.startPlanning(preliminary);
  for(const invalid of [
   {...operational,credential_id:preliminary.credential_id},
   {...operational,credential_status:structuredClone(preliminary.credential_status)},
   {...operational,validity_seconds:7201},
   {...operational,valid_from:"2026-11-04T07:10:00Z"},
  ]){
   await assert.rejects(session.approveAndIssueOperationalRoot(invalid));
  }
  assert.deepEqual(log.map(x=>x.event),["revision.begin","issue"]);
  const result=await session.approveAndIssueOperationalRoot(operational);
  assert.equal(result.phase,"operational");
 });
});
test("wrong signed Engineer objective fails closed without revocation or operational issuance",async()=>{
 await fixture(async({session,log})=>{
  await session.startPlanning(preliminary);
  await assert.rejects(session.approveAndIssueOperationalRoot(operational),
   /outside trusted Engineer snapshot or requirement/);
  assert.deepEqual(log.map(x=>x.event),["revision.begin","issue"]);
 },signedReceipt({objective:"Unapproved separate requirement"}));
});
test("expiring receipt refuses a longer root and disallows a second attempt",async()=>{
 await fixture(async({session,log})=>{
  await session.startPlanning(preliminary);
  await assert.rejects(session.approveAndIssueOperationalRoot(operational),
   /outlive approved authority/);
  assert.deepEqual(log.map(x=>x.event),["revision.begin","issue"]);
 },signedReceipt({expiry:"2026-11-05T07:30:00Z"}));
});
test("forged store object cannot become Engineer authority",async()=>{
 await fixture(async({issuer,journal,log})=>{
  const fakeStore={
   async loadAuthenticatedAuthority(){
    return {...verifyAuthorityOnlyGrant(signedReceipt(),{
     trustedKeys,expectedEngineerDid:did,allowedOperations:operations,nowMs}),
     authorization:{...signedReceipt().authorization}}
   }
  };
  const s=new TrustedAuthorityOnlyEngineerSession({
   snapshot:snapshot(),requirement,credentials:issuer,
   approvals:fakeStore as never,journal,authenticatedEngineerDid:did,
   nowMs:()=>nowMs,
   planningRevisions:{
    async begin(){log.push({event:"revision.begin"});return{
     task_id:sessionId,base_revision:hash,expires_at:"2026-11-05T07:50:00Z"
    }},
    async end(){log.push({event:"revision.end"});}
   }
  });
  await s.startPlanning(preliminary);
  await assert.rejects(s.approveAndIssueOperationalRoot(operational),
   /unverified Engineer authority/);
  assert.deepEqual(log.map(x=>x.event),["revision.begin","issue"]);
 });
});

test("private Engineer cancellation confirms Gateway retirement and native revocation",async()=>{
 await fixture(async({session,log,createSession})=>{
  await session.startPlanning(preliminary);
  await session.cancelPlanning();
  assert.equal(session.phase,"revoked");
  assert.deepEqual(log.map(x=>x.event),[
   "revision.begin","issue","revision.end","revoke"
  ]);
  await assert.rejects(session.approveAndIssueOperationalRoot(operational),
   /active preliminary root missing/);
  await assert.rejects(createSession().startPlanning(preliminary),/EEXIST/u);
 });
});


// Verified signed authority, real Engineer root session and pinned cards.
// These tests only register trusted epoch candidates: no Gateway execution.
const registry={
 backend:{did:"did:example:backend",card_ref:"trusted:backend",
  capabilities:["read_file","update_file"]},
 frontend:{did:"did:example:frontend",card_ref:"trusted:frontend",
  capabilities:["read_file","update_file"]},
 test:{did:"did:example:test",card_ref:"trusted:test",
  capabilities:["read_file"]}
};
function nextTask(agent_id="backend",epoch=1,task_id="task-backend"):AuthorityOnlyTaskProposal{
 return {
  session_id:sessionId,requirement_sha256:
   (awaitRequirementHash()),
  base_revision:hash,branch,task_id,epoch,agent_id,
  depends_on:epoch===1?[]:["task-backend"],
  permissions:[{resource:file,operation:epoch===1?"read_file":"update_file"}]
 };
}
function awaitRequirementHash(){
 return createHash("sha256").update(requirement,"utf8").digest("hex");
}
test("Coordinator activation requires a genuinely issued Engineer operational root",async()=>{
 await fixture(async({session,approvals,taskJournal})=>{
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await assert.rejects(coordinator.activate(),/operational root is not active/);
  assert.equal(coordinator.phase,"failed_closed");
 });
});
test("two different signed-scope Tasks/agents are bound without a new Engineer signature",async()=>{
 await fixture(async({session,approvals,taskJournal,log})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  const activated=await coordinator.activate();
  assert.equal(activated.status,"authority_session_activated_preflight_only");
  assert.equal(activated.execution_authorized,false);
  const first=await coordinator.registerTask(nextTask());
  assert.equal(first.status,"task_registered_preflight_only");
  assert.equal(first.agent_did,"did:example:backend");
  assert.equal(first.gateway_registered,false);
  const second=await coordinator.registerTask(nextTask(
   "frontend",2,"task-frontend"));
  assert.equal(second.agent_did,"did:example:frontend");
  assert.deepEqual(second.depends_on,["task-backend"]);
  assert.equal(second.authority_digest,first.authority_digest);
  assert.equal(second.root_credential_id,first.root_credential_id);
  assert.equal(second.child_credential_issued,false);
  assert.equal(coordinator.registeredTaskCount,2);
  assert.deepEqual(log.filter(x=>x.event==="issue").map(x=>x.id),
   [preliminary.credential_id,operational.credential_id]);
  await assert.rejects(coordinator.registerTask(nextTask(
   "backend",3,"task-backend")),/invalid epoch or replayed/);
 });
});
test("Coordinator rejects escalation, foreign agent, scope or dependency and remains reusable for corrected Task",async()=>{
 await fixture(async({session,approvals,taskJournal})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  const invalid=[
   {...nextTask(),session_id:"other-session"},
   {...nextTask(),branch:"feature/other"},
   {...nextTask(),base_revision:"b".repeat(40)},
   {...nextTask(),requirement_sha256:"b".repeat(64)},
   {...nextTask(),agent_id:"unregistered"},
   {...nextTask(),depends_on:["unknown-task"]},
   {...nextTask(),epoch:2},
   {...nextTask(),permissions:[{resource:file,operation:"create_file"}]},
   {...nextTask(),permissions:[{resource:file.replace("user.ts","other.ts"),
     operation:"read_file"}]},
   {...nextTask(),permissions:[{resource:file,operation:"read_file"},
     {resource:file,operation:"read_file"}]},
   {...nextTask(),agent_id:"test",
     permissions:[{resource:file,operation:"update_file"}]},
   {...nextTask(),task_id:"bad..id"}
  ];
  for(const candidate of invalid){
   await assert.rejects(coordinator.registerTask(candidate as AuthorityOnlyTaskProposal));
   assert.equal(coordinator.registeredTaskCount,0);
   assert.equal(coordinator.phase,"active");
  }
  const admitted=await coordinator.registerTask(nextTask());
  assert.equal(admitted.agent_id,"backend");
  assert.equal(coordinator.registeredTaskCount,1);
 });
});
test("durable Task journal rejects duplicate session activation across Coordinator objects",async()=>{
 await fixture(async({session,approvals,taskJournal})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const create=()=>new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  const first=create();
  await first.activate();
  const second=create();
  await assert.rejects(second.activate(),/EEXIST/u);
  assert.equal(second.phase,"failed_closed");
  await first.registerTask(nextTask());
  assert.equal(first.registeredTaskCount,1);
  await assert.rejects(first.registerTask(nextTask()),/invalid epoch or replayed/);
 });
});
test("Coordinator cannot activate after root expiry or with fake verified Engineer receipt",async()=>{
 await fixture(async({session,approvals,taskJournal})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const expired=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,
   nowMs:()=>Date.parse("2026-11-05T07:45:00Z")
  });
  await assert.rejects(expired.activate(),/expired/);
  const fakeApprovals={
   async loadAuthenticatedAuthority(){
    const valid=await approvals.loadAuthenticatedAuthority(sessionId);
    return structuredClone(valid);
   }
  };
  const forged=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals:fakeApprovals as never,
   journal:taskJournal,trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await assert.rejects(forged.activate(),/unverified Engineer authority/);
 });
});


// Gateway authority-only admission is opt-in and PREPARE/EXECUTE
// remain unreachable from this registry until Rust VP and OPA are integrated.
test("Gateway independently verifies Engineer signature and exact dynamic Task scope",async()=>{
 await fixture(async({session,approvals,taskJournal,
  gatewayTaskJournal,gatewaySessionStore,log})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  const gateway=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,nowMs:()=>nowMs
  });
  const started=await gateway.activate(sessionId,hash);
  assert.equal(started.status,"gateway_authority_admitted_preflight_only");
  assert.equal(started.gateway_execution_authorized,false);
  await assert.rejects(gateway.bindTrustedTask("unknown","runtime-unknown","backend"),
   /Task not admitted/);
  const receipt=await coordinator.registerTask(nextTask());
  assert.equal(receipt.gateway_registered,false);
  await assert.rejects(gateway.bindTrustedTask("task-backend","runtime-a","frontend"),
   /Task differs/);
  const admitted=await gateway.bindTrustedTask("task-backend","runtime-a","backend");
  assert.equal(admitted.gateway_execution_authorized,false);
  const allowed=gateway.preflightCanonicalRequest({
   task_id:"runtime-a",agent_role:"backend",tool:"read_file",
   arguments:{branch,path:"apps/backend/user.ts"}
  });
  assert.equal(allowed.status,"gateway_permission_preflight_only");
  assert.equal(allowed.required_permission.resource,file);
  assert.equal(allowed.gateway_execution_authorized,false);
  for(const raw of [
   {task_id:"unbound",agent_role:"backend",tool:"read_file",
    arguments:{branch,path:"apps/backend/user.ts"}},
   {task_id:"runtime-a",agent_role:"frontend",tool:"read_file",
    arguments:{branch,path:"apps/backend/user.ts"}},
   {task_id:"runtime-a",agent_role:"backend",tool:"update_file",
    arguments:{branch,path:"apps/backend/user.ts",content:"not approved by Task"}},
   {task_id:"runtime-a",agent_role:"backend",tool:"read_file",
    arguments:{branch,path:"apps/backend-extra/user.ts"}},
   {task_id:"runtime-a",agent_role:"backend",tool:"read_file",
    arguments:{branch:"main",path:"apps/backend/user.ts"}},
   {task_id:"runtime-a",agent_role:"backend",tool:"read_file",
    arguments:{branch,path:"../private/.env"}}
  ])assert.throws(()=>gateway.preflightCanonicalRequest(raw as never));
  assert.throws(()=>gateway.assertExecutionReady(),/unavailable/);
  assert.deepEqual(log.filter(x=>x.event==="issue").map(x=>x.id),
   [preliminary.credential_id,operational.credential_id]);
 });
});

test("Gateway denies replay, dependencies without trusted completion and double-binding",async()=>{
 await fixture(async({session,approvals,taskJournal,
  gatewayTaskJournal,gatewaySessionStore})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  const create=()=>new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,nowMs:()=>nowMs
  });
  const gateway=create();
  await gateway.activate(sessionId,hash);
  const duplicate=create();
  await assert.rejects(duplicate.activate(sessionId,hash),
   /operational session already used or retired/);
  assert.equal(duplicate.phase,"failed_closed");
  await coordinator.registerTask(nextTask());
  await gateway.bindTrustedTask("task-backend","runtime-a","backend");
  await coordinator.registerTask(nextTask("frontend",2,"task-frontend"));
  const second=await gateway.bindTrustedTask("task-frontend","runtime-b","frontend");
  assert.equal(second.gateway_execution_authorized,false);
  assert.throws(()=>gateway.preflightCanonicalRequest({
   task_id:"runtime-b",agent_role:"frontend",tool:"update_file",
   arguments:{branch,path:"apps/backend/user.ts",content:"not yet attested"}
  }),/dependency completion not yet Gateway-attested/);
  await assert.rejects(gateway.bindTrustedTask("task-backend","runtime-c","backend"),
   /replayed or invalid/);
  assert.equal(gateway.registeredTaskCount,2);
 });
});

test("Gateway denies untrusted receipt reader, changed repo and expired root",async()=>{
 await fixture(async({session,approvals,taskJournal,
  gatewayTaskJournal,gatewaySessionStore})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  assert.throws(()=>new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,
   approvals:{...approvals} as never,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,nowMs:()=>nowMs
  }),/trusted Gateway admission dependencies missing/);
  const wrong=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:{...repo,repository:"outside"},engineerDid:did,
   coordinator,approvals,operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,nowMs:()=>nowMs
  });
  await assert.rejects(wrong.activate(sessionId,hash),
   /Coordinator root belongs to different trusted session/);
  const expired=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,
   nowMs:()=>Date.parse("2026-11-05T07:45:00Z")
  });
  await assert.rejects(expired.activate(sessionId,hash),/expired/);
  assert.equal(expired.phase,"failed_closed");
 });
});


// A staged Task can obtain a one-use Gateway challenge, execute
// VerifierPort and independent OPA, but CANNOT touch the provider until a
// native Child DC is tied to this independently issued Engineer root.
test("authority-only Prepare + verified VP + OPA allow still DENIES all provider effects",async()=>{
 await fixture(async({session,approvals,taskJournal,
  gatewayTaskJournal,gatewaySessionStore})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-backend","runtime-r288","backend");
  const store=new InMemoryRequestStore(),audit=new InMemoryAuditSink();
  const options={audience:"cloud-access-gateway",request_ttl_ms:120000,repository:repo};
  const prepared=prepareAuthorization({
   task_id:"runtime-r288",agent_role:"backend",tool:"read_file",
   arguments:{branch,path:"apps/backend/user.ts"}
  },options,{store,audit,nowMs:()=>nowMs,requestId:()=>"req-r288",
   challenge:()=>"challenge-r288",authorityOnlyAdmissions:gate});
  const record=store.get(prepared.request_id);
  assert.equal(record?.authority_only_plan_task_id,"task-backend");
  assert.equal(record?.authority_only_agent_did,"did:example:backend");
  assert.match(record?.authority_only_digest??"",/^[0-9a-f]{64}$/u);
  assert.equal(record?.approved_plan_digest,undefined);
  assert.equal(record?.consumed,false);
  let vpCalls=0,opaCalls=0;
  const verifier={
   async verify(input:{required_permission:{resource:string;operation:string}}){
    vpCalls++;
    return {presenter_id:"did:example:backend",credential_id:"child-verified-r288",
     issuer_id:"did:example:orchestrator",
     permissions:[input.required_permission],hierarchy_depth:1,
     expiration:"1800000120000000000000"};
   }
  };
  const policy={async evaluate(){opaCalls++;return{
   allow:true,policy_version:"r288-policy-allow"}}};
  const executor=new MockExecutor();
  const dependencies={store,audit,verifier:verifier as never,
   policy:policy as never,executor,repository:repo,nowMs:()=>nowMs+1,
   authorityOnlyAdmissions:gate};
  await assert.rejects(executeAuthorization({
   request_id:prepared.request_id,signed_vp:"signed-test-vp"
  },dependencies),(error:unknown)=>
   error instanceof Error&&"code" in error&&
   error.code==="authority_only_execution_not_enabled");
  assert.equal(vpCalls,1);
  assert.equal(opaCalls,1);
  assert.equal(executor.callCount,0);
  assert.equal(record?.consumed,true);
  const event=audit.events.at(-1);
  assert.equal(event?.event,"authorization_executed");
  if(event?.event==="authorization_executed"){
   assert.equal(event.decision,"deny");
   assert.equal(event.policy_decision,"allow");
   assert.equal(event.provider_result,"not_called");
   assert.equal(event.reason,"authority_only_execution_not_enabled");
  }
  await assert.rejects(executeAuthorization({
   request_id:prepared.request_id,signed_vp:"signed-test-vp"
  },dependencies),(error:unknown)=>
   error instanceof Error&&"code" in error&&error.code==="replay_detected");
  assert.equal(executor.callCount,0);
 });
});
test("missing trusted authority-only execute guard cannot fall back to legacy provider",async()=>{
 await fixture(async({session,approvals,taskJournal,
  gatewayTaskJournal,gatewaySessionStore})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-backend","runtime-no-fallback","backend");
  const store=new InMemoryRequestStore(),audit=new InMemoryAuditSink();
  const options={audience:"cloud-access-gateway",request_ttl_ms:120000,repository:repo};
  const valid={task_id:"runtime-no-fallback",agent_role:"backend" as const,
   tool:"read_file" as const,arguments:{branch,path:"apps/backend/user.ts"}};
  assert.throws(()=>prepareAuthorization({
   ...valid,agent_role:"frontend"
  },options,{store,audit,nowMs:()=>nowMs,authorityOnlyAdmissions:gate}));
  assert.equal(store.size(),0);
  const prepared=prepareAuthorization(valid,options,{
   store,audit,nowMs:()=>nowMs,requestId:()=>"req-no-fallback",
   challenge:()=>"challenge-r288",authorityOnlyAdmissions:gate
  });
  const verifier={async verify(input:{required_permission:{resource:string;operation:string}}){
   return {presenter_id:"did:example:backend",credential_id:"child-test",
    issuer_id:"did:example:orchestrator",hierarchy_depth:1,
    permissions:[input.required_permission],expiration:"1800000000000000000000"};
  }};
  let opaCalls=0;
  const policy={async evaluate(){opaCalls++;return{
   allow:true,policy_version:"r288"}}};
  const executor=new MockExecutor();
  await assert.rejects(executeAuthorization({
   request_id:prepared.request_id,signed_vp:"signed-test-vp"
  },{store,audit,verifier:verifier as never,policy:policy as never,
   repository:repo,executor,nowMs:()=>nowMs+1}),
   (error:unknown)=>error instanceof Error&&"code" in error&&
    error.code==="authority_only_execution_not_enabled");
  assert.equal(opaCalls,1);
  assert.equal(executor.callCount,0);
 });
});
test("VP rejection and independent OPA denial both stop before provider",async()=>{
 await fixture(async({session,approvals,taskJournal,
  gatewayTaskJournal,gatewaySessionStore})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-backend","runtime-vp-opa","backend");
  const store=new InMemoryRequestStore(),audit=new InMemoryAuditSink();
  const options={audience:"cloud-access-gateway",request_ttl_ms:120000,repository:repo};
  const prepare=(id:string)=>prepareAuthorization({
   task_id:"runtime-vp-opa",agent_role:"backend",tool:"read_file",
   arguments:{branch,path:"apps/backend/user.ts"}
  },options,{store,audit,nowMs:()=>nowMs,requestId:()=>id,
   challenge:()=>"challenge-r288",authorityOnlyAdmissions:gate});
  const executor=new MockExecutor();
  const first=prepare("r288-bad-vp");
  let policyCalls=0;
  await assert.rejects(executeAuthorization({
   request_id:first.request_id,signed_vp:"signed-bad-vp"
  },{store,audit,verifier:{async verify(){
   throw new VerificationRejectedError("invalid test VP");
  }} as never,policy:{async evaluate(){policyCalls++;return{allow:true}}} as never,
   repository:repo,executor,nowMs:()=>nowMs+1,authorityOnlyAdmissions:gate
  }),(error:unknown)=>error instanceof Error&&"code" in error&&
   error.code==="verification_rejected");
  assert.equal(policyCalls,0);
  const second=prepare("r288-opa-deny");
  await assert.rejects(executeAuthorization({
   request_id:second.request_id,signed_vp:"signed-opa-denied"
  },{store,audit,verifier:{async verify(input:{required_permission:{resource:string;operation:string}}){
    return {presenter_id:"did:example:backend",credential_id:"verified-child",
     issuer_id:"did:example:orchestrator",
     hierarchy_depth:1,permissions:[input.required_permission],
     expiration:"1800000000000000000000"};
   }} as never,policy:{async evaluate(){
    policyCalls++;return{allow:false,policy_version:"r288-deny"};
   }} as never,repository:repo,executor,nowMs:()=>nowMs+1,
   authorityOnlyAdmissions:gate
  }),(error:unknown)=>error instanceof Error&&"code" in error&&
   error.code==="policy_denied");
  assert.equal(policyCalls,1);
  assert.equal(executor.callCount,0);
 });
});


test("authority-only Gateway requires native-verified operational root provenance",async()=>{
 await fixture(async({session,approvals,taskJournal,
  gatewayTaskJournal,gatewaySessionStore})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-backend","runtime-r289","backend");
  const store=new InMemoryRequestStore(),audit=new InMemoryAuditSink();
  const prepared=prepareAuthorization({
   task_id:"runtime-r289",agent_role:"backend",tool:"read_file",
   arguments:{branch,path:"apps/backend/user.ts"}
  },{audience:"cloud-access-gateway",request_ttl_ms:120000,repository:repo},
  {store,audit,nowMs:()=>nowMs,requestId:()=>"req-r289",
   challenge:()=>"challenge-r289",authorityOnlyAdmissions:gate});
  const record=store.get(prepared.request_id);
  assert.ok(record);
  const nativeVerified={
   presenter_id:"did:example:backend",credential_id:"urn:authority:child",
   issuer_id:"did:example:orchestrator",
   root_credential_id:operational.credential_id,
   permissions:[{resource:file,operation:"read_file"}],
   hierarchy_depth:1,expiration:"1800000120000000000000"
  };
  for(const bad of [
    {...nativeVerified,root_credential_id:undefined},
    {...nativeVerified,root_credential_id:"urn:authority:foreign"},
    {...nativeVerified,hierarchy_depth:0}
  ]) {
   assert.throws(()=>gate.assertVerifiedVpAndPolicyForExecution(record,bad as never),
     /verified Rust chain does not descend/);
  }
  assert.throws(()=>gate.assertVerifiedVpAndPolicyForExecution(record,
    nativeVerified as never),/native Child DC authority-only execution not enabled/);
  assert.equal(record.consumed,false);
  assert.equal(gate.phase,"active");
 });
});

function nativeChildPort(calls:ExactTrustedChildIssuance[],
 override?:(request:ExactTrustedChildIssuance)=>unknown):TrustedChildCryptographyPort{
 return {kind:"rust-native",async issueChild(request){
  calls.push(structuredClone(request));
  if(override)return override(request) as never;
  return {id:request.credential_id,issuer:"did:example:orchestrator",
   ...issuedValidity(nowMs,request.validity_seconds),credentialStatus:request.credential_status,
   credentialSubject:{sub:"did:example:"+request.delegatee,
    per:structuredClone(request.permissions)}} as never;
 }};
}
test("owner-private native Child issuance uses ONLY Coordinator Task scope and live root",async()=>{
 await fixture(async({session,approvals,taskJournal,childJournal})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  const calls:ExactTrustedChildIssuance[]=[];
  const child=new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:nativeChildPort(calls),journal:childJournal,
   nowMs:()=>nowMs
  });
  const receipt=await child.issueForRegisteredTask("task-backend",
   params("urn:authority:child-r290","303",600));
  assert.equal(receipt.status,"native_child_response_verified_staged");
  assert.equal(receipt.gateway_execution_authorized,false);
  assert.equal(receipt.root_credential_id,operational.credential_id);
  assert.equal(receipt.epoch,1);
  assert.equal(receipt.agent_did,"did:example:backend");
  assert.equal(calls.length,1);
  assert.equal(calls[0]?.parent_credential_id,operational.credential_id);
  assert.equal(calls[0]?.delegatee,"backend");
  assert.deepEqual(calls[0]?.permissions,[pairs[1]]);
  assert.equal("agent_did" in calls[0]!,false);
  assert.equal("task_id" in calls[0]!,false);
  assert.equal(child.assertTrustedIssuedChild("task-backend",coordinator).credential_id,
   receipt.credential_id);
  await assert.rejects(child.issueForRegisteredTask("task-backend",
   params("urn:authority:other-child","304",600)),/replayed Task issuance/);
  assert.equal(calls.length,1);
 });
});
test("denies unregistered Task, unexpected permission fields, expiry and HTTP fallback",async()=>{
 await fixture(async({session,approvals,taskJournal,childJournal})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  const calls:ExactTrustedChildIssuance[]=[];
  assert.throws(()=>new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:{...nativeChildPort(calls),
    kind:"unknown-transport"} as never,journal:childJournal,nowMs:()=>nowMs
  }),/native Rust issuer/);
  const child=new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:nativeChildPort(calls),journal:childJournal,
   nowMs:()=>nowMs
  });
  await assert.rejects(child.issueForRegisteredTask("unregistered",
   params("urn:unregistered","400",600)),/Task not admitted/);
  for(const bad of [
   {...params("urn:bad-extra","400",600),permissions:pairs},
   params("urn:too-long","401",5000),
   {...params("urn:stale","402",600),valid_from:"2026-11-04T07:10:00Z"},
   {...params("urn:status-bad","403",600),
    credential_status:{...params("x","1").credential_status,
     statusListCredential:"http://insecure"}},
   {...params(operational.credential_id,"404",600)}
  ]) await assert.rejects(child.issueForRegisteredTask("task-backend",bad as never));
  assert.equal(calls.length,0);
  const ok=await child.issueForRegisteredTask("task-backend",
   params("urn:good-child","405",600));
  assert.equal(ok.gateway_execution_authorized,false);
  assert.equal(calls.length,1);
 });
});
test("uncertain native issuance never retries after response mismatch or reconstruction",async()=>{
 await fixture(async({session,approvals,taskJournal,childJournal})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  const calls:ExactTrustedChildIssuance[]=[];
  const failPort=nativeChildPort(calls,request=>({
   id:request.credential_id,issuer:"did:example:orchestrator",
   ...issuedValidity(nowMs,request.validity_seconds),credentialStatus:request.credential_status,
   credentialSubject:{sub:"did:example:frontend",per:request.permissions}
  }));
  const child=new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:failPort,journal:childJournal,
   nowMs:()=>nowMs
  });
  await assert.rejects(child.issueForRegisteredTask("task-backend",
   params("urn:unsafe-child","501",600)),/differs from trusted Task/);
  await assert.rejects(child.issueForRegisteredTask("task-backend",
   params("urn:retry-child","502",600)),/ambiguous or concurrent/);
  assert.equal(calls.length,1);
  const reconstructed=new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:nativeChildPort(calls),
   journal:childJournal,nowMs:()=>nowMs
  });
  await assert.rejects(reconstructed.issueForRegisteredTask("task-backend",
   params("urn:retry-child","503",600)),/EEXIST/);
  assert.equal(calls.length,1);
 });
});

test("independently enrolls native Child for exact trusted Gateway Task but still DENIES provider",async()=>{
 await fixture(async({session,approvals,taskJournal,childJournal,
  gatewayTaskJournal,gatewaySessionStore,gatewayChildJournal})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  const calls:ExactTrustedChildIssuance[]=[];
  const issuer=new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:nativeChildPort(calls),
   journal:childJournal,nowMs:()=>nowMs
  });
  const issued=await issuer.issueForRegisteredTask("task-backend",
   params("urn:authority:child-r291","801",600));
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,childJournal:gatewayChildJournal,
   nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-backend","runtime-r291","backend");
  const bound=await gate.enrollTrustedIssuedChild("task-backend",
   "runtime-r291",issuer);
  assert.equal(bound.status,"gateway_child_enrolled_preflight_only");
  assert.equal(bound.gateway_execution_authorized,false);
  assert.equal(bound.credential_id,issued.credential_id);
  await assert.rejects(gate.enrollTrustedIssuedChild("task-backend",
   "runtime-r291",issuer),/repeated Child enrollment/);
  const store=new InMemoryRequestStore(),audit=new InMemoryAuditSink();
  const prepared=prepareAuthorization({
   task_id:"runtime-r291",agent_role:"backend",tool:"read_file",
   arguments:{branch,path:"apps/backend/user.ts"}
  },{audience:"cloud-access-gateway",request_ttl_ms:120000,repository:repo},
  {store,audit,nowMs:()=>nowMs,requestId:()=>"req-r291",
   challenge:()=>"challenge-r291",authorityOnlyAdmissions:gate});
  const record=store.get(prepared.request_id);
  assert.ok(record);
  const verified={
   presenter_id:"did:example:backend",
   credential_id:issued.credential_id,issuer_id:"did:example:orchestrator",
   root_credential_id:operational.credential_id,
   permissions:[{resource:file,operation:"read_file"}],
   hierarchy_depth:1,expiration:"1800000120000000000000"
  };
  for(const other of [
   {...verified,credential_id:"urn:authority:other-task-child"},
   {...verified,root_credential_id:"urn:authority:foreign-root"},
   {...verified,presenter_id:"did:example:frontend"}
  ]) assert.throws(()=>gate.assertVerifiedVpAndPolicyForExecution(
   record,other as never));
  assert.throws(()=>gate.assertVerifiedVpAndPolicyForExecution(record,
   verified as never),/native Child DC authority-only execution not enabled/);
  const executor=new MockExecutor();
  let rustCount=0,opaCount=0;
  await assert.rejects(executeAuthorization({
   request_id:prepared.request_id,signed_vp:"signed-r291"
  },{store,audit,executor,repository:repo,nowMs:()=>nowMs+1,
   authorityOnlyAdmissions:gate,
   verifier:{async verify(){rustCount++;return verified;}} as never,
   policy:{async evaluate(){opaCount++;return{allow:true,policy_version:"r291"};}} as never
  }), (error:unknown)=>error instanceof Error&&"code" in error&&
   error.code==="authority_only_execution_not_enabled");
  assert.equal(rustCount,1);
  assert.equal(opaCount,1);
  assert.equal(executor.callCount,0);
  assert.equal(calls.length,1);
 });
});
test("cannot enroll a Child without separately provisioned Gateway journal",async()=>{
 await fixture(async({session,approvals,taskJournal,childJournal,
  gatewayTaskJournal,gatewaySessionStore})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  const issuer=new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:nativeChildPort([]),journal:childJournal,
   nowMs:()=>nowMs
  });
  await issuer.issueForRegisteredTask("task-backend",params("urn:r291-no-gate","902",600));
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-backend","runtime-r291","backend");
  await assert.rejects(gate.enrollTrustedIssuedChild("task-backend",
   "runtime-r291",issuer),/independent Gateway child journal missing/);
 });
});

test("independently observed completion unblocks exact dependency preflight without provider I/O",async()=>{
 await fixture(async({session,approvals,taskJournal,childJournal,
  gatewayTaskJournal,gatewaySessionStore,gatewayChildJournal,effectFenceJournal})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  await coordinator.registerTask(nextTask("frontend",2,"task-frontend"));
  const issuer=new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:nativeChildPort([]),journal:childJournal,
   nowMs:()=>nowMs
  });
  const issued=await issuer.issueForRegisteredTask("task-backend",
   params("urn:authority:r293-child","993",600));
  let reads=0;
  const observer=new TrustedAuthorityOnlyCompletionObserver({
   async readVerifiedCompletion(expected){
    reads++;
    assert.equal(expected.task_id,"task-backend");
    assert.equal(expected.runtime_task_id,"runtime-be-r293");
    assert.equal(expected.credential_id,issued.credential_id);
    assert.equal(expected.agent_did,"did:example:backend");
    assert.equal(expected.root_credential_id,operational.credential_id);
    assert.equal(expected.request_id,"request-r293");
    return {...expected,status:"owner_verified_provider_result" as const,
     evidence_sha256:"c".repeat(64),completed_at_ms:nowMs};
   }
  });
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,childJournal:gatewayChildJournal,
   effectFenceJournal,completionObserver:observer,nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-backend","runtime-be-r293","backend");
  await gate.bindTrustedTask("task-frontend","runtime-fe-r293","frontend");
  await gate.enrollTrustedIssuedChild("task-backend","runtime-be-r293",issuer);
  const frontReq={task_id:"runtime-fe-r293",agent_role:"frontend",
   tool:"update_file",arguments:{branch,path:"apps/backend/user.ts",
    content:"pending until trusted evidence"}};
  assert.throws(()=>gate.preflightCanonicalRequest(frontReq as never),
   /dependency completion not yet Gateway-attested/);
  const store=new InMemoryRequestStore(),audit=new InMemoryAuditSink();
  const prepared=prepareAuthorization({
   task_id:"runtime-be-r293",agent_role:"backend",tool:"read_file",
   arguments:{branch,path:"apps/backend/user.ts"}
  },{audience:"cloud-access-gateway",request_ttl_ms:120000,repository:repo},
   {store,audit,nowMs:()=>nowMs,requestId:()=>"request-r293",
    challenge:()=>"challenge-r293",authorityOnlyAdmissions:gate});
  const record=store.get(prepared.request_id);
  assert.ok(record);
  const flight=await gate.stageTrustedTaskFlight(record);
  assert.equal(flight.status,"task_flight_reserved_no_provider_execution");
  assert.equal(flight.gateway_execution_authorized,false);
  await assert.rejects(gate.stageTrustedTaskFlight(record),
   /lacks exact native Child/);
  const completed=await gate.attestTrustedTaskCompletion(
   "task-backend","runtime-be-r293");
  assert.equal(completed.status,"task_completion_observed_staged");
  assert.equal(completed.gateway_execution_authorized,false);
  assert.equal(reads,1);
  assert.equal(gate.stagedCompletedTaskCount,1);
  const unblocked=gate.preflightCanonicalRequest(frontReq as never);
  assert.equal(unblocked.status,"gateway_permission_preflight_only");
  assert.equal(unblocked.gateway_execution_authorized,false);
  await assert.rejects(gate.attestTrustedTaskCompletion(
   "task-backend","runtime-be-r293"),/duplicate Task completion/);
  assert.throws(()=>gate.assertExecutionReady(),/unavailable/);
 });
});
test("bogus completion observer fails closed; no dependency unlock",async()=>{
 await fixture(async({session,approvals,taskJournal,childJournal,
  gatewayTaskJournal,gatewaySessionStore,gatewayChildJournal,effectFenceJournal})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  const issuer=new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:nativeChildPort([]),
   journal:childJournal,nowMs:()=>nowMs
  });
  await issuer.issueForRegisteredTask("task-backend",
   params("urn:r293-fail-child","905",600));
  const observer=new TrustedAuthorityOnlyCompletionObserver({
   async readVerifiedCompletion(expected){
    return {...expected,credential_id:"urn:forged:child",
     status:"owner_verified_provider_result" as const,
     evidence_sha256:"d".repeat(64),completed_at_ms:nowMs};
   }
  });
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,childJournal:gatewayChildJournal,
   effectFenceJournal,completionObserver:observer,nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-backend","runtime-fail-r293","backend");
  await gate.enrollTrustedIssuedChild("task-backend","runtime-fail-r293",issuer);
  const store=new InMemoryRequestStore(),audit=new InMemoryAuditSink();
  const prepared=prepareAuthorization({
   task_id:"runtime-fail-r293",agent_role:"backend",tool:"read_file",
   arguments:{branch,path:"apps/backend/user.ts"}
  },{audience:"cloud-access-gateway",request_ttl_ms:120000,repository:repo},
  {store,audit,nowMs:()=>nowMs,requestId:()=>"request-fail-r293",
   challenge:()=>"challenge-r293",authorityOnlyAdmissions:gate});
  const record=store.get(prepared.request_id);
  assert.ok(record);
  await gate.stageTrustedTaskFlight(record);
  await assert.rejects(gate.attestTrustedTaskCompletion(
   "task-backend","runtime-fail-r293"),/independent completion evidence/);
  assert.equal(gate.phase,"failed_closed");
  assert.equal(gate.stagedCompletedTaskCount,0);
 });
});
test("crash-durable completion fence rejects missing flight, duplicate flight and mismatched proof",async()=>{
 await fixture(async({effectFenceJournal})=>{
  const flight={
   session_id:sessionId,authority_digest:"a".repeat(64),
   root_credential_id:operational.credential_id,
   task_id:"task-fence",runtime_task_id:"runtime-fence",epoch:1,
   credential_id:"urn:child:fence",request_id:"request-fence",
   request_fingerprint:"b".repeat(64)
  };
  await assert.rejects(effectFenceJournal.reserveCompletion({
   ...flight,evidence_sha256:"c".repeat(64),completed_at_ms:nowMs
  }),/no matching crash-durable Task flight/);
  await effectFenceJournal.reserveFlight(flight);
  await assert.rejects(effectFenceJournal.reserveFlight({...flight,
   request_id:"second-request"}),/EEXIST/);
  await assert.rejects(effectFenceJournal.reserveCompletion({
   ...flight,credential_id:"urn:forged:child",
   evidence_sha256:"c".repeat(64),completed_at_ms:nowMs
  }),/no matching crash-durable Task flight/);
  await effectFenceJournal.reserveCompletion({
   ...flight,evidence_sha256:"c".repeat(64),completed_at_ms:nowMs
  });
  await assert.rejects(effectFenceJournal.reserveCompletion({
   ...flight,evidence_sha256:"d".repeat(64),completed_at_ms:nowMs
  }),/EEXIST/);
 });
});

test("owner-only writer seals genuine GiteaExecutor read result and reader corroborates the same exact Child flight",async()=>{
 await fixture(async({session,approvals,taskJournal,childJournal,
  gatewayTaskJournal,gatewaySessionStore,gatewayChildJournal,
  effectFenceJournal,evidenceDir})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  const issuer=new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:nativeChildPort([]),
   journal:childJournal,nowMs:()=>nowMs
  });
  const child=await issuer.issueForRegisteredTask(
   "task-backend",params("urn:r295:child","995",600));
  let giteaCalls=0;
  const content="export const userSuspended = true;\\n";
  const blobSha="b".repeat(40);
  const fetchFn=async(url:URL|string,init?:RequestInit)=>{
   giteaCalls++;
   assert.equal((init?.headers as Record<string,string>)?.authorization,
    "token private-read-only-gitea");
   const u=new URL(String(url));
   if(u.pathname.endsWith("/branches/feature%2Fsample-change"))
    return new Response(JSON.stringify({
     name:branch,commit:{id:hash}
    }));
   if(u.pathname.endsWith("/contents/apps/backend/user.ts")){
    assert.equal(u.searchParams.get("ref"),hash);
    return new Response(JSON.stringify({
     type:"file",path:"apps/backend/user.ts",encoding:"base64",
     content:Buffer.from(content).toString("base64"),
     sha:blobSha,size:Buffer.byteLength(content),
     last_commit_sha:hash
    }));
   }
   throw Error("untrusted Gitea URL: "+u.pathname);
  };
  const client=new GiteaClient({
   baseUrl:"http://gitea.local:3000",token:"private-read-only-gitea",
   owner:"thesis",repository:"sample-app",
   fetchFn:fetchFn as typeof fetch
  });
  const key=Buffer.alloc(32,81);
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,childJournal:gatewayChildJournal,
   effectFenceJournal,
   completionObserver:new AuthenticatedGiteaReadCompletionObserver({
    directory:evidenceDir,key,repository:"thesis/sample-app",
    branch,giteaClient:client,nowMs:()=>nowMs
   }).toTrustedObserver(),nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-backend","runtime-r295","backend");
  await gate.enrollTrustedIssuedChild("task-backend","runtime-r295",issuer);
  const store=new InMemoryRequestStore(),audit=new InMemoryAuditSink();
  const prepared=prepareAuthorization({
   task_id:"runtime-r295",agent_role:"backend",
   tool:"read_file",arguments:{branch,path:"apps/backend/user.ts"}
  },{audience:"cloud-access-gateway",request_ttl_ms:120000,repository:repo},
  {store,audit,nowMs:()=>nowMs,requestId:()=>"request-r295",
   challenge:()=>"challenge-r295",authorityOnlyAdmissions:gate});
  const record=store.get(prepared.request_id);
  assert.ok(record);
  // Offline fixture explicitly pins the known exact Gitea SHA; the live
  // authority-only path must obtain that pin from its trusted owner.
  record.pinned_revision=hash;
  const publisher=new TrustedGatewayGiteaReadEvidencePublisher({
   directory:evidenceDir,key,admissions:gate,
   independentGiteaClient:client,
   repository:"thesis/sample-app",branch,nowMs:()=>nowMs
  });
  const fakePolicy={allow:true,policy_version:"offline-opa-stub"};
  const verified={
   presenter_id:"did:example:backend",credential_id:child.credential_id,
   issuer_id:"did:example:orchestrator",
   root_credential_id:operational.credential_id,
   permissions:[{resource:file,operation:"read_file"}],
   hierarchy_depth:1,expiration:"1800000120000000000000"
  };
  const executor=new GiteaExecutor(client);
  const output=await executor.execute(record);
  assert.equal(output.tool,"read_file");
  assert.equal(output.provider,"gitea");
  if(output.provider!=="gitea"||output.tool!=="read_file")
   throw Error("Expected genuine read-file result");
  await assert.rejects(publisher.publishSuccessfulRead({
   record,verified,policy:fakePolicy,execution:output
  }),/consumed authority-only Prepare/);
  await gate.stageTrustedTaskFlight(record);
  // Simulates the REAL Gateway's already-consumed challenge at the
  // post-provider-success hook; this unit test does not activate execution.
  record.consumed=true;
  await assert.rejects(publisher.publishSuccessfulRead({
   record,verified,policy:{allow:false,policy_version:"deny"},execution:output
  }),/provider success or independent OPA/);
  await assert.rejects(publisher.publishSuccessfulRead({
   record,verified:{...verified,credential_id:"urn:foreign:child"},
   policy:fakePolicy,execution:output
  }),/enrolled Task Child/);
  await assert.rejects(publisher.publishSuccessfulRead({
   record,verified,policy:fakePolicy,
   execution:{...output} as typeof output
  }),/trusted provider provenance/);
  const published=await publisher.publishSuccessfulRead({
   record,verified,policy:fakePolicy,execution:output
  });
  assert.equal(published.status,"gateway_read_evidence_published_staged");
  assert.equal(published.provider_execution_enabled,false);
  assert.match(published.evidence_sha256,/^[0-9a-f]{64}$/u);
  assert.ok(giteaCalls>=2);
  await assert.rejects(publisher.publishSuccessfulRead({
   record,verified,policy:fakePolicy,execution:output
  }),/EEXIST/);
  const completed=await gate.attestTrustedTaskCompletion(
   "task-backend","runtime-r295");
  assert.equal(completed.gateway_execution_authorized,false);
  assert.equal(gate.stagedCompletedTaskCount,1);
  assert.throws(()=>gate.assertExecutionReady(),/unavailable/);
 });
});

test("a configured publisher never bypasses authority-only terminal Gateway denial",async()=>{
 await fixture(async({session,approvals,taskJournal,gatewayTaskJournal,
  gatewaySessionStore,evidenceDir})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-backend","runtime-r295-deny","backend");
  const store=new InMemoryRequestStore(),audit=new InMemoryAuditSink();
  const request=prepareAuthorization({
   task_id:"runtime-r295-deny",agent_role:"backend",tool:"read_file",
   arguments:{branch,path:"apps/backend/user.ts"}
  },{audience:"cloud-access-gateway",request_ttl_ms:120000,repository:repo},
  {store,audit,nowMs:()=>nowMs,requestId:()=>"request-r295-denied",
   challenge:()=>"challenge-r295-denied",authorityOnlyAdmissions:gate});
  const executor=new MockExecutor();
  const publisher=new TrustedGatewayGiteaReadEvidencePublisher({
   directory:evidenceDir,key:Buffer.alloc(32,11),admissions:gate,
   // This negative Gateway test never invokes the provider. A separate
   // real client is nonetheless mandatory even for the disabled path.
   independentGiteaClient:new GiteaClient({
    baseUrl:"http://gitea.local:3000",owner:"thesis",
    repository:"sample-app",token:"unused-read-only"
   }),
   repository:"thesis/sample-app",branch,nowMs:()=>nowMs
  });
  await assert.rejects(executeAuthorization({
   request_id:request.request_id,signed_vp:"synthetic-vp"
  },{store,audit,executor,repository:repo,authorityOnlyAdmissions:gate,
    authorityOnlyReceiptWriter:publisher,nowMs:()=>nowMs,
    verifier:{async verify(){return {
     presenter_id:"did:example:backend",credential_id:"urn:synthetic",
     root_credential_id:operational.credential_id,
     issuer_id:"did:example:orchestrator",
     permissions:[{resource:file,operation:"read_file"}],
     hierarchy_depth:1,expiration:"1800000120000000000000"
    };}},
    policy:{async evaluate(){return {allow:true,policy_version:"offline-opa"};}}
  }),(e:unknown)=>e instanceof Error&&"code" in e&&
    e.code==="authority_only_execution_not_enabled");
  assert.equal(executor.callCount,0);
 });
});

test("opt-in Gateway read publishes evidence and denies replay",async()=>{
 await fixture(async({session,approvals,taskJournal,childJournal,
  gatewayTaskJournal,gatewaySessionStore,gatewayChildJournal,
  effectFenceJournal,evidenceDir})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  const issuer=new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:nativeChildPort([]),
   journal:childJournal,nowMs:()=>nowMs
  });
  const child=await issuer.issueForRegisteredTask(
   "task-backend",params("urn:r295:child","995",600));
  let giteaCalls=0;
  const content="export const userSuspended = true;\\n";
  const blobSha="b".repeat(40);
  const fetchFn=async(url:URL|string,init?:RequestInit)=>{
   giteaCalls++;
   assert.equal((init?.headers as Record<string,string>)?.authorization,
    "token private-read-only-gitea");
   const u=new URL(String(url));
   if(u.pathname.endsWith("/branches/feature%2Fsample-change"))
    return new Response(JSON.stringify({
     name:branch,commit:{id:hash}
    }));
   if(u.pathname.endsWith("/contents/apps/backend/user.ts")){
    assert.equal(u.searchParams.get("ref"),hash);
    return new Response(JSON.stringify({
     type:"file",path:"apps/backend/user.ts",encoding:"base64",
     content:Buffer.from(content).toString("base64"),
     sha:blobSha,size:Buffer.byteLength(content),
     last_commit_sha:hash
    }));
   }
   throw Error("untrusted Gitea URL: "+u.pathname);
  };
  const client=new GiteaClient({
   baseUrl:"http://gitea.local:3000",token:"private-read-only-gitea",
   owner:"thesis",repository:"sample-app",
   fetchFn:fetchFn as typeof fetch
  });
  const key=Buffer.alloc(32,81);
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,childJournal:gatewayChildJournal,
   effectFenceJournal,
   completionObserver:new AuthenticatedGiteaReadCompletionObserver({
    directory:evidenceDir,key,repository:"thesis/sample-app",
    branch,giteaClient:client,nowMs:()=>nowMs
   }).toTrustedObserver(),nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-backend","runtime-r295","backend");
  await gate.enrollTrustedIssuedChild("task-backend","runtime-r295",issuer);
  const store=new InMemoryRequestStore(),audit=new InMemoryAuditSink();
  const prepared=prepareAuthorization({
   task_id:"runtime-r295",agent_role:"backend",
   tool:"read_file",arguments:{branch,path:"apps/backend/user.ts"}
  },{audience:"cloud-access-gateway",request_ttl_ms:120000,repository:repo},
  {store,audit,nowMs:()=>nowMs,requestId:()=>"request-r295",
   challenge:()=>"challenge-r295",authorityOnlyAdmissions:gate});
  const record=store.get(prepared.request_id);
  assert.ok(record);
  // Offline fixture explicitly pins the known exact Gitea SHA; the live
  // authority-only path must obtain that pin from its trusted owner.
  record.pinned_revision=hash;
  const publisher=new TrustedGatewayGiteaReadEvidencePublisher({
   directory:evidenceDir,key,admissions:gate,
   independentGiteaClient:client,
   repository:"thesis/sample-app",branch,nowMs:()=>nowMs
  });
  const fakePolicy={allow:true,policy_version:"offline-opa-stub"};
  const verified={
   presenter_id:"did:example:backend",credential_id:child.credential_id,
   issuer_id:"did:example:orchestrator",
   root_credential_id:operational.credential_id,
   permissions:[{resource:file,operation:"read_file"}],
   hierarchy_depth:1,expiration:"1800000120000000000000"
  };
  const executor=new GiteaExecutor(client);
  await gate.stageTrustedTaskFlight(record);
  const dependencies={store,audit,executor,repository:repo,
   authorityOnlyAdmissions:gate,authorityOnlyReceiptWriter:publisher,
   authorityOnlyReadEnabled:true,nowMs:()=>nowMs,
   verifier:{async verify(){return verified;}},
   policy:{async evaluate(){return fakePolicy;}}
  };
  const request={request_id:prepared.request_id,signed_vp:"offline-test-vp"};
  await executeAuthorization(request,dependencies);
  assert.ok(giteaCalls>=2);
  const calls=giteaCalls;
  await assert.rejects(executeAuthorization(request,dependencies),
   (e:unknown)=>e instanceof Error&&"code" in e&&e.code==="replay_detected");
  assert.equal(giteaCalls,calls);
  const completed=await gate.attestTrustedTaskCompletion(
   "task-backend","runtime-r295");
  assert.equal(completed.gateway_execution_authorized,false);
  assert.equal(gate.stagedCompletedTaskCount,1);
  assert.throws(()=>gate.assertExecutionReady(),/unavailable/);
 });
});


test("accountability: durable audit record and HMAC receipt attribute the same read to the same verified identity",async()=>{
 await fixture(async({session,approvals,taskJournal,childJournal,
  gatewayTaskJournal,gatewaySessionStore,gatewayChildJournal,
  effectFenceJournal,evidenceDir})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  const issuer=new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:nativeChildPort([]),
   journal:childJournal,nowMs:()=>nowMs
  });
  const child=await issuer.issueForRegisteredTask(
   "task-backend",params("urn:r295:child","995",600));
  let giteaCalls=0;
  const content="export const userSuspended = true;\\n";
  const blobSha="b".repeat(40);
  const fetchFn=async(url:URL|string,init?:RequestInit)=>{
   giteaCalls++;
   assert.equal((init?.headers as Record<string,string>)?.authorization,
    "token private-read-only-gitea");
   const u=new URL(String(url));
   if(u.pathname.endsWith("/branches/feature%2Fsample-change"))
    return new Response(JSON.stringify({
     name:branch,commit:{id:hash}
    }));
   if(u.pathname.endsWith("/contents/apps/backend/user.ts")){
    assert.equal(u.searchParams.get("ref"),hash);
    return new Response(JSON.stringify({
     type:"file",path:"apps/backend/user.ts",encoding:"base64",
     content:Buffer.from(content).toString("base64"),
     sha:blobSha,size:Buffer.byteLength(content),
     last_commit_sha:hash
    }));
   }
   throw Error("untrusted Gitea URL: "+u.pathname);
  };
  const client=new GiteaClient({
   baseUrl:"http://gitea.local:3000",token:"private-read-only-gitea",
   owner:"thesis",repository:"sample-app",
   fetchFn:fetchFn as typeof fetch
  });
  const key=Buffer.alloc(32,81);
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,childJournal:gatewayChildJournal,
   effectFenceJournal,
   completionObserver:new AuthenticatedGiteaReadCompletionObserver({
    directory:evidenceDir,key,repository:"thesis/sample-app",
    branch,giteaClient:client,nowMs:()=>nowMs
   }).toTrustedObserver(),nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-backend","runtime-r295","backend");
  await gate.enrollTrustedIssuedChild("task-backend","runtime-r295",issuer);
  const store=new InMemoryRequestStore();
  const audit=new DurableAuditSink({directory:join(evidenceDir,"..","gateway-audit"),session_id:sessionId});
  const prepared=prepareAuthorization({
   task_id:"runtime-r295",agent_role:"backend",
   tool:"read_file",arguments:{branch,path:"apps/backend/user.ts"}
  },{audience:"cloud-access-gateway",request_ttl_ms:120000,repository:repo},
  {store,audit,nowMs:()=>nowMs,requestId:()=>"request-r295",
   challenge:()=>"challenge-r295",authorityOnlyAdmissions:gate});
  const record=store.get(prepared.request_id);
  assert.ok(record);
  // Offline fixture explicitly pins the known exact Gitea SHA; the live
  // authority-only path must obtain that pin from its trusted owner.
  record.pinned_revision=hash;
  const publisher=new TrustedGatewayGiteaReadEvidencePublisher({
   directory:evidenceDir,key,admissions:gate,
   independentGiteaClient:client,
   repository:"thesis/sample-app",branch,nowMs:()=>nowMs
  });
  const fakePolicy={allow:true,policy_version:"offline-opa-stub"};
  const verified={
   presenter_id:"did:example:backend",credential_id:child.credential_id,
   issuer_id:"did:example:orchestrator",
   root_credential_id:operational.credential_id,
   permissions:[{resource:file,operation:"read_file"}],
   hierarchy_depth:1,expiration:"1800000120000000000000"
  };
  const executor=new GiteaExecutor(client);
  await gate.stageTrustedTaskFlight(record);
  const dependencies={store,audit,executor,repository:repo,
   authorityOnlyAdmissions:gate,authorityOnlyReceiptWriter:publisher,
   authorityOnlyReadEnabled:true,nowMs:()=>nowMs,
   verifier:{async verify(){return verified;}},
   policy:{async evaluate(){return fakePolicy;}}
  };
  const request={request_id:prepared.request_id,signed_vp:"offline-test-vp"};
  await executeAuthorization(request,dependencies);
  await assert.rejects(executeAuthorization(request,dependencies),
   (e:unknown)=>e instanceof Error&&"code" in e&&e.code==="replay_detected");
  audit.close(); // session ends: only the persistent records remain
  const records=(await readFile(audit.path,"utf8")).trim().split("\n").map(l=>JSON.parse(l));
  const executed=records.find(r=>r.event==="authorization_executed");
  const receiptFile=(await readdir(evidenceDir)).filter(f=>f.endsWith(".json"));
  assert.equal(receiptFile.length,1);
  const receipt=JSON.parse(await readFile(join(evidenceDir,receiptFile[0]!),"utf8"));
  // Same request, session, agent, credential, Root and authority binding in
  // both independent records: the audit record (decision, Gateway side) and
  // the MAC-protected receipt (effect, provider side).
  assert.equal(executed.request_id,receipt.request_id);
  assert.equal(executed.session_id,receipt.session_id);
  assert.equal(executed.presenter_id,receipt.agent_did);
  assert.equal(executed.credential_id,receipt.credential_id);
  assert.equal(executed.root_credential_id,receipt.root_credential_id);
  assert.equal(executed.authority_digest,receipt.authority_digest);
  assert.equal(executed.task_id,receipt.runtime_task_id);
  assert.equal(executed.plan_task_id,receipt.task_id);
  assert.equal(executed.provider_revision,receipt.revision);
  assert.equal(executed.execution_outcome,"executed");
  assert.equal(executed.issuer_id,"did:example:orchestrator");
  // The replay is an unverified attempt related to the original verified read.
  const replay=records.find(r=>r.event==="authorization_rejected");
  assert.equal(replay.reason,"replay_detected");
  assert.equal(replay.attribution,"unverified");
  assert.equal(replay.original.credential_id,receipt.credential_id);
 });
});


test("opt-in read without durable flight never calls Gitea",async()=>{
 await fixture(async({session,approvals,taskJournal,childJournal,
  gatewayTaskJournal,gatewaySessionStore,gatewayChildJournal,
  effectFenceJournal,evidenceDir})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  const issuer=new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:nativeChildPort([]),
   journal:childJournal,nowMs:()=>nowMs
  });
  const child=await issuer.issueForRegisteredTask(
   "task-backend",params("urn:r295:child","995",600));
  let giteaCalls=0;
  const content="export const userSuspended = true;\\n";
  const blobSha="b".repeat(40);
  const fetchFn=async(url:URL|string,init?:RequestInit)=>{
   giteaCalls++;
   assert.equal((init?.headers as Record<string,string>)?.authorization,
    "token private-read-only-gitea");
   const u=new URL(String(url));
   if(u.pathname.endsWith("/branches/feature%2Fsample-change"))
    return new Response(JSON.stringify({
     name:branch,commit:{id:hash}
    }));
   if(u.pathname.endsWith("/contents/apps/backend/user.ts")){
    assert.equal(u.searchParams.get("ref"),hash);
    return new Response(JSON.stringify({
     type:"file",path:"apps/backend/user.ts",encoding:"base64",
     content:Buffer.from(content).toString("base64"),
     sha:blobSha,size:Buffer.byteLength(content),
     last_commit_sha:hash
    }));
   }
   throw Error("untrusted Gitea URL: "+u.pathname);
  };
  const client=new GiteaClient({
   baseUrl:"http://gitea.local:3000",token:"private-read-only-gitea",
   owner:"thesis",repository:"sample-app",
   fetchFn:fetchFn as typeof fetch
  });
  const key=Buffer.alloc(32,81);
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,childJournal:gatewayChildJournal,
   effectFenceJournal,
   completionObserver:new AuthenticatedGiteaReadCompletionObserver({
    directory:evidenceDir,key,repository:"thesis/sample-app",
    branch,giteaClient:client,nowMs:()=>nowMs
   }).toTrustedObserver(),nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-backend","runtime-r295","backend");
  await gate.enrollTrustedIssuedChild("task-backend","runtime-r295",issuer);
  const store=new InMemoryRequestStore(),audit=new InMemoryAuditSink();
  const prepared=prepareAuthorization({
   task_id:"runtime-r295",agent_role:"backend",
   tool:"read_file",arguments:{branch,path:"apps/backend/user.ts"}
  },{audience:"cloud-access-gateway",request_ttl_ms:120000,repository:repo},
  {store,audit,nowMs:()=>nowMs,requestId:()=>"request-r295",
   challenge:()=>"challenge-r295",authorityOnlyAdmissions:gate});
  const record=store.get(prepared.request_id);
  assert.ok(record);
  // Offline fixture explicitly pins the known exact Gitea SHA; the live
  // authority-only path must obtain that pin from its trusted owner.
  record.pinned_revision=hash;
  const publisher=new TrustedGatewayGiteaReadEvidencePublisher({
   directory:evidenceDir,key,admissions:gate,
   independentGiteaClient:client,
   repository:"thesis/sample-app",branch,nowMs:()=>nowMs
  });
  const fakePolicy={allow:true,policy_version:"offline-opa-stub"};
  const verified={
   presenter_id:"did:example:backend",credential_id:child.credential_id,
   issuer_id:"did:example:orchestrator",
   root_credential_id:operational.credential_id,
   permissions:[{resource:file,operation:"read_file"}],
   hierarchy_depth:1,expiration:"1800000120000000000000"
  };
  const executor=new GiteaExecutor(client);

  const dependencies={store,audit,executor,repository:repo,
   authorityOnlyAdmissions:gate,authorityOnlyReceiptWriter:publisher,
   authorityOnlyReadEnabled:true,nowMs:()=>nowMs,
   verifier:{async verify(){return verified;}},
   policy:{async evaluate(){return fakePolicy;}}
  };
  const request={request_id:prepared.request_id,signed_vp:"offline-test-vp"};
  await assert.rejects(executeAuthorization(request,dependencies),
   (e:unknown)=>e instanceof Error&&"code" in e&&
    e.code==="authority_only_execution_not_enabled");
  assert.equal(giteaCalls,0);
 });
});

test("signed Engineer directory grant permits narrower trusted Task, enrolled Child and Gateway read preflight",async()=>{
 const scope={resource:root+"/branches/feature%2Fsample-change/directories/apps/backend",
  operation:"read_file"};
 const draft={schema_version:"1.0.0",session_id:sessionId,
  repository:{...repo},branch,base_revision:hash,requirement,
  requested_permissions:[scope]};
 const grant=selectAuthorityOnlyGrant(draft,[scope],{allowedOperations:operations});
 const receipt=signAuthorityOnlyGrant({authorization:grant,engineerDid:did,keyId,
  privateKeyPem,issuedAt:"2026-11-05T07:00:00Z",
  expiresAt:"2026-11-05T09:00:00Z",allowedOperations:operations});
 await fixture(async({session,approvals,taskJournal,childJournal,
  gatewayTaskJournal,gatewaySessionStore,gatewayChildJournal})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  const task:AuthorityOnlyTaskProposal={
   ...nextTask(),permissions:[{resource:file,operation:"read_file"}]
  };
  await coordinator.registerTask(task);
  const calls:ExactTrustedChildIssuance[]=[];
  const issuer=new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:nativeChildPort(calls),
   journal:childJournal,nowMs:()=>nowMs
  });
  const child=await issuer.issueForRegisteredTask("task-backend",
   params("urn:authority:r299-leaf-child","963",600));
  assert.deepEqual(child.permissions,task.permissions);
  assert.equal(calls.length,1);
  const gateway=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,childJournal:gatewayChildJournal,
   nowMs:()=>nowMs
  });
  await gateway.activate(sessionId,hash);
  await gateway.bindTrustedTask("task-backend","runtime-r299","backend");
  await gateway.enrollTrustedIssuedChild("task-backend","runtime-r299",issuer);
  const req={task_id:"runtime-r299",agent_role:"backend",tool:"read_file",
   arguments:{branch,path:"apps/backend/user.ts"}} as const;
  const allowed=gateway.preflightCanonicalRequest(req);
  assert.deepEqual(allowed.required_permission,{resource:file,operation:"read_file"});
  assert.equal(allowed.gateway_execution_authorized,false);
  assert.throws(()=>gateway.preflightCanonicalRequest({
   ...req,arguments:{branch,path:"apps/backend-extra/user.ts"}
  }),/not in exact signed Task grant/);
  assert.throws(()=>gateway.preflightCanonicalRequest({
   ...req,tool:"update_file",
   arguments:{branch,path:"apps/backend/user.ts",content:"forbidden"}
  }),/not in exact signed Task grant/);
  assert.throws(()=>gateway.assertExecutionReady(),/unavailable/);
 },receipt);
});

test("signed directory grant cannot authorize sibling Task scope",async()=>{
 const scope={resource:root+"/branches/feature%2Fsample-change/directories/apps/backend",
  operation:"read_file"};
 const draft={schema_version:"1.0.0",session_id:sessionId,
  repository:{...repo},branch,base_revision:hash,requirement,
  requested_permissions:[scope]};
 const grant=selectAuthorityOnlyGrant(draft,[scope],{allowedOperations:operations});
 const receipt=signAuthorityOnlyGrant({authorization:grant,engineerDid:did,keyId,
  privateKeyPem,issuedAt:"2026-11-05T07:00:00Z",
  expiresAt:"2026-11-05T09:00:00Z",allowedOperations:operations});
 await fixture(async({session,approvals,taskJournal})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await assert.rejects(coordinator.registerTask({
   ...nextTask(),permissions:[{
    resource:root+"/branches/feature%2Fsample-change/files/apps/backend-extra/user.ts",
    operation:"read_file"
   }]
  }),/Task attempts authority escalation/);
  assert.equal(coordinator.phase,"active");
 },receipt);
});

test("two read-only effects are durably sequenced before a dependent Task can run",async()=>{
 const grant={resource:root+
  "/branches/feature%2Fsample-change/directories/apps/backend",
  operation:"read_file"};
 const draft={schema_version:"1.0.0",session_id:sessionId,
  repository:{...repo},branch,base_revision:hash,requirement,
  requested_permissions:[grant]};
 const authorization=selectAuthorityOnlyGrant(draft,[grant],
  {allowedOperations:operations});
 const signed=signAuthorityOnlyGrant({authorization,engineerDid:did,
  keyId,privateKeyPem,issuedAt:"2026-11-05T07:00:00Z",
  expiresAt:"2026-11-05T09:00:00Z",allowedOperations:operations});
 await fixture(async({session,approvals,taskJournal,childJournal,
  gatewayTaskJournal,gatewaySessionStore,gatewayChildJournal,
  sequentialEffectJournal})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask({
   ...nextTask(),permissions:[grant]
  });
  await coordinator.registerTask({
   ...nextTask("frontend",2,"task-frontend"),
   permissions:[{resource:file,operation:"read_file"}]
  });
  const issuer=new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:nativeChildPort([]),
   journal:childJournal,nowMs:()=>nowMs
  });
  await issuer.issueForRegisteredTask("task-backend",
   params("urn:r301:child","917",600));
  const reads:string[]=[];
  const observer=new TrustedAuthorityOnlyCompletionObserver({
   async readVerifiedCompletion(expected){
    reads.push(expected.request_id);
    if(!["request-r301-1","request-r301-2"].includes(expected.request_id))
     throw Error("unknown prepared request");
    return {...expected,status:"owner_verified_provider_result" as const,
     evidence_sha256:(expected.request_id.endsWith("-1")?"c":"d").repeat(64),
     completed_at_ms:nowMs};
   }
  });
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,childJournal:gatewayChildJournal,
   sequentialEffectJournal,completionObserver:observer,
   nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-backend","runtime-r301-be","backend");
  await gate.bindTrustedTask("task-frontend","runtime-r301-fe","frontend");
  await gate.enrollTrustedIssuedChild("task-backend","runtime-r301-be",issuer);
  const frontRequest={
   task_id:"runtime-r301-fe",agent_role:"frontend",
   tool:"read_file",arguments:{branch,path:"apps/backend/user.ts"}
  } as const;
  assert.throws(()=>gate.preflightCanonicalRequest(frontRequest),
   /dependency completion not yet Gateway-attested/);
  const begin=await gate.beginTrustedSequentialReadTask(
   "task-backend","runtime-r301-be",2);
  assert.equal(begin.total_effects,2);
  assert.equal(begin.gateway_execution_authorized,false);
  await assert.rejects(gate.beginTrustedSequentialReadTask(
   "task-backend","runtime-r301-be",3),/invalid, repeated/);
  const store=new InMemoryRequestStore(),audit=new InMemoryAuditSink();
  const prepare=(id:string,path:string)=>prepareAuthorization({
   task_id:"runtime-r301-be",agent_role:"backend",tool:"read_file",
   arguments:{branch,path}
  },{audience:"cloud-access-gateway",request_ttl_ms:120000,
    repository:repo},
   {store,audit,authorityOnlyAdmissions:gate,nowMs:()=>nowMs,
    requestId:()=>id,challenge:()=>"challenge-"+id});
  const p1=prepare("request-r301-1","apps/backend/user.ts");
  const p2=prepare("request-r301-2","apps/backend/nested/second.ts");
  const rec1=store.get(p1.request_id)!,rec2=store.get(p2.request_id)!;
  const first=await gate.stageTrustedSequentialReadEffect(rec1);
  assert.equal(first.sequence,1);
  await assert.rejects(gate.stageTrustedSequentialReadEffect(rec2),
   /sequential read lacks trusted/);
  await assert.rejects(gate.finalizeTrustedSequentialReadTask(
   "task-backend","runtime-r301-be"),/incomplete or ambiguous/);
  const observed1=await gate.attestTrustedSequentialReadEffect(
   "task-backend","runtime-r301-be");
  assert.equal(observed1.sequence,1);
  assert.equal(observed1.gateway_execution_authorized,false);
  assert.equal(gate.stagedCompletedTaskCount,0);
  assert.throws(()=>gate.preflightCanonicalRequest(frontRequest),
   /dependency completion not yet Gateway-attested/);
  const second=await gate.stageTrustedSequentialReadEffect(rec2);
  assert.equal(second.sequence,2);
  await gate.attestTrustedSequentialReadEffect("task-backend","runtime-r301-be");
  assert.deepEqual(reads,["request-r301-1","request-r301-2"]);
  assert.equal(gate.stagedCompletedTaskCount,0);
  const final=await gate.finalizeTrustedSequentialReadTask(
   "task-backend","runtime-r301-be");
  assert.equal(final.total_effects,2);
  assert.equal(final.gateway_execution_authorized,false);
  assert.equal(gate.stagedCompletedTaskCount,1);
  assert.equal(gate.preflightCanonicalRequest(frontRequest).status,
   "gateway_permission_preflight_only");
  await assert.rejects(gate.finalizeTrustedSequentialReadTask(
   "task-backend","runtime-r301-be"),/incomplete or ambiguous/);
  await assert.rejects(gate.attestTrustedTaskCompletion(
   "task-backend","runtime-r301-be"),/sequential Task completion/);
  assert.throws(()=>gate.assertExecutionReady(),/unavailable/);
 },signed);
});


test("signed update_file Task pins HEAD/blob and reserves immutable intent WITHOUT a Gitea write",async()=>{
 await fixture(async({session,approvals,taskJournal,childJournal,
  gatewayTaskJournal,gatewaySessionStore,gatewayChildJournal})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask({
   ...nextTask(),permissions:[{resource:file,operation:"update_file"}]
  });
  const issuer=new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:nativeChildPort([]),
   journal:childJournal,nowMs:()=>nowMs
  });
  await issuer.issueForRegisteredTask("task-backend",
   params("urn:r302:update-child","921",600));
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,childJournal:gatewayChildJournal,
   nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-backend","runtime-r302","backend");
  await gate.enrollTrustedIssuedChild("task-backend","runtime-r302",issuer);
  const store=new InMemoryRequestStore(),audit=new InMemoryAuditSink();
  const content="export const accountSuspended = true;\\n";
  const prepared=prepareAuthorization({
   task_id:"runtime-r302",agent_role:"backend",tool:"update_file",
   arguments:{branch,path:"apps/backend/user.ts",content}
  },{audience:"cloud-access-gateway",request_ttl_ms:120000,repository:repo},
  {store,audit,nowMs:()=>nowMs,requestId:()=>"request-r302",
   challenge:()=>"challenge-r302",authorityOnlyAdmissions:gate});
  const record=store.get(prepared.request_id)!;
  const oldContent="export const accountSuspended = false;\\n";
  const blob="b".repeat(40);
  let head=hash,reads=0,writes=0;
  const client=new GiteaClient({
   baseUrl:"http://gitea.local:3000",
   token:"private-r302-readonly",
   owner:"thesis",repository:"sample-app",
   fetchFn:(async(url:URL|string,init?:RequestInit)=>{
    const u=new URL(String(url));
    if(init?.method!=="GET"){writes++;throw Error("unexpected Gitea mutation");}
    reads++;
    assert.equal((init.headers as Record<string,string>).authorization,
     "token private-r302-readonly");
    if(u.pathname.endsWith("/branches/feature%2Fsample-change"))
     return new Response(JSON.stringify({name:branch,commit:{id:head}}));
    if(u.pathname.endsWith("/contents/apps/backend/user.ts")){
     assert.equal(u.searchParams.get("ref"),hash);
     return new Response(JSON.stringify({
      type:"file",path:"apps/backend/user.ts",encoding:"base64",
      content:Buffer.from(oldContent).toString("base64"),
      size:Buffer.byteLength(oldContent),sha:blob,last_commit_sha:hash
     }));
    }
    throw Error("unexpected Gitea endpoint "+u.pathname);
   }) as typeof fetch
  });
  const privateRoot=await mkdtemp(join(tmpdir(),"r302-intent-"));
  const directory=join(privateRoot,"owner");
  try{
   await mkdir(directory,{mode:0o700});
   const journal=new DurableAuthorityOnlyGiteaMutationIntentJournal(directory);
   const stager=new TrustedAuthorityOnlyGiteaMutationPreflight({
    admissions:gate,giteaClient:client,journal,
    repository:"thesis/sample-app",branch,nowMs:()=>nowMs
   });
   await assert.rejects(stager.stageUpdate(record,"c".repeat(40)),
    /owner-pinned HEAD changed/);
   assert.equal((await readdir(directory)).length,0);
   head="c".repeat(40);
   await assert.rejects(stager.stageUpdate(record,hash),
    /owner-pinned HEAD changed/);
   head=hash;
   const result=await stager.stageUpdate(record,hash);
   assert.equal(result.provider_write_authorized,false);
   assert.equal(result.status,"gitea_update_intent_reserved_without_execution");
   assert.equal(result.intent.expected_head_sha,hash);
   assert.equal(result.intent.expected_blob_sha,blob);
   assert.equal(result.intent.credential_id,"urn:r302:update-child");
   assert.equal(result.intent.request_fingerprint,record.request_fingerprint);
   assert.match(result.intent.next_content_sha256,/^[a-f0-9]{64}$/u);
   assert.ok(reads>=4);
   assert.equal(writes,0);
   const entries=await readdir(directory);
   assert.equal(entries.length,1);
   const stored=await readFile(join(directory,entries[0]),"utf8");
   assert.equal(stored.includes(content),false);
   assert.equal(stored.includes(oldContent),false);
   assert.equal(stored.includes("provider_write_authorized\":false"),true);
   await assert.rejects(stager.stageUpdate(record,hash),/EEXIST/u);
   const restarted=new TrustedAuthorityOnlyGiteaMutationPreflight({
    admissions:gate,giteaClient:client,
    journal:new DurableAuthorityOnlyGiteaMutationIntentJournal(directory),
    repository:"thesis/sample-app",branch,nowMs:()=>nowMs
   });
   await assert.rejects(restarted.stageUpdate(record,hash),/EEXIST/u);
   assert.equal(writes,0);
   assert.throws(()=>gate.assertExecutionReady(),/unavailable/);
  }finally{await rm(privateRoot,{recursive:true,force:true});}
 });
});

test("unbound mutation and caller-supplied HEAD fail before any provider I/O",async()=>{
 await fixture(async({session,approvals,taskJournal,gatewayTaskJournal,
  gatewaySessionStore})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:registry,nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask(nextTask());
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-backend","runtime-r302-deny","backend");
  assert.throws(()=>prepareAuthorization({
   task_id:"runtime-r302-deny",agent_role:"backend",
   tool:"update_file",
   arguments:{branch,path:"apps/backend/user.ts",content:"test"}
  },{audience:"cloud-access-gateway",request_ttl_ms:120000,repository:repo},
  {store:new InMemoryRequestStore(),audit:new InMemoryAuditSink(),
   nowMs:()=>nowMs,authorityOnlyAdmissions:gate}),
   /not in exact signed Task grant/);
  assert.throws(()=>prepareAuthorization({
   task_id:"runtime-r302-deny",agent_role:"backend",tool:"read_file",
   arguments:{branch,path:"apps/backend/user.ts"},
   expected_head_sha:hash
  },{audience:"cloud-access-gateway",request_ttl_ms:120000,repository:repo},
  {store:new InMemoryRequestStore(),audit:new InMemoryAuditSink(),
   nowMs:()=>nowMs,authorityOnlyAdmissions:gate}),
  /caller-supplied|unexpected|exactly|schema|forbidden|not allowed/i);
 });
});


test("Test Agent may reserve only exact native Child-signed Runner profile and immutable Gitea SHA; Docker remains denied",async()=>{
 const permission={
  resource:root+"/branches/feature%2Fsample-change",
  operation:"run_tests"
 };
 const draft={schema_version:"1.0.0",session_id:sessionId,
  repository:{...repo},branch,base_revision:hash,requirement,
  requested_permissions:[permission]};
 const grant=selectAuthorityOnlyGrant(draft,[permission],
  {allowedOperations:operations});
 const signed=signAuthorityOnlyGrant({
  authorization:grant,engineerDid:did,keyId,privateKeyPem,
  issuedAt:"2026-11-05T07:00:00Z",
  expiresAt:"2026-11-05T09:00:00Z",
  allowedOperations:operations
 });
 await fixture(async({session,approvals,taskJournal,childJournal,
  gatewayTaskJournal,gatewaySessionStore,gatewayChildJournal})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:{...registry,test:{
    ...registry.test,capabilities:["run_tests"]
   }},nowMs:()=>nowMs
  });
  await coordinator.activate();
  const registered=await coordinator.registerTask({
   ...nextTask("test",1,"task-r303"),
   permissions:[permission]
  });
  assert.equal(registered.agent_id,"test");
  const native=new TrustedAuthorityOnlyChildIssuer({
   coordinator,nativeCryptoPort:nativeChildPort([]),
   journal:childJournal,nowMs:()=>nowMs
  });
  const child=await native.issueForRegisteredTask("task-r303",
   params("urn:r303:test-child","934",600));
  assert.deepEqual(child.permissions,[permission]);
  const gate=new TrustedAuthorityOnlyGatewayAdmissions({
   repository:repo,engineerDid:did,coordinator,approvals,
   operationalSessionStore:gatewaySessionStore,
   taskJournal:gatewayTaskJournal,childJournal:gatewayChildJournal,
   nowMs:()=>nowMs
  });
  await gate.activate(sessionId,hash);
  await gate.bindTrustedTask("task-r303","runtime-r303","test");
  await gate.enrollTrustedIssuedChild("task-r303","runtime-r303",native);
  const store=new InMemoryRequestStore(),audit=new InMemoryAuditSink();
  const prepared=prepareAuthorization({
   task_id:"runtime-r303",agent_role:"test",
   tool:"run_tests",arguments:{branch,profile:"poc-default"}
  },{audience:"cloud-access-gateway",request_ttl_ms:120000,
    repository:repo},
   {store,audit,nowMs:()=>nowMs,requestId:()=>"request-r303",
    challenge:()=>"challenge-r303",authorityOnlyAdmissions:gate});
  const record=store.get(prepared.request_id)!;
  let head=hash,reads=0,runnerPosts=0;
  const client=new GiteaClient({
   baseUrl:"http://gitea.local:3000",token:"test-owner-read",
   owner:"thesis",repository:"sample-app",
   fetchFn:(async(raw:URL|string,init?:RequestInit)=>{
    if(init?.method!=="GET"){runnerPosts++;throw Error("forbidden provider call");}
    reads++;
    const u=new URL(String(raw));
    assert.equal((init.headers as Record<string,string>).authorization,
     "token test-owner-read");
    assert.ok(u.pathname.endsWith("/branches/feature%2Fsample-change"));
    return new Response(JSON.stringify({
     name:branch,commit:{id:head}
    }));
   }) as typeof fetch
  });
  const tmp=await mkdtemp(join(tmpdir(),"r303-gateway-owner-"));
  const dir=join(tmp,"runner");
  try{
   await mkdir(dir,{mode:0o700});
   const journal=new DurableAuthorityOnlyRunnerIntentJournal(dir);
   const preflight=new TrustedAuthorityOnlyRunnerPreflight({
    admissions:gate,giteaClient:client,journal,
    repository:"thesis/sample-app",branch,nowMs:()=>nowMs
   });
   await assert.rejects(preflight.stageRunner(record,"d".repeat(40)),
    /Gitea Test branch changed/);
   assert.equal((await readdir(dir)).length,0);
   head="d".repeat(40);
   await assert.rejects(preflight.stageRunner(record,hash),
    /Gitea Test branch changed/);
   head=hash;
   const staged=await preflight.stageRunner(record,hash);
   assert.equal(staged.intent.expected_head_sha,hash);
   assert.equal(staged.intent.credential_id,child.credential_id);
   assert.equal(staged.intent.runner_profile,"poc-default");
   assert.equal(staged.runner_execution_authorized,false);
   assert.ok(reads>=4);
   assert.equal(runnerPosts,0);
   await journal.assertReserved(staged.intent);
   const shadow={...record};
   assert.throws(()=>preflight.getReservedIntent(shadow),
    /no protected owner-pinned/);
   assert.equal(preflight.getReservedIntent(record),staged.intent);
   await assert.rejects(preflight.stageRunner(record,hash),/EEXIST/);
   await journal.reserveAttempt(staged.intent);
   await assert.rejects(journal.reserveAttempt(staged.intent),/EEXIST/);
   assert.equal(runnerPosts,0);
   assert.throws(()=>gate.assertExecutionReady(),/unavailable/);
  }finally{await rm(tmp,{recursive:true,force:true});}
 },signed);
});


test("Orchestrator cannot receive a self-delegated Child",async()=>{
 await fixture(async({session,approvals,taskJournal,childJournal})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
   sessionId,engineer:session,approvals,journal:taskJournal,
   trustedAgentRegistry:{...registry,orchestrator:{
    did:"did:example:orchestrator",card_ref:"trusted:orchestrator",
    capabilities:["read_file","create_pull_request"]}},nowMs:()=>nowMs
  });
  await coordinator.activate();
  await coordinator.registerTask({...nextTask(),agent_id:"orchestrator"});
  const calls:ExactTrustedChildIssuance[]=[];
  const issuer=new TrustedAuthorityOnlyChildIssuer({coordinator,
   nativeCryptoPort:nativeChildPort(calls),journal:childJournal,nowMs:()=>nowMs});
  await assert.rejects(issuer.issueForRegisteredTask("task-backend",
   params("urn:r3533:non-pr-child","3533",600)),/Task does not match live Engineer authority/);
  assert.equal(calls.length,0);
 });
});

test("root PR fence remains separate from specialist Child flights",async()=>{
 await fixture(async({effectFenceJournal})=>{
  const flight={session_id:sessionId,authority_digest:"a".repeat(64),
   root_credential_id:operational.credential_id,credential_id:operational.credential_id,
   task_id:"task-root-pr",runtime_task_id:"runtime-root-pr",epoch:1,
   request_id:"request-root-pr",request_fingerprint:"b".repeat(64)};
  const completion={...flight,evidence_sha256:"c".repeat(64),completed_at_ms:nowMs};
  await assert.rejects(effectFenceJournal.reserveFlight(flight),/invalid pinned/);
  await assert.rejects(effectFenceJournal.reserveRootPullRequestFlight({
   ...flight,credential_id:"urn:child:cannot-be-root"}),/invalid pinned/);
  await assert.rejects(effectFenceJournal.reserveRootPullRequestCompletion(completion),
   /no matching crash-durable/);
  await effectFenceJournal.reserveRootPullRequestFlight(flight);
  await assert.rejects(effectFenceJournal.reserveFlight(flight),/invalid pinned/);
  await assert.rejects(effectFenceJournal.reserveCompletion(completion),/invalid pinned/);
  await assert.rejects(effectFenceJournal.reserveRootPullRequestCompletion({
   ...completion,request_fingerprint:"d".repeat(64)}),/no matching crash-durable/);
  await assert.rejects(effectFenceJournal.reserveRootBranchCompletion(completion),/no matching crash-durable/);
  await effectFenceJournal.reserveRootPullRequestCompletion(completion);
  await assert.rejects(effectFenceJournal.reserveRootPullRequestFlight(flight),/EEXIST/);
  await assert.rejects(effectFenceJournal.reserveRootPullRequestCompletion(completion),/EEXIST/);
 });
});

test("even a signed Orchestrator PR grant cannot issue an Orchestrator Child",async()=>{
 const permission={resource:root,operation:"create_pull_request"};
 const draft={schema_version:"1.0.0",session_id:sessionId,
  repository:{...repo},branch,base_revision:hash,requirement,
  requested_permissions:[permission]};
 const authorization=selectAuthorityOnlyGrant(draft,[permission],{allowedOperations:operations});
 const receipt=signAuthorityOnlyGrant({authorization,engineerDid:did,keyId,privateKeyPem,
  issuedAt:"2026-11-05T07:00:00Z",expiresAt:"2026-11-05T09:00:00Z",allowedOperations:operations});
 await fixture(async({session,approvals,taskJournal,childJournal})=>{
  await session.startPlanning(preliminary);
  await session.approveAndIssueOperationalRoot(operational);
  const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({sessionId,engineer:session,
   approvals,journal:taskJournal,trustedAgentRegistry:{...registry,orchestrator:{
    did:"did:example:orchestrator",card_ref:"trusted:orchestrator",
    capabilities:["create_pull_request"]}},nowMs:()=>nowMs});
  await coordinator.activate();
  await coordinator.registerTask({...nextTask(),agent_id:"orchestrator",permissions:[permission]});
  const calls:ExactTrustedChildIssuance[]=[];
  const issuer=new TrustedAuthorityOnlyChildIssuer({coordinator,nativeCryptoPort:nativeChildPort(calls),
   journal:childJournal,nowMs:()=>nowMs});
  await assert.rejects(issuer.issueForRegisteredTask("task-backend",
   params("urn:r3538:self-pr-child","3538",600)),/Task does not match live Engineer authority/);
  assert.equal(calls.length,0);
 },receipt);
});

// The verifier/provider responses below are explicit offline fixtures, not native proof.
import {TrustedAuthorityOnlyBranchExecutor} from '../../../apps/gateway/src/trusted-authority-only-branch-executor.ts';
import {DirectCoreRustVerifier} from '../../../apps/gateway/src/direct-core-verifier.ts';
import {OpaPolicyClient} from '../../../apps/gateway/src/policy-client.ts';
/** Test default: the sample repository test-source profile. */
class TrustedAuthorityOnlyGatewayAdmissions extends TrustedAuthorityOnlyGatewayAdmissionsBase{constructor(c){super({projectTestSourceProfile:SAMPLE_TEST_SOURCES,...c});}
 get projectTestSourceProfile(){return super.projectTestSourceProfile??SAMPLE_TEST_SOURCES;}}
for(const mode of ['pass','no-stage','foreign-root','child-depth','opa-denied','vp-denied',
 'main-moved','existing-branch','post-lost','wrong-post-sha','reader-moved','generic-completion']){
 test('original root branch through canonical Gateway '+mode,async()=>{
  await fixture(async({session,approvals,taskJournal,gatewayTaskJournal,gatewaySessionStore,
   gatewayChildJournal,effectFenceJournal})=>{
   await session.startPlanning(preliminary);await session.approveAndIssueOperationalRoot(operational);
   const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({sessionId,engineer:session,
    approvals,journal:taskJournal,trustedAgentRegistry:{...registry,orchestrator:{
     did:'did:example:orchestrator',card_ref:'trusted:orchestrator',capabilities:['create_branch']}},
    nowMs:()=>nowMs});
   await coordinator.activate();
   await coordinator.registerTask({...nextTask(),agent_id:'orchestrator',permissions:[pairs[0]!]});
   const gate=new TrustedAuthorityOnlyGatewayAdmissions({repository:repo,engineerDid:did,
    coordinator,approvals,operationalSessionStore:gatewaySessionStore,taskJournal:gatewayTaskJournal,
    childJournal:gatewayChildJournal,effectFenceJournal,nowMs:()=>nowMs});
   await gate.activate(sessionId,hash);
   await gate.bindTrustedTask('task-backend','runtime-branch','orchestrator');
   let posts=0,exists=mode==='existing-branch',head=hash,main=hash,readerGets=0;
   const makeClient=(reader=false)=>new GiteaClient({baseUrl:'http://gitea.local:3000',
    token:reader?'independent-reader':'writer',owner:repo.owner,repository:repo.repository,
    fetchFn:(async(raw:URL|string,init?:RequestInit)=>{
     const path=new URL(String(raw)).pathname;
     if(reader){readerGets++;assert.equal(init?.method??'GET','GET');}
     if(init?.method==='POST'){
      posts++;
      assert.deepEqual(JSON.parse(String(init.body)),{new_branch_name:branch,old_ref_name:hash});
      exists=true;
      if(mode==='post-lost')throw Error('lost provider response');
      return Response.json({name:branch,commit:{id:mode==='wrong-post-sha'?'f'.repeat(40):hash}});
     }
     if(path.endsWith('/branches/main'))return Response.json({name:'main',commit:{id:main}});
     assert.ok(path.endsWith('/branches/feature%2Fsample-change'));
     if(!exists)return Response.json({message:'not found'},{status:404});
     return Response.json({name:branch,commit:{id:head}});
    }) as typeof fetch});
   const client=makeClient(),reader=makeClient(true);
   const executor=new TrustedAuthorityOnlyBranchExecutor({admissions:gate,giteaClient:client,
    independentGiteaClient:reader,repository:repo.owner+'/'+repo.repository,nowMs:()=>nowMs});
   assert.equal(executor.pinTask('task-backend','runtime-branch').base_revision,hash);
   assert.throws(()=>executor.pinTask('task-backend','runtime-branch'),/quiescent/);
   const store=new InMemoryRequestStore(),audit=new InMemoryAuditSink();
   const prepared=prepareAuthorization({task_id:'runtime-branch',agent_role:'orchestrator',
    tool:'create_branch',arguments:{branch,base_branch:'main'}},
    {audience:'cloud-access-gateway',request_ttl_ms:120000,repository:repo},
    {store,audit,authorityOnlyAdmissions:gate,nowMs:()=>nowMs,requestId:()=> 'request-root-branch',
     challenge:()=> 'challenge-root-branch'});
   const record=store.get(prepared.request_id)!;
   if(mode==='main-moved'){
    main='e'.repeat(40);await assert.rejects(executor.stage(record),/main revision changed/);
    assert.equal(posts,0);return;
   }
   if(mode!=='no-stage')await executor.stage(record);
   const verifier=new DirectCoreRustVerifier({verify_verifiable_presentation_with_depth_policy:async()=>{
    if(mode==='vp-denied')throw new VerificationRejectedError('fixture denied');
    return JSON.stringify({presenter_id:'did:example:orchestrator',issuer_id:did,
     credential_id:mode==='foreign-root'?'urn:foreign:root':operational.credential_id,
     root_credential_id:operational.credential_id,permissions:[pairs[0]],
     hierarchy_depth:mode==='child-depth'?1:0,expiration:'1900000000000000000'});
   }},Object.fromEntries(['orchestrator','backend','frontend','test'].map(r=>[r,'did:example:'+r])) as
    Record<'orchestrator'|'backend'|'frontend'|'test',string>);
   const policy=new OpaPolicyClient({baseUrl:'http://offline-opa.invalid',fetchFn:(async()=>
    Response.json({result:{allow:mode!=='opa-denied',policy_version:'offline-branch'}})) as typeof fetch});
   const deps={store,audit,verifier,policy,repository:repo,executor:new GiteaExecutor(client),
    authorityOnlyAdmissions:gate,authorityOnlyBranchEnabled:true,authorityOnlyBranchExecutor:executor,
    nowMs:()=>nowMs};
   const request={request_id:prepared.request_id,signed_vp:'offline-root-vp'};
   const denied=['no-stage','foreign-root','child-depth','opa-denied','vp-denied','existing-branch','post-lost','wrong-post-sha'];
   if(denied.includes(mode)){
    await assert.rejects(executeAuthorization(request,deps));
    assert.equal(posts,['post-lost','wrong-post-sha'].includes(mode)?1:0);
   }else{
    const result=await executeAuthorization(request,deps);
    assert.equal(result.execution.tool,'create_branch');assert.equal(posts,1);
    assert.equal(gate.stagedCompletedTaskCount,0);
    assert.throws(()=>executor.assertExecutionResult(record,structuredClone(result.execution)),/not original/);
    if(mode==='reader-moved')head='d'.repeat(40);
    if(mode==='generic-completion'){
     await assert.rejects(gate.attestTrustedTaskCompletion('task-backend','runtime-branch'));
     assert.equal(gate.stagedCompletedTaskCount,0);return;
    }
    if(mode==='reader-moved'){
     await assert.rejects(gate.attestTrustedBranchCompletion('task-backend','runtime-branch',
      executor.createCompletionObserver()),/revision changed/);
     assert.equal(gate.stagedCompletedTaskCount,0);
    }else{
     await gate.attestTrustedBranchCompletion('task-backend','runtime-branch',executor.createCompletionObserver());
     assert.equal(gate.stagedCompletedTaskCount,1);assert.ok(readerGets>=3);
    }
   }
   await assert.rejects(executeAuthorization(request,deps),e=>(e as {code?:string}).code==='replay_detected');
   assert.equal(main,hash);
  });
 });
}

test("VCDM validity: an issued Root that outlives the signed approval is revoked and denied",async()=>{
 await fixture(async({issuer,session,log})=>{
  await session.startPlanning(preliminary);
  // Receipt expires at 09:00:00Z; the credential's own validUntil is 1 ns later.
  issuer.operationalValidUntil="2026-11-05T09:00:00.000000001Z";
  await assert.rejects(session.approveAndIssueOperationalRoot(operational),
   /would outlive approved authority/);
  assert.deepEqual(log.slice(-2),[
   {event:"issue",id:operational.credential_id,permissions:log.at(-2)!.permissions},
   {event:"revoke",id:operational.credential_id}]);
  assert.throws(()=>session.assertLiveOperationalRoot(),/operational root is not active/);
 });
});
test("VCDM validity: the owner deadline is never later than request time plus lifetime",async()=>{
 for(const [validUntil,expected] of [
  // Credential ends later than the owner deadline: the deadline is kept.
  ["2026-11-05T08:00:00.000000000Z","2026-11-05T07:40:00.000Z"],
  // Credential ends earlier (sub-millisecond): floored, never later.
  ["2026-11-05T07:20:00.000999999Z","2026-11-05T07:20:00.000Z"]
 ] as const){
  await fixture(async({issuer,session})=>{
   await session.startPlanning(preliminary);
   issuer.operationalValidUntil=validUntil;
   await session.approveAndIssueOperationalRoot(operational);
   assert.equal(session.assertLiveOperationalRoot().root_expires_at,expected);
  });
 }
});
test("VCDM validity: a Root without canonical validity or with a caller valid_from is refused",async()=>{
 await fixture(async({issuer,session})=>{
  await session.startPlanning(preliminary);
  issuer.operationalValidUntil="2026-11-05T07:40:00Z"; // not canonical
  await assert.rejects(session.approveAndIssueOperationalRoot(operational));
 });
 await fixture(async({session,log})=>{
  await assert.rejects(session.startPlanning({...preliminary,valid_from:"2026-11-05T07:10:00Z"} as never),
   /invalid or stale Engineer root request/);
  assert.deepEqual(log,[]);
 });
});
test("VCDM validity: a signed Child that outlives the Root or lacks canonical validity is refused",async()=>{
 const cases:Array<[string,(request:ExactTrustedChildIssuance)=>Record<string,unknown>]>=[
  // Operational Root deadline is 07:40:00Z (request 07:10 + 1800 s).
  ["beyond root",()=>({validFrom:"2026-11-05T07:10:00.000000000Z",validUntil:"2026-11-05T07:40:00.000000001Z"})],
  ["missing validUntil",()=>({validFrom:"2026-11-05T07:10:00.000000000Z"})],
  ["non-canonical",()=>({validFrom:"2026-11-05T07:10:00Z",validUntil:"2026-11-05T07:20:00Z"})],
  ["inverted",()=>({validFrom:"2026-11-05T07:20:00.000000000Z",validUntil:"2026-11-05T07:15:00.000000000Z"})]
 ];
 for(const [label,validity] of cases){
  await fixture(async({session,approvals,taskJournal,childJournal})=>{
   await session.startPlanning(preliminary);
   await session.approveAndIssueOperationalRoot(operational);
   const coordinator=new TrustedAuthorityOnlyExecutionCoordinator({
    sessionId,engineer:session,approvals,journal:taskJournal,
    trustedAgentRegistry:registry,nowMs:()=>nowMs
   });
   await coordinator.activate();
   await coordinator.registerTask(nextTask());
   const calls:ExactTrustedChildIssuance[]=[];
   const child=new TrustedAuthorityOnlyChildIssuer({
    coordinator,journal:childJournal,nowMs:()=>nowMs,
    nativeCryptoPort:nativeChildPort(calls,request=>({
     id:request.credential_id,issuer:"did:example:orchestrator",...validity(request),
     credentialStatus:request.credential_status,
     credentialSubject:{sub:"did:example:"+request.delegatee,per:structuredClone(request.permissions)}
    }))
   });
   await assert.rejects(child.issueForRegisteredTask("task-backend",
    params("urn:authority:child-validity","305",600)),
    /native Child credential differs from trusted Task/,label);
   assert.equal(calls.length,1,label);
   assert.equal("valid_from" in calls[0]!,false,label);
  });
 }
});
