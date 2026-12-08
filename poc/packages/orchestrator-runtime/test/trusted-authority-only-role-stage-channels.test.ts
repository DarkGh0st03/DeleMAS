import {SAMPLE_TEST_SOURCES} from "../../plan-contracts/test/fixtures/test-sources.mjs";
/**
 * Three physical HMAC staging channels, one Coordinator/root and
 * one owner registry.  The local origin of a stage request is pinned
 * by its socket's owner-issued key, never by A2A or its JSON body.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp,readFile,writeFile,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {randomBytes} from "node:crypto";
import {createServer} from "node:net";
import {startSpecializedAgentServer}
 from "../../agent-runtime/src/server.ts";
import {DeterministicA2AOrchestrator}
 from "../../agent-runtime/src/orchestrator.ts";
import {startTrustedAuthorityOnlySdkA2AOwner}
 from "../src/trusted-authority-only-a2a-owner.ts";
import {TrustedAuthorityOnlyRemoteEffectBootstrap}
 from "../src/trusted-authority-only-remote-effect-bootstrap.ts";
import {TrustedAuthorityOnlyExecutionCoordinator}
 from "../src/trusted-authority-only-execution-coordinator.ts";
import {TrustedAuthorityOnlyChildIssuer}
 from "../src/trusted-authority-only-child-issuer.ts";
import {TrustedAuthorityOnlyGatewayAdmissions as TrustedAuthorityOnlyGatewayAdmissionsBase}
 from "../../../apps/gateway/src/trusted-authority-only-admissions.ts";
import {canonicalFileUri}
 from "../../../apps/gateway/src/canonical.ts";
import {TrustedEffectStagingTaskRegistry}
 from "../../agent-runtime/src/trusted-effect-staging-task-registry.ts";
import {createTrustedEffectAgentBindingServer,connectTrustedOwnerEffectStagingClient}
 from "../../agent-runtime/src/trusted-effect-staging-unix-ipc.ts";
/** Test default: the sample repository test-source profile. */
class TrustedAuthorityOnlyGatewayAdmissions extends TrustedAuthorityOnlyGatewayAdmissionsBase{constructor(c){super({projectTestSourceProfile:SAMPLE_TEST_SOURCES,...c});}
 get projectTestSourceProfile(){return super.projectTestSourceProfile??SAMPLE_TEST_SOURCES;}}

const roles=["backend","frontend","test"] as const;
type Role=(typeof roles)[number];
const branch="feature/sample-change";
const taskId="r333-backend-task",runtimeTaskId="dispatch_"+"Z".repeat(22);
const file="apps/backend/src/users/account.ts";
const repository={authority:"gitea.local",owner:"thesis",repository:"sample-app"};
const permission={resource:canonicalFileUri(repository,branch,file),
 operation:"update_file" as const};
const root={
 session_id:"r333-session",repository,branch,
 authority_digest:"a".repeat(64),root_credential_id:"r333-root",
 base_revision:"b".repeat(40),requirement_sha256:"c".repeat(64),
 engineer_did:"did:example:engineer",
 expires_at:new Date(Date.now()+180000).toISOString(),
 root_expires_at:new Date(Date.now()+180000).toISOString(),
 root_permissions:[permission]
};
const row={
 status:"task_registered_preflight_only" as const,
 session_id:root.session_id,task_id:taskId,epoch:1,agent_id:"backend",
 agent_did:"did:example:backend-agent",card_ref:"trusted:backend",
 depends_on:[],permissions:[permission],
 root_credential_id:root.root_credential_id,
 authority_digest:root.authority_digest,
 execution_authorized:false as const,child_credential_issued:false as const,
 gateway_registered:false as const
};
const child={
 status:"native_child_response_verified_staged" as const,
 session_id:root.session_id,task_id:taskId,epoch:1,
 agent_id:"backend",agent_did:row.agent_did,
 root_credential_id:root.root_credential_id,
 credential_id:"urn:r333:child:backend",
 authority_digest:root.authority_digest,permissions:[permission],
 status_list_credential:"https://issuer.invalid/r333",
 status_list_index:"3",
 expires_at:new Date(Date.now()+180000).toISOString(),
 gateway_execution_authorized:false as const
};
const gatewayProof={
 status:"gateway_owner_child_task_preflight_only" as const,
 task_id:taskId,runtime_task_id:runtimeTaskId,agent_id:"backend",
 agent_did:row.agent_did,credential_id:child.credential_id,
 authority_digest:root.authority_digest,
 gateway_execution_authorized:false as const
};
const task=()=>({
 task_id:"r333-a2a-task",context_id:"r333-context",
 role:"backend" as const,trusted_gateway_task_id:runtimeTaskId,
 subtask:{subtask_id:taskId,branch,
  instruction:"Change one owner approved Backend file",
  relevant_paths:[file],approved_file_permissions:[{
   path:file,operation:"update_file" as const
  }],approved_run_tests:false},
 delegation_evidence:{credential:"R333_FIXTURE_NOT_A_NATIVE_DC",
  credential_id:child.credential_id,presenter_id:child.agent_did}
});
async function setup(extra=false){
 const activeRoles=extra?[...roles,"reviewer"] as const:roles;
 const readOnly=extra?{...permission,operation:"read_file" as const}:permission;
 const reviewerDid="did:example:reviewer-agent";
 const rootFor=extra?{...root,root_permissions:[readOnly]}:root;
 const rowFor=extra?{...row,agent_id:"reviewer",agent_did:reviewerDid,
  permissions:[readOnly]}:row;
 const childFor=extra?{...child,agent_id:"reviewer",agent_did:reviewerDid,
  permissions:[readOnly]}:child;
 const receiptFor=extra?{...gatewayProof,agent_id:"reviewer",agent_did:reviewerDid}:gatewayProof;
 const dir=await mkdtemp(join(tmpdir(),"r333-"));
 const stageChannels={} as Record<string,{socketPath:string;secretFile:string}>;
 const agentBindingChannels={} as Record<string,{socketPath:string;secretFile:string}>;
 const registries={} as Record<string,TrustedEffectStagingTaskRegistry>;
 const bindServers:Awaited<ReturnType<typeof createTrustedEffectAgentBindingServer>>[]=[];
 let host:TrustedAuthorityOnlyRemoteEffectBootstrap|undefined;
 const coord=Object.assign(Object.create(
  TrustedAuthorityOnlyExecutionCoordinator.prototype),{
   assertTrustedGatewayAuthorityBinding:()=>rootFor,
   assertTrustedGatewayRegisteredTask:()=>rowFor
  });
 Object.defineProperty(coord,"phase",{value:"active"});
 const issuer=Object.assign(Object.create(
  TrustedAuthorityOnlyChildIssuer.prototype),{
   assertTrustedIssuedChild:()=>childFor,
  takeTrustedIssuedChildCredential:()=>({
   id:childFor.credential_id,
   credentialSubject:{sub:rowFor.agent_did,per:rowFor.permissions},
   proof:{type:"offline-stub-NEVER-a-native-signature"}
  })
  });
 const gateway=Object.assign(Object.create(
  TrustedAuthorityOnlyGatewayAdmissions.prototype),{
   assertTrustedOwnerRemoteEffectBinding:()=>receiptFor
  });
 Object.defineProperty(gateway,"phase",{value:"active"});
 try{
  for(const role of activeRoles){
   const sc={socketPath:join(dir,role+"-stage.sock"),
    secretFile:join(dir,role+"-stage.hex")};
   const bc={socketPath:join(dir,role+"-bind.sock"),
    secretFile:join(dir,role+"-bind.hex")};
   stageChannels[role]=sc;agentBindingChannels[role]=bc;
   for(const p of [sc.secretFile,bc.secretFile])
    await writeFile(p,randomBytes(32).toString("hex")+"\n",
     {mode:0o600,flag:"wx"});
  }
  const config={
   coordinator:coord,childIssuer:issuer,gateway,
   agentBindingChannels,stageChannels
  };
  const startBind=async()=>{
   for(const role of activeRoles){
    const reg=new TrustedEffectStagingTaskRegistry({projectTestSourceProfile:SAMPLE_TEST_SOURCES});
    registries[role]=reg;
    const ownerStageClient=await connectTrustedOwnerEffectStagingClient(
     stageChannels[role]
    );
    const bindServer=await createTrustedEffectAgentBindingServer({
     ...agentBindingChannels[role],registry:reg,
     ownerStageClient,expectedRole:role
    });
    bindServers.push(bindServer);
    await bindServer.start();
   }
  };
  const close=async()=>{
   await host?.close();
   await Promise.allSettled(bindServers.reverse().map(b=>b.close()));
   await rm(dir,{recursive:true,force:true});
  };
  return {dir,stageChannels,agentBindingChannels,registries,
   activeRoles,config,coord,issuer,gateway,startBind,start:async()=>host=await
    TrustedAuthorityOnlyRemoteEffectBootstrap.start(config as never),
   close
  };
 }catch(error){
  await Promise.allSettled(bindServers.map(s=>s.close()));
  await rm(dir,{recursive:true,force:true});
  throw error;
 }
}
test("Backend can stage once through its own HMAC socket; Frontend/Test authenticated stages deny without burning Backend slot",async()=>{
 const f=await setup();
 try{
  await f.startBind();
  const host=await f.start();
  const stages=Object.fromEntries(await Promise.all(roles.map(
   async role=>[role,await connectTrustedOwnerEffectStagingClient(
    f.stageChannels[role])]))) as Record<Role,
     Awaited<ReturnType<typeof connectTrustedOwnerEffectStagingClient>>>;
  const calls:string[]=[];
  const requestId="req_12345678-1234-4123-8123-1234567890ab";
  const result=await host.dispatchApprovedTask({
   taskId,runtimeTaskId,
   effectStager:{stage:async id=>{calls.push(id);}},
   dispatch:async()=>{
    for(const wrong of ["frontend","test"] as const){
     await assert.rejects(stages[wrong].stage(runtimeTaskId,requestId),
      /Authenticated private effect operation denied/u);
     assert.deepEqual(calls,[]);
    }
    const wrongKey=await connectTrustedOwnerEffectStagingClient({
     socketPath:f.stageChannels.backend.socketPath,
     secretFile:f.stageChannels.frontend.secretFile
    });
    await assert.rejects(wrongKey.stage(runtimeTaskId,requestId),
     /Authenticated private effect operation denied/u);
    const selected=f.registries.backend.selectFor(task());
    assert.deepEqual(await selected.stage(requestId),
     {provider_write_authorized:false});
    return {status:"bound-without-provider-authority"};
   }
  });
  assert.deepEqual(result,{status:"bound-without-provider-authority"});
  assert.deepEqual(calls,[requestId]);
  await assert.rejects(stages.backend.stage(runtimeTaskId,requestId),
   /Authenticated private effect operation denied/u);
  assert.deepEqual(calls,[requestId]);
 }finally{await f.close();}
});
test("startup rejects reused staging HMAC keys before it opens any staging socket",async()=>{
 const f=await setup();
 try{
  await writeFile(f.stageChannels.frontend.secretFile,
   await readFile(f.stageChannels.backend.secretFile));
  await assert.rejects(f.start(),
   /all role-pinned stage and bind HMAC keys must differ/u);
  // Wrong-key startup has no partially opened listener or effect slot.
  await assert.rejects(connectTrustedOwnerEffectStagingClient(
   f.stageChannels.backend).then(x=>x.stage(runtimeTaskId,"r333-no")),
   /ENOENT|connect ENOENT|private effect/u);
 }finally{await f.close();}
});
test("cannot downgrade three-role staging to a partially specified shared socket",async()=>{
 const f=await setup();
 try{
  await f.startBind();
  await assert.rejects(
   TrustedAuthorityOnlyRemoteEffectBootstrap.start({
    ...f.config,stageSocketPath:f.stageChannels.backend.socketPath,
    stageSecretFile:f.stageChannels.backend.secretFile
   } as never),
   /exactly one legacy stage or three role-pinned stage/u);
  await assert.rejects(
   TrustedAuthorityOnlyRemoteEffectBootstrap.start({
    ...f.config,stageChannels:{backend:f.stageChannels.backend}
   } as never),
   /exactly one legacy stage or three role-pinned stage/u);
 }finally{await f.close();}
});

test("Owner-provisioned fourth read-only specialist has a distinct signed HMAC route",async()=>{
 const f=await setup(true);
 try{
  await f.startBind();
  const owner=await f.start();
  const foreign=await connectTrustedOwnerEffectStagingClient(f.stageChannels.backend);
  const nativeRead=await connectTrustedOwnerEffectStagingClient(f.stageChannels.reviewer);
  let staged=0;
  const requestId="req_reviewer_native_read";
  const result=await owner.dispatchApprovedTask({
   taskId,runtimeTaskId,
   effectStager:{stage:async id=>{
    assert.equal(id,requestId);
    staged++;
    return {provider_write_authorized:false};
   }},
   dispatch:async()=>{
    await assert.rejects(foreign.stage(runtimeTaskId,requestId),
     /Authenticated private effect operation denied/u);
    assert.equal(staged,0);
    const original=task();
    const context={...original,role:"reviewer",
     subtask:{...original.subtask,approved_file_permissions:[
      {path:file,operation:"read_file" as const}
     ]},
     delegation_evidence:{...original.delegation_evidence,
      presenter_id:"did:example:reviewer-agent"}
    };
    const selected=f.registries.reviewer.selectFor(context as never);
    assert.deepEqual(await selected.stage(requestId),
     {provider_write_authorized:false});
    await assert.rejects(nativeRead.stage(runtimeTaskId,requestId),
     /Authenticated private effect operation denied/u);
    return {bound:"reviewer",attestedProviderEffect:false};
   }
  });
  assert.deepEqual(result,{bound:"reviewer",attestedProviderEffect:false});
  assert.equal(staged,1);
 }finally{await f.close();}
});
test("Extra private binder without the matching per-role staging channel is denied",async()=>{
 const f=await setup(true);
 try{
  const stageChannels={...f.stageChannels};
  delete stageChannels.reviewer;
  await assert.rejects(TrustedAuthorityOnlyRemoteEffectBootstrap.start({
   ...f.config,stageChannels
  } as never),/exactly one legacy stage or three role-pinned stage/u);
 }finally{await f.close();}
});

/**
 * Offline A2A -> Owner Task -> HMAC integration. Unlike the earlier
 * one-shot IPC unit test, this sends an actual HTTP+JSON A2A Task through
 * the protected SDK. Native Root/Child/Gateway are deliberately stubbed;
 * no signature or independent provider completion is claimed here.
 */
async function freeLocalPort():Promise<number>{
 const listener=createServer();
 await new Promise<void>((resolve,reject)=>{
  listener.once("error",reject);
  listener.listen(0,"127.0.0.1",()=>resolve());
 });
 const address=listener.address();
 if(!address||typeof address==="string")throw Error("No TCP port assigned");
 await new Promise<void>((resolve,reject)=>listener.close(error=>
  error?reject(error):resolve()));
 return address.port;
}
test("additional read specialist receives actual SDK A2A Task only after its private HMAC bind",async()=>{
 const f=await setup(true);
 const servers:Awaited<ReturnType<typeof startSpecializedAgentServer>>[]=[];
 let owner:Awaited<ReturnType<typeof startTrustedAuthorityOnlySdkA2AOwner>>|undefined;
 let privateStages=0,served=0,attempted=0;
 const requestId="req_reviewer_read_r453";
 const reviewerDid="did:example:reviewer-agent";
 const sourceSha="d".repeat(40);
 try{
  await f.startBind();
  const endpoints:Record<string,string>={};
  const ports=new Set<number>();
  for(const role of f.activeRoles){
   let port=await freeLocalPort();
   while(ports.has(port))port=await freeLocalPort();
   ports.add(port);
   const server=await startSpecializedAgentServer({
    role,port,host:"127.0.0.1",delegatedAuthorization:true,
    
    ...(role==="reviewer"?{ownerAdditionalCardPin:{
     did:reviewerDid,name:"Owner Read-Only Reviewer",
     skillId:"source-review",capabilities:["read_file"]
    }}:{}),
    taskHandler:async context=>{
     attempted++;
     if(role!=="reviewer")throw Error("wrong specialist received reviewer Task");
     // The A2A metadata alone is NEVER an HMAC or native credential.
     const original=f.registries.reviewer.selectFor(context);
     assert.equal(context.role,"reviewer");
     assert.equal(context.trusted_gateway_task_id,runtimeTaskId);
     assert.equal(context.delegation_evidence.presenter_id,reviewerDid);
     assert.deepEqual(context.subtask.approved_file_permissions,
      [{path:file,operation:"read_file"}]);
     assert.equal(context.subtask.approved_run_tests,false);
     await original.stage(requestId);
     served++;
     return {
      role:"reviewer",summary:"Read-only offline probe completed",
      files_modified:[],files_created:[],branch,
      revision:sourceSha,commit_sha:sourceSha,
      test_outcome:"not_run",errors:[]
     };
    }
   });
   servers.push(server);
   endpoints[role]=server.baseUrl;
  }
  // An externally supplied Task carrying the correct role/DID/Task ID
  // cannot self-register the one-shot native owner binding.
  const rogue=new DeterministicA2AOrchestrator({
   deadlineMs:5000,initialIntervalMs:10,maxIntervalMs:40
  });
  await assert.rejects(rogue.sendProtectedTask({
   agent_base_url:endpoints.reviewer!,
   trusted_gateway_task_id:runtimeTaskId,
   delegation_evidence:{
    credential:"untrusted-not-an-issued-child",credential_id:child.credential_id,
    presenter_id:reviewerDid
   },
   subtask:{subtask_id:taskId,branch,
    instruction:"Attempt a read without the original Owner",
    relevant_paths:[file],
    approved_file_permissions:[{path:file,operation:"read_file"}],
    approved_run_tests:false}
  }),/Protected A2A task ended without completion/u);
  assert.equal(served,0);
  assert.equal(privateStages,0);
  owner=await startTrustedAuthorityOnlySdkA2AOwner({
   ...f.config,agentBaseUrls:endpoints,
   additionalRolePins:{reviewer:{
    did:reviewerDid,name:"Owner Read-Only Reviewer",
    skillId:"source-review",capabilities:["read_file"]
   }},
   a2aPolling:{deadlineMs:5000,initialIntervalMs:10,maxIntervalMs:40}
  } as never);
  assert.equal(owner.verifiedAgentProfiles?.reviewer?.did,reviewerDid);
  assert.deepEqual(owner.verifiedAgentProfiles?.reviewer?.capabilities,["read_file"]);
  const receipt=await owner.dispatchIssuedTask({
   taskId,runtimeTaskId,instruction:"Read the approved source without editing it",
   effectStager:{stagedTool:"read_file",stage:async id=>{
    assert.equal(id,requestId);
    privateStages++;
    return {provider_write_authorized:false};
   }}
  });
  assert.equal(receipt.role,"reviewer");
  assert.equal(receipt.provider_completion_attested,false);
  assert.equal(receipt.status,"a2a_report_not_gateway_completed");
  assert.deepEqual(receipt.artifact.files_modified,[]);
  assert.deepEqual(receipt.artifact.files_created,[]);
  assert.equal(receipt.artifact.test_outcome,"not_run");
  assert.equal(served,1);
  assert.equal(privateStages,1);
  assert.equal(attempted,2,"unbound spoof attempt plus one bound Task");
  // HMAC stage is fenced when the owner dispatch finishes; a later
  // replay, even with the correct socket key, cannot reserve twice.
  const replay=await connectTrustedOwnerEffectStagingClient(
   f.stageChannels.reviewer
  );
  await assert.rejects(replay.stage(runtimeTaskId,requestId),
   /Authenticated private effect operation denied/u);
  assert.equal(privateStages,1);
  await assert.rejects(owner.dispatchIssuedTask({
   taskId,runtimeTaskId,instruction:"Replay Task",effectStager:{
    stagedTool:"read_file",stage:async()=>{throw Error("replay");}
   }
  }),/closed or malformed owner-selected Task/u);
 }finally{
  await owner?.close();
  await Promise.allSettled(servers.reverse().map(server=>server.close()));
  await f.close();
 }
});
