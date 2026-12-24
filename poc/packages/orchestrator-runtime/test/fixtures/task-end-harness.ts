/**
 * How a specialist Task ENDS, on the real path: ADK handler behind the real A2A
 * server and client -> private IPC -> owner stager -> Gateway admissions, over
 * the write-set harness. Simulated, as there: the model, the native VP
 * verification, OPA and Gitea.
 */
import {createHash,randomBytes} from "node:crypto";
import {mkdtemp,mkdir,writeFile,rm} from "node:fs/promises";
import {createServer} from "node:net";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {BaseLlm,type BaseLlmConnection,type LlmRequest,type LlmResponse} from "@google/adk";
import {SAMPLE_TEST_SOURCES} from "../../../plan-contracts/test/fixtures/test-sources.mjs";
import {setup,branch,initialFiles} from "./write-set-harness.ts";
import {createAdkA2ATaskHandler} from "../../../agent-runtime/src/adk-a2a-handler.ts";
import {startSpecializedAgentServer} from "../../../agent-runtime/src/server.ts";
import {DeterministicA2AOrchestrator} from "../../../agent-runtime/src/orchestrator.ts";
import {TrustedEffectStagingTaskRegistry} from "../../../agent-runtime/src/trusted-effect-staging-task-registry.ts";
import {TrustedOwnerEffectStagingRegistry,createTrustedOwnerEffectStagingServer,
 connectTrustedOwnerEffectStagingClient,createTrustedEffectAgentBindingServer,
 connectTrustedEffectAgentBindingClient} from "../../../agent-runtime/src/trusted-effect-staging-unix-ipc.ts";
import {TrustedAuthorityOnlySequentialWriteSetStager}
 from "../../../../apps/gateway/src/trusted-authority-only-sequential-write-set-stager.ts";
import {TrustedAuthorityOnlySequentialReadUpdateStager}
 from "../../../../apps/gateway/src/trusted-authority-only-sequential-read-update-stager.ts";
import {TrustedAuthorityOnlyGiteaMutationPreflight}
 from "../../../../apps/gateway/src/trusted-authority-only-mutation-preflight.ts";
import {DurableAuthorityOnlyGiteaMutationIntentJournal}
 from "../../../../apps/gateway/src/trusted-authority-only-mutation-intent-journal.ts";
import {AuthenticatedGiteaMutationCompletionObserver}
 from "../../../../apps/gateway/src/trusted-authority-only-gitea-mutation-evidence.ts";
import {TrustedAuthorityOnlyGiteaCreatePreflight}
 from "../../../../apps/gateway/src/trusted-authority-only-create-preflight.ts";
import {DurableAuthorityOnlyGiteaCreateIntentJournal}
 from "../../../../apps/gateway/src/trusted-authority-only-create-intent-journal.ts";

export const RT="dispatch_"+"V".repeat(22),role="backend" as const;
export type Call={name:string;args:Record<string,unknown>};
export type Turn=Call[]|string|Error;
export type Kind="read_file"|"read_then_update"|"read_then_create"|"read_then_write_set";
export const read=(path:string):Call=>({name:"read_file",args:{branch,path}});
class Script extends BaseLlm{
 n=0;readonly turns:Turn[];
 constructor(turns:Turn[]){super({model:"scripted-task-end"});this.turns=turns;}
 override async *generateContentAsync(_r:LlmRequest):AsyncGenerator<LlmResponse,void>{
  const t=this.turns[this.n++]??"stopped";
  if(t instanceof Error)throw t;
  yield typeof t==="string"?{content:{role:"model",parts:[{text:t}]}}:
   {content:{role:"model",parts:t.map((c,i)=>({functionCall:{id:`c${this.n}-${i}`,name:c.name,args:c.args}}))}};
 }
 override connect(_r:LlmRequest):Promise<BaseLlmConnection>{return Promise.reject(Error("offline"));}
}
const freePort=async()=>{
 const s=createServer();await new Promise<void>(ok=>s.listen(0,"127.0.0.1",ok));
 const port=(s.address() as {port:number}).port;await new Promise(ok=>s.close(ok));return port;
};

export async function runTask(kind:Kind,permissions:{resource:string;operation:string}[],turns:Turn[],opts:{
 /** The Gateway refuses the write-set at Execute, after it was forwarded. */
 denyExecute?:boolean;
 /** The owner's private channel fails exactly when the end is reported. */
 reportFault?:"closed"|"acknowledgement_lost"|"refused";
 /** Runs before everything is closed. */
 after?:(x:{h:any;native:any;owner:TrustedOwnerEffectStagingRegistry})=>Promise<void>}={}){
 const h=await setup({permissions,runtimeTaskId:RT});
 // Some owner checks read the real clock; the harness has a fixed date.
 const realNow=Date.now;if(kind!=="read_then_write_set")Date.now=()=>h.clock.now;
 const dir=await mkdtemp(join(tmpdir(),"task-end-"));
 const closers:(()=>unknown)[]=[];
 const events:any[]=[],write=process.stdout.write.bind(process.stdout);
 try{
  const sub=async(n:string)=>{const d=join(dir,n);await mkdir(d,{mode:0o700});return d;};
  const nowMs=()=>h.clock.now;
  const common={store:h.store,admissions:h.gate,planTaskId:"task-ws",runtimeTaskId:RT,expectedHeadSha:h.hash,nowMs};
  let native:any;
  // The harness Gateway has no single-flight journal: only the port is simulated.
  if(kind==="read_file")native={stage:async(id:string)=>{if(!h.store.get(id))throw Error("unknown read");return {};}};
  else if(kind==="read_then_write_set")native=await TrustedAuthorityOnlySequentialWriteSetStager.begin({...common,
   batches:h.writeBatches,preflight:h.preflight,observer:h.wsObserver} as never);
  else{
   const o={admissions:h.gate,giteaClient:h.client(),repository:"thesis/sample-app",branch,nowMs};
   native=await TrustedAuthorityOnlySequentialReadUpdateStager.begin({...common,
    mutation:new TrustedAuthorityOnlyGiteaMutationPreflight({...o,
     journal:new DurableAuthorityOnlyGiteaMutationIntentJournal(await sub("mutation"))}),
    mutationObserver:new AuthenticatedGiteaMutationCompletionObserver({directory:await sub("evidence"),
     key:randomBytes(32),repository:o.repository,branch,giteaClient:o.giteaClient,nowMs}),
    ...(kind==="read_then_create"?{createPreflight:new TrustedAuthorityOnlyGiteaCreatePreflight({...o,
     journal:new DurableAuthorityOnlyGiteaCreateIntentJournal(await sub("create"))})}:{})} as never);
  }
  const owner=new TrustedOwnerEffectStagingRegistry();owner.bindTask(RT,native,role);
  const registry=new TrustedEffectStagingTaskRegistry({projectTestSourceProfile:SAMPLE_TEST_SOURCES});
  const bindSecret=join(dir,"b.hex"),stageSecret=join(dir,"s.hex");
  for(const f of [bindSecret,stageSecret])await writeFile(f,randomBytes(32).toString("hex")+"\n",{mode:0o600,flag:"wx"});
  const stageSocket=join(dir,"s.sock"),bindSocket=join(dir,"b.sock");
  const ownerServer=await createTrustedOwnerEffectStagingServer({socketPath:stageSocket,secretFile:stageSecret,
   registry:owner,expectedRole:role});
  await ownerServer.start();closers.push(()=>ownerServer.close());
  const channel=await connectTrustedOwnerEffectStagingClient({socketPath:stageSocket,secretFile:stageSecret});
  const ownerStageClient=opts.reportFault===undefined?channel:{...channel,
   reportNoChange:async(task:string,request:string)=>{
    if(opts.reportFault==="closed")await ownerServer.close();
    // A report for another request: the owner refuses it.
    await channel.reportNoChange(task,opts.reportFault==="refused"?"req-999":request);
    throw Error("acknowledgement lost");
   }};
  const bindServer=await createTrustedEffectAgentBindingServer({socketPath:bindSocket,secretFile:bindSecret,
   registry,ownerStageClient,expectedRole:role});
  await bindServer.start();closers.push(()=>bindServer.close());
  const binder=await connectTrustedEffectAgentBindingClient({projectTestSourceProfile:SAMPLE_TEST_SOURCES,
   socketPath:bindSocket,secretFile:bindSecret});
  const files=permissions.map(x=>({path:x.resource.split("/files/")[1]!,operation:x.operation}));
  await binder.bindTask({runtimeTaskId:RT,planTaskId:"task-ws",role,childCredentialId:"urn:w:child",
   presenterId:"did:example:backend",branch,operation:kind,
   ...(kind==="read_then_write_set"?{}:{path:(files.find(x=>x.operation!=="read_file")??files[0]!).path})} as never);
  const pending=new Map<string,string>(),routes:string[]=[];
  const fetchFn=(async(input:unknown,init?:RequestInit)=>{
   const url=String(input),body=JSON.parse(String(init?.body));
   try{
    if(url.endsWith("/prepare-write-batch")){routes.push("prepare_write_batch");
     return Response.json(h.prepareBatch(body.arguments.changes),{status:201});}
    if(url.endsWith("/v1/authorization/prepare")){routes.push("prepare:"+body.tool);
     const r=h.prepare(body.tool,body.arguments.path,body.arguments.content,"challenge-"+pending.size);
     pending.set(r.request_id,body.arguments.path);
     return Response.json({request_id:r.request_id,audience:r.audience,challenge:r.challenge,
      expires_at:new Date(Date.now()+60_000).toISOString(),required_permission:r.required_permission},{status:201});}
    if(url.endsWith("/v1/authorization/execute")){
     const path=pending.get(body.request_id);
     if(path!==undefined){routes.push("execute:read");
      h.readEvidence.set(body.request_id,createHash("sha256").update("read:"+path).digest("hex"));
      return Response.json({request_id:body.request_id,decision:"allow",execution:{provider:"gitea",performed:true,
       tool:"read_file",branch,path,revision:h.hash,content:(initialFiles as Record<string,string>)[path]}});}
     routes.push("execute:write_batch");
     if(opts.denyExecute)return Response.json({error:"policy_denied",message:"denied"},{status:403});
     return Response.json(await h.execute(body.request_id,body.signed_vp));}
   }catch(e){return Response.json({error:"error",message:(e as Error).message},{status:500});}
   throw Error("unexpected endpoint "+url);
  }) as typeof fetch;
  const server=await startSpecializedAgentServer({role,host:"127.0.0.1",port:await freePort(),
   delegatedAuthorization:true,taskHandler:createAdkA2ATaskHandler({model:new Script(turns),
    gatewayBaseUrl:"http://gateway.invalid",adapterToken:"OFFLINE",maxModelTurns:8,batchWrites:true,
    trustedEffectTaskRegistry:registry,presentationSigner:async()=>"OFFLINE_VP",fetchFn})});
  closers.push(()=>server.close());
  (process.stdout as any).write=(c:unknown,...rest:unknown[])=>{
   if(!String(c).startsWith('{"event"'))return (write as any)(c,...rest);
   for(const l of String(c).split("\n"))if(l)events.push(JSON.parse(l));
   return true;
  };
  let error:Error|undefined;
  try{
   await new DeterministicA2AOrchestrator({deadlineMs:15_000,initialIntervalMs:10,maxIntervalMs:40})
    .sendProtectedTask({agent_base_url:server.baseUrl,trusted_gateway_task_id:RT,
     subtask:{subtask_id:"task-ws",branch,instruction:"Apply the change",
      relevant_paths:[...new Set(files.map(x=>x.path))],approved_file_permissions:files as never,approved_run_tests:false},
     delegation_evidence:{credential:"OFFLINE",credential_id:"urn:w:child",presenter_id:"did:example:backend"}});
  }catch(e){error=e as Error;}
  (process.stdout as any).write=write;
  let gateway="completed";
  try{h.gate.assertTrustedCompletedSequentialReadUpdateTask("task-ws",RT);}catch(e){gateway=(e as Error).message;}
  await opts.after?.({h,native,owner});
  return {error,gateway,routes,published:h.fake.head(branch)!==h.hash,head:h.hash,
   roleEvents:events.filter(e=>e.event==="adk_role_timing"),
   a2aEvents:events.filter(e=>e.event==="a2a_timing"&&e.phase==="terminal"),
   fence:native.getReportedNoChange?.()};
 }finally{
  (process.stdout as any).write=write;Date.now=realNow;
  await Promise.allSettled(closers.reverse().map(c=>c()));
  await rm(dir,{recursive:true,force:true});await h.close();
 }
}
