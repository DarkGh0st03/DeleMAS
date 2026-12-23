import assert from "node:assert/strict";
import test from "node:test";
import {createServer} from "node:net";
import {setTimeout as sleep} from "node:timers/promises";
import {Role,TaskState} from "@a2a-js/sdk";
import {ClientFactory,ClientFactoryOptions,ServiceParameters,withA2AExtensions} from "@a2a-js/sdk/client";
import {taskArtifact} from "./fixtures/task-artifact.ts";
import {DELEGATED_AUTHORIZATION_EXTENSION_URI} from "../src/contracts.ts";
import {DeterministicA2AOrchestrator} from "../src/orchestrator.ts";
import {startSpecializedAgentServer} from "../src/server.ts";
import {safeSignedTaskRef} from "../src/signed-task-diagnostic-ref.mjs";

const EVIDENCE="SECRET_PRIVATE_DC_ONLY_FOR_TEST";
const request=(url:string)=>({
  agent_base_url:url,
  trusted_gateway_task_id:"dispatch_"+"a".repeat(22),
  subtask:{subtask_id:"long-job",instruction:"Work within the allowed Backend file",
    branch:"feature/session-work",
    relevant_paths:["apps/backend/src/users/user.service.ts"],
    approved_file_permissions:[{operation:"read_file" as const,path:"apps/backend/src/users/user.service.ts"}],
    approved_run_tests:false},
  delegation_evidence:{credential:EVIDENCE,credential_id:"urn:test:backend",
    presenter_id:"did:example:backend"}
});
const REF=safeSignedTaskRef("dispatch_"+"a".repeat(22));
async function a2aEvents(run:()=>Promise<unknown>){
  const lines:string[]=[],write=process.stdout.write.bind(process.stdout);
  process.stdout.write=((s:unknown,...a:unknown[])=>{lines.push(String(s));return (write as (...x:unknown[])=>boolean)(s,...a);}) as typeof process.stdout.write;
  try{await run();}finally{process.stdout.write=write;}
  return lines.filter(l=>l.includes('"a2a_timing"')).map(l=>JSON.parse(l));
}
const clientFor=async(url:string)=>new ClientFactory(ClientFactoryOptions.createFrom(
  ClientFactoryOptions.default,{preferredTransports:["HTTP+JSON"]}
)).createFromUrl(url);

test("A2A polling completes an intentionally slow task, and never persists DC in Task history",async()=>{
  let taskId="";
  const server=await startSpecializedAgentServer({
    role:"backend",host:"127.0.0.1",port:43591,
    taskHandler:async(context)=>{
      taskId=context.task_id;
      await sleep(420);
      return taskArtifact("backend",context.subtask);
    }
  });
  try{
    const start=performance.now();
    const result=await new DeterministicA2AOrchestrator({
      deadlineMs:3000,initialIntervalMs:25,maxIntervalMs:100
    }).sendProtectedTask(request(server.baseUrl));
    assert.equal(result.task.status?.state,TaskState.TASK_STATE_COMPLETED);
    assert.ok(performance.now()-start>=350);
    assert.equal(result.task.id,taskId);
    const raw=await (await clientFor(server.baseUrl)).getTask({id:taskId});
    assert.deepEqual(raw.history,[]);
    assert.equal(JSON.stringify(raw).includes(EVIDENCE),false);
    assert.equal(JSON.stringify(result.task).includes(EVIDENCE),false);
    assert.equal(server.executor.taskContexts.get(taskId)?.delegation_evidence.credential,EVIDENCE);
  }finally{await server.close();}
});

test("A2A failed task is terminal and does not disclose thrown provider details",async()=>{
  let id="";
  const server=await startSpecializedAgentServer({
    role:"backend",host:"127.0.0.1",port:43592,
    taskHandler:async(context)=>{
      id=context.task_id;
      await sleep(65);
      throw new Error("NEVER_EXPOSE_PROVIDER_SECRET");
    }
  });
  try{
    await assert.rejects(()=>new DeterministicA2AOrchestrator({
      deadlineMs:1600,initialIntervalMs:20,maxIntervalMs:50
    }).sendProtectedTask(request(server.baseUrl)),/without completion/u);
    const raw=await (await clientFor(server.baseUrl)).getTask({id});
    assert.equal(raw.status?.state,TaskState.TASK_STATE_FAILED);
    assert.equal(JSON.stringify(raw).includes("NEVER_EXPOSE_PROVIDER_SECRET"),false);
    assert.equal(JSON.stringify(raw).includes(EVIDENCE),false);
  }finally{await server.close();}
});

test("A2A deadline cancels slow task and late results cannot produce an Artifact",async()=>{
  let id="";
  let wasAborted=false;
  const server=await startSpecializedAgentServer({
    role:"backend",host:"127.0.0.1",port:43593,
    taskHandler:async(context,signal)=>{
      id=context.task_id;
      signal?.addEventListener("abort",()=>{wasAborted=true;},{once:true});
      await sleep(330);
      return taskArtifact("backend",context.subtask);
    }
  });
  try{
    await assert.rejects(()=>new DeterministicA2AOrchestrator({
      deadlineMs:140,initialIntervalMs:20,maxIntervalMs:40
    }).sendProtectedTask(request(server.baseUrl)),/deadline exceeded/u);
    await sleep(360);
    const raw=await (await clientFor(server.baseUrl)).getTask({id});
    assert.equal(raw.status?.state,TaskState.TASK_STATE_CANCELED);
    assert.equal(raw.artifacts.length,0);
    assert.equal(wasAborted,true);
    assert.equal(JSON.stringify(raw).includes(EVIDENCE),false);
  }finally{await server.close();}
});

test("A2A polling config rejects invalid deadline/intervals before network access",()=>{
  assert.throws(()=>new DeterministicA2AOrchestrator({deadlineMs:0}),/positive/u);
  assert.throws(()=>new DeterministicA2AOrchestrator({
    initialIntervalMs:200,maxIntervalMs:20
  }),/not be smaller/u);
});

test("protected initial A2A sendMessage cannot return delegation metadata even when history is requested",async()=>{
  const server=await startSpecializedAgentServer({
    role:"backend",host:"127.0.0.1",port:43594,
    taskHandler:async(context)=>taskArtifact("backend",context.subtask)
  });
  try{
    const client=await clientFor(server.baseUrl);
    const task=request(server.baseUrl);
    const reply=await client.sendMessage({
      tenant:"",
      message:{
        messageId:crypto.randomUUID(),contextId:"",taskId:"",
        role:Role.ROLE_USER,
        parts:[{content:{$case:"data",value:task.subtask},metadata:undefined,
          filename:"",mediaType:"application/json"}],
        metadata:{delegation_evidence:task.delegation_evidence,
          trusted_gateway_task_id:task.trusted_gateway_task_id},
        extensions:[DELEGATED_AUTHORIZATION_EXTENSION_URI],
        referenceTaskIds:[]
      },
      configuration:{
        returnImmediately:true,
        historyLength:100,
        acceptedOutputModes:["application/json"],
        taskPushNotificationConfig:undefined
      },
      metadata:{workflow:"delegated-task"}
    },{serviceParameters:ServiceParameters.create(
      withA2AExtensions(DELEGATED_AUTHORIZATION_EXTENSION_URI)
    )});
    assert.equal("id" in reply,true);
    assert.equal(JSON.stringify(reply).includes(EVIDENCE),false);
    if("id" in reply){
      assert.deepEqual(reply.history,[]);
      const later=await client.getTask({id:reply.id,historyLength:100});
      assert.deepEqual(later.history,[]);
      assert.equal(JSON.stringify(later).includes(EVIDENCE),false);
    }
  }finally{await server.close();}
});

test("A2A Express 5 startup rejects an occupied port and cannot report a fake ready server",async()=>{
  const occupied=createServer();
  await new Promise<void>((resolve,reject)=>{
    occupied.once("error",reject);
    occupied.listen(0,"127.0.0.1",resolve);
  });
  let returnedServer:Awaited<ReturnType<typeof startSpecializedAgentServer>>|undefined;
  try{
    const address=occupied.address();
    assert.ok(address&&typeof address!=="string");
    let startupError:unknown;
    try{
      returnedServer=await startSpecializedAgentServer({
        role:"backend",host:"127.0.0.1",port:address.port,
        delegatedAuthorization:true,
        taskHandler:async()=>{throw Error("must never accept protected task");}
      });
    }catch(error){startupError=error;}
    // Explicit cleanup of an unexpectedly resolved server prevents this
    // regression from hanging the entire CI suite for 35 minutes.
    assert.equal(returnedServer,undefined,
      "a failed Express 5 bind must not return a ready A2A server");
    assert.ok(startupError,"port collision must reject startup");
    assert.match(String(startupError),/EADDRINUSE|address already in use/u);
  }finally{
    await returnedServer?.close().catch(()=>{});
    await new Promise<void>((resolve,reject)=>{
      occupied.close(error=>error?reject(error):resolve());
    });
  }
});

test("a2a_timing carries the Task reference and its end for completed, failed and expired Tasks",async()=>{
  const cases=[
    {port:43611,wait:5,fail:false,deadline:3000,expected:["terminal","completed"]},
    {port:43612,wait:5,fail:true,deadline:3000,expected:["terminal","failed"]},
    {port:43613,wait:400,fail:false,deadline:120,expected:["deadline","interrupted"]}];
  for(const c of cases){
    const server=await startSpecializedAgentServer({role:"backend",host:"127.0.0.1",port:c.port,
      taskHandler:async(context)=>{await sleep(c.wait);if(c.fail)throw new Error("no");
        return taskArtifact("backend",context.subtask);}});
    try{
      const events=await a2aEvents(()=>new DeterministicA2AOrchestrator({deadlineMs:c.deadline,
        initialIntervalMs:20,maxIntervalMs:40}).sendProtectedTask(request(server.baseUrl)).catch(()=>undefined));
      assert.deepEqual(events.map(e=>[e.task_ref,e.phase,e.outcome]),[[REF,...c.expected]]);
      assert.equal(JSON.stringify(events).includes("dispatch_"),false,"no raw dispatch id");
    }finally{await sleep(c.wait);await server.close();}
  }
});

test("a2a_timing: a Task that could not be submitted is not accepted; no role duration is implied",async()=>{
  const server=await startSpecializedAgentServer({role:"backend",host:"127.0.0.1",port:43614,
    taskHandler:async(context)=>taskArtifact("backend",context.subtask)});
  const target=request(server.baseUrl);
  const refuse=globalThis.fetch;
  // The agent card is served; the submission itself fails in transport.
  globalThis.fetch=(async(input:unknown,init?:RequestInit)=>{
    if((init?.method??"GET")==="POST")throw new TypeError("offline submission failure");
    return refuse(input as never,init);}) as typeof fetch;
  try{
    const events=await a2aEvents(()=>assert.rejects(new DeterministicA2AOrchestrator({deadlineMs:3000,
      initialIntervalMs:20,maxIntervalMs:40}).sendProtectedTask(target)));
    assert.deepEqual(events.map(e=>[e.task_ref,e.phase,e.outcome,e.polls]),[[REF,"submit_failed","not_accepted",0]]);
  }finally{globalThis.fetch=refuse;await server.close();}
});
