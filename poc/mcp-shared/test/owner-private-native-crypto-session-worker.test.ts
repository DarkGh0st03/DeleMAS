/**
 * Session-scoped owner-private MCP worker (opt-in DELEMAS_MCP_LIFECYCLE=session).
 * Offline: a fake Rust wallet on a Unix socket; real MCP worker processes.
 * Isolation (wallet, bearer, session), single-use refs, serialization,
 * crash, timeout, abort, close, revocation, no stale evidence, no residue.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {createServer,type Server} from "node:net";
import {mkdtemp,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join,dirname} from "node:path";
import {randomUUID} from "node:crypto";
import {fileURLToPath} from "node:url";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StdioClientTransport} from "@modelcontextprotocol/sdk/client/stdio.js";
import {createOwnerPrivateNativeCryptoMcpWorker,createOwnerPrivateNativeCryptoMcpSession,ownerMcpLifecycle}
 from "../src/owner-private-native-crypto-stdio.mjs";

const WORKER=join(dirname(fileURLToPath(import.meta.url)),"..","src","owner-private-native-crypto-stdio.mjs");
const seenPids=new Set<number>();
const alive=(pid:number)=>{try{process.kill(pid,0);return true;}catch{return false;}};
type Wallet={path:string;calls:Record<string,unknown>[];inFlight:number;maxInFlight:number;
 delayMs:number;hang:boolean;revoked:Set<string>;tokens:Set<string>;server:Server};
async function wallet(dir:string,name:string,tokens:string[]):Promise<Wallet>{
 const w:Wallet={path:join(dir,name+".sock"),calls:[],inFlight:0,maxInFlight:0,delayMs:0,hang:false,
  revoked:new Set(),tokens:new Set(tokens),server:undefined as unknown as Server};
 w.server=createServer({allowHalfOpen:true},socket=>{
  let bytes="";
  socket.on("error",()=>undefined); // the worker may die mid-call (crash test)
  socket.on("data",c=>{bytes+=c.toString("utf8");});
  socket.on("end",async()=>{
   const req=JSON.parse(bytes) as {token:string;operation:string;body:Record<string,unknown>};
   w.calls.push(req);w.inFlight++;w.maxInFlight=Math.max(w.maxInFlight,w.inFlight);
   if(w.hang)return; // never answers: uncertain outcome
   await new Promise(r=>setTimeout(r,w.delayMs));
   w.inFlight--;
   if(!w.tokens.has(req.token)||w.revoked.has(String(req.body.credential_id))){socket.end(JSON.stringify({ok:false}));return;}
   // A fresh VP bound to THIS request's challenge (never cached).
   socket.end(JSON.stringify({ok:true,result:req.operation==="create_presentation"
    ?{signed_vp:`VP:${req.body.credential_id}:${req.body.challenge}:${randomUUID()}`}
    :{id:req.body.credential_id}}));
  });
 });
 await new Promise<void>(r=>w.server.listen(w.path,()=>r()));
 return w;
}
const vpBody=(challenge:string,credential="child-1")=>({credential_id:credential,challenge,audience:"cloud-access-gateway",
 disclosed_permissions:[{resource:"gitea://x",operation:"read_file"}]});
async function env(run:(dir:string)=>Promise<void>){
 const dir=await mkdtemp(join(tmpdir(),"mcp-session-"));
 try{await run(dir);}finally{await rm(dir,{recursive:true,force:true});}
}
const pidOf=async(w:ReturnType<typeof createOwnerPrivateNativeCryptoMcpWorker>)=>{const p=w.workerPid;if(p)seenPids.add(p);return p;};

test("lifecycle selector: default per-operation, opt-in session, unknown values refused",()=>{
 assert.equal(ownerMcpLifecycle({}),"per-operation");
 assert.equal(ownerMcpLifecycle({DELEMAS_MCP_LIFECYCLE:""}),"per-operation");
 assert.equal(ownerMcpLifecycle({DELEMAS_MCP_LIFECYCLE:"session"}),"session");
 assert.throws(()=>ownerMcpLifecycle({DELEMAS_MCP_LIFECYCLE:"global"}),/Unknown/u);
 assert.throws(()=>createOwnerPrivateNativeCryptoMcpWorker("root_issue",{socketPath:"/tmp/x.sock"}),/configuration unavailable/u);
});

test("one process serves many operations, each a fresh wallet call with its own challenge",()=>env(async dir=>{
 const a=await wallet(dir,"backend",["BACKEND_BEARER"]);
 const w=createOwnerPrivateNativeCryptoMcpWorker("presentation_create",{socketPath:a.path,timeoutMs:3000});
 try{
  const out=[];
  for(let i=0;i<5;i++)out.push(await w.invoke("BACKEND_BEARER",vpBody("ch-"+i)) as {signed_vp:string});
  const pid=await pidOf(w);
  assert.ok(pid&&alive(pid));
  assert.equal(a.calls.length,5,"every operation reaches the wallet: nothing is cached");
  out.forEach((r,i)=>assert.match(r.signed_vp,new RegExp(`:ch-${i}:`,"u")));
  assert.equal(new Set(out.map(r=>r.signed_vp)).size,5);
  assert.deepEqual(a.calls.map(c=>c.operation),Array(5).fill("create_presentation"));
 }finally{await w.close();a.server.close();}
}));

test("concurrent requests are serialized; one process, one call in flight",()=>env(async dir=>{
 const a=await wallet(dir,"frontend",["FRONTEND_BEARER"]);a.delayMs=20;
 const w=createOwnerPrivateNativeCryptoMcpWorker("presentation_create",{socketPath:a.path,timeoutMs:3000});
 try{
  const results=await Promise.all(Array.from({length:10},(_,i)=>w.invoke("FRONTEND_BEARER",vpBody("p"+i))));
  assert.equal(results.length,10);
  assert.equal(a.maxInFlight,1);
  assert.equal(a.calls.length,10);
  await pidOf(w);
 }finally{await w.close();a.server.close();}
}));

test("wallet and agent isolation: bearer pinned per worker, socket bound at spawn",()=>env(async dir=>{
 const a=await wallet(dir,"backend",["BACKEND_BEARER"]);
 const b=await wallet(dir,"test",["TEST_BEARER"]);
 const wa=createOwnerPrivateNativeCryptoMcpWorker("presentation_create",{socketPath:a.path,timeoutMs:3000});
 const wb=createOwnerPrivateNativeCryptoMcpWorker("presentation_create",{socketPath:b.path,timeoutMs:3000});
 try{
  await wa.invoke("BACKEND_BEARER",vpBody("a1"));await wb.invoke("TEST_BEARER",vpBody("b1"));
  const pa=await pidOf(wa),pb=await pidOf(wb);
  assert.notEqual(pa,pb,"one process per wallet");
  // Another wallet's bearer through this worker: refused by the pin, before any wallet call.
  const before=a.calls.length+b.calls.length;
  await assert.rejects(wa.invoke("TEST_BEARER",vpBody("x")),/presentation/u);
  assert.equal(a.calls.length+b.calls.length,before,"no wallet reached");
  assert.equal(wa.alive,false,"anomaly discards the worker");
  assert.ok(pa&&!alive(pa));
  // Each wallet only ever saw its own bearer.
  assert.ok(a.calls.every(c=>c.token==="BACKEND_BEARER"));
  assert.ok(b.calls.every(c=>c.token==="TEST_BEARER"));
 }finally{await wa.close();await wb.close();a.server.close();b.server.close();}
}));

test("raw worker: other socket, repeated ref and concurrent calls are refused",()=>env(async dir=>{
 const a=await wallet(dir,"backend",["T"]);const b=await wallet(dir,"other",["T"]);a.delayMs=150;
 const transport=new StdioClientTransport({command:process.execPath,args:["--experimental-strip-types",WORKER],
  env:{OWNER_PRIVATE_NATIVE_MCP_WORKER:"1",OWNER_PRIVATE_MCP_OPERATION:"presentation_create",
   OWNER_PRIVATE_MCP_LIFECYCLE:"session",OWNER_PRIVATE_MCP_SOCKET:a.path,PATH:process.env.PATH??""},stderr:"pipe"});
 const client=new Client({name:"raw",version:"0"},{capabilities:{}});
 try{
  await client.connect(transport);
  const call=(ref:string,socket=a.path)=>client.callTool({name:(await_tool),arguments:{request_ref:ref,socket_path:socket,
   bearer_token:"T",timeout_ms:2000,native_body:vpBody(ref)}});
  const tools=await client.listTools();var await_tool=tools.tools[0]!.name;
  const ref=()=>"owner_crypto_"+randomUUID();
  assert.equal((await call(ref(),b.path)).isError,true,"a socket other than the bound wallet");
  assert.equal(b.calls.length,0);
  const r1=ref();
  assert.notEqual((await call(r1)).isError,true);
  assert.equal((await call(r1)).isError,true,"single-use request_ref");
  const [x,y]=await Promise.all([call(ref()),call(ref())]);
  assert.equal([x,y].filter(r=>r.isError===true).length,1,"one call in flight per worker");
  assert.equal(a.maxInFlight,1);
 }finally{await client.close();a.server.close();b.server.close();}
}));

test("crash during a call: the operation fails, is not retried, a later one uses a NEW process",()=>env(async dir=>{
 const a=await wallet(dir,"backend",["B"]);
 const w=createOwnerPrivateNativeCryptoMcpWorker("presentation_create",{socketPath:a.path,timeoutMs:3000});
 try{
  await w.invoke("B",vpBody("warm"));const pid=(await pidOf(w))!;
  a.delayMs=400;
  const pending=w.invoke("B",vpBody("crash"));
  await new Promise(r=>setTimeout(r,150));
  process.kill(pid,"SIGKILL");
  await assert.rejects(pending,/presentation/u);
  await new Promise(r=>setTimeout(r,500));
  assert.equal(a.calls.filter(c=>(c.body as {challenge:string}).challenge==="crash").length,1,"no retry");
  a.delayMs=0;
  await w.invoke("B",vpBody("after"));
  const pid2=(await pidOf(w))!;
  assert.notEqual(pid2,pid);
 }finally{await w.close();a.server.close();}
}));

test("timeout (uncertain outcome): fails, process discarded, never retried",()=>env(async dir=>{
 const a=await wallet(dir,"backend",["B"]);
 const w=createOwnerPrivateNativeCryptoMcpWorker("presentation_create",{socketPath:a.path,timeoutMs:300});
 try{
  await w.invoke("B",vpBody("warm"));const pid=(await pidOf(w))!;
  a.hang=true;
  const t0=Date.now();
  await assert.rejects(w.invoke("B",vpBody("hang")),/presentation/u);
  assert.ok(Date.now()-t0<4000);
  await new Promise(r=>setTimeout(r,300));
  assert.equal(alive(pid),false);
  assert.equal(a.calls.filter(c=>(c.body as {challenge:string}).challenge==="hang").length,1);
 }finally{await w.close();a.server.close();}
}));

test("Stop (abort) during a call kills the process; later calls need a new process",()=>env(async dir=>{
 const a=await wallet(dir,"backend",["B"]);
 const w=createOwnerPrivateNativeCryptoMcpWorker("presentation_create",{socketPath:a.path,timeoutMs:3000});
 try{
  await w.invoke("B",vpBody("warm"));const pid=(await pidOf(w))!;
  a.delayMs=1000;
  const ac=new AbortController();
  const p=w.invoke("B",vpBody("stop"),ac.signal);
  setTimeout(()=>ac.abort(),100);
  await assert.rejects(p,/presentation/u);
  await new Promise(r=>setTimeout(r,200));
  assert.equal(alive(pid),false);
  const aborted=new AbortController();aborted.abort();
  await assert.rejects(w.invoke("B",vpBody("pre"),aborted.signal));
 }finally{await w.close();a.server.close();}
}));

test("after revocation no cached evidence is returned; every call asks the wallet",()=>env(async dir=>{
 const a=await wallet(dir,"backend",["B"]);
 const w=createOwnerPrivateNativeCryptoMcpWorker("presentation_create",{socketPath:a.path,timeoutMs:3000});
 try{
  const first=await w.invoke("B",vpBody("c1","child-r")) as {signed_vp:string};
  assert.match(first.signed_vp,/child-r:c1/u);
  a.revoked.add("child-r");
  await assert.rejects(w.invoke("B",vpBody("c2","child-r")),/presentation/u);
  await assert.rejects(w.invoke("B",vpBody("c1","child-r")),/presentation/u,"the same challenge again: no stale VP");
  assert.equal(a.calls.length,3);
 }finally{await w.close();a.server.close();}
}));

test("session isolation and close: distinct processes, none left after close",()=>env(async dir=>{
 const a=await wallet(dir,"backend",["B"]);
 const s1=createOwnerPrivateNativeCryptoMcpWorker("presentation_create",{socketPath:a.path,timeoutMs:3000});
 const s2=createOwnerPrivateNativeCryptoMcpWorker("presentation_create",{socketPath:a.path,timeoutMs:3000});
 try{
  await s1.invoke("B",vpBody("s1"));await s2.invoke("B",vpBody("s2"));
  const p1=(await pidOf(s1))!,p2=(await pidOf(s2))!;
  assert.notEqual(p1,p2);
  await s1.close();
  await new Promise(r=>setTimeout(r,200));
  assert.equal(alive(p1),false);assert.equal(alive(p2),true,"closing one session does not touch another");
  await assert.rejects(s1.invoke("B",vpBody("late")),/presentation/u);
  await s2.invoke("B",vpBody("s2b"));
  assert.equal(s2.workerPid,p2);
 }finally{await s1.close();await s2.close();a.server.close();}
}));

test("Child issuance through a session worker; original one-shot mode unchanged",()=>env(async dir=>{
 const o=await wallet(dir,"orchestrator",["ORCH"]);
 const w=createOwnerPrivateNativeCryptoMcpWorker("child_issue",{socketPath:o.path,timeoutMs:3000});
 try{
  for(const id of ["c1","c2","c3"])assert.equal((await w.invoke("ORCH",{credential_id:id}) as {id:string}).id,id);
  await pidOf(w);
  const one=createOwnerPrivateNativeCryptoMcpSession("child_issue",{socketPath:o.path,bearerToken:"ORCH"},{credential_id:"c4"});
  assert.equal((await one.invokeOnce() as {id:string}).id,"c4");
  await assert.rejects(one.invokeOnce());
  assert.equal(o.calls.length,4);
 }finally{await w.close();o.server.close();}
}));

test("no worker process survives the tests",async()=>{
 await new Promise(r=>setTimeout(r,300));
 const survivors=[...seenPids].filter(alive);
 assert.deepEqual(survivors,[]);
 assert.ok(seenPids.size>=8);
});
