/**
 * The owner-side entry points of the session-scoped private MCP worker.
 * Orchestrator Child port (child_issue) and a specialist's evidence handler
 * (create_presentation), over real worker processes and a fake Rust wallet.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:net";
import {mkdtemp,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {createNativeRustChildCryptographyPort} from "../src/trusted-child-crypto-port.ts";
import {DelegationEvidenceHandler} from "../../agent-runtime/src/delegation-evidence-handler.ts";
import {createOwnerPrivateNativeCryptoMcpWorker} from "../../../mcp-shared/src/owner-private-native-crypto-stdio.mjs";

const alive=(pid:number)=>{try{process.kill(pid,0);return true;}catch{return false;}};
async function fakeWallet(path:string,calls:{token:string;operation:string;body:Record<string,unknown>}[]){
 const server=createServer({allowHalfOpen:true},s=>{let b="";s.on("error",()=>undefined);
  s.on("data",c=>{b+=c;});s.on("end",()=>{const r=JSON.parse(b);calls.push(r);
   const body=r.body;
   s.end(JSON.stringify({ok:true,result:r.operation==="issue_child"
    ?{id:body.credential_id,credentialSubject:{per:body.permissions}}
    :{signed_vp:"VP-"+body.challenge}}));});});
 await new Promise<void>(res=>server.listen(path,()=>res()));
 return server;
}
const child=(id:string)=>({parent_credential_id:"root",credential_id:id,delegatee:"backend",valid_from:"2026-12-06T00:00:00Z",
 validity_seconds:600,credential_status:{type:"BitstringStatusListEntry",statusPurpose:"revocation",statusListCredential:"x",statusListIndex:"1"},
 permissions:[{resource:"gitea://g/r",operation:"read_file"}]}) as never;

test("Child port: per-operation by default; session mode uses one worker per session and close() ends it",async()=>{
 const dir=await mkdtemp(join(tmpdir(),"mcp-port-"));const calls:never[]=[];
 const server=await fakeWallet(join(dir,"o.sock"),calls as never);
 try{
  const legacy=createNativeRustChildCryptographyPort({bearerToken:"ORCH_BEARER"},join(dir,"o.sock"));
  assert.equal((await legacy.issueChildViaPrivateMcp!(child("c0"))).id,"c0");
  await legacy.close?.();
  const port=createNativeRustChildCryptographyPort({bearerToken:"ORCH_BEARER",mcpLifecycle:"session"},join(dir,"o.sock"));
  for(const id of ["c1","c2","c3"])assert.equal((await port.issueChildViaPrivateMcp!(child(id))).id,id);
  assert.equal(calls.length,4);
  await port.close!();
  await assert.rejects(port.issueChildViaPrivateMcp!(child("c4")),/unavailable/u,"no issuance after the session ended");
  assert.equal(calls.length,4);
  assert.throws(()=>createNativeRustChildCryptographyPort({bearerToken:"X",mcpLifecycle:"global" as never},join(dir,"o.sock")));
 }finally{server.close();await rm(dir,{recursive:true,force:true});}
});

test("Evidence handler: presentations through the session worker of ITS OWN wallet only",async()=>{
 const dir=await mkdtemp(join(tmpdir(),"mcp-vp-"));const calls:never[]=[];
 const a=join(dir,"backend.sock"),b=join(dir,"test.sock");
 const server=await fakeWallet(a,calls as never);
 const worker=createOwnerPrivateNativeCryptoMcpWorker("presentation_create",{socketPath:a,timeoutMs:3000});
 const handle=Object.freeze({lifecycle:"session" as const,operation:"create_presentation" as const,socketPath:a,invoke:worker.invoke});
 const evidence={credential:"{}",credential_id:"child-1",presenter_id:"did:x:backend"};
 const prepared=(ch:string)=>({request_id:"r",audience:"cloud-access-gateway",challenge:ch,expires_at:"2099-01-01T00:00:00Z",
  required_permission:{resource:"gitea://g/r",operation:"read_file"}}) as never;
 try{
  const h=new DelegationEvidenceHandler({adapterToken:"BACKEND_BEARER",evidence,nativeSocketPath:a,
   nativePresentationTransport:"mcp-stdio",nativePresentationWorker:handle});
  assert.equal(await h.createPresentation(prepared("c1")),"VP-c1");
  assert.equal(await h.createPresentation(prepared("c2")),"VP-c2");
  const pid=worker.workerPid!;assert.ok(alive(pid));
  // A worker bound to another wallet, or without the private MCP transport: refused at construction.
  assert.throws(()=>new DelegationEvidenceHandler({adapterToken:"T",evidence,nativeSocketPath:b,
   nativePresentationTransport:"mcp-stdio",nativePresentationWorker:handle}),/not bound to this agent wallet/u);
  assert.throws(()=>new DelegationEvidenceHandler({adapterToken:"T",evidence,nativeSocketPath:a,
   nativePresentationTransport:"direct",nativePresentationWorker:handle}),/not bound/u);
  assert.equal(calls.length,2);
  await worker.close();
  await new Promise(r=>setTimeout(r,200));
  assert.equal(alive(pid),false,"session end terminates the worker");
  await assert.rejects(h.createPresentation(prepared("c3")),/unavailable/u);
 }finally{await worker.close();server.close();await rm(dir,{recursive:true,force:true});}
});
