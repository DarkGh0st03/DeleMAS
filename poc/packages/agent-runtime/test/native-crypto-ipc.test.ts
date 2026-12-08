import assert from "node:assert/strict";
import test from "node:test";
import {createServer} from "node:net";
import {mkdtempSync,rmSync} from "node:fs";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {invokeNativeCrypto} from "../src/native-crypto-ipc.ts";
import {DelegationEvidenceHandler} from "../src/delegation-evidence-handler.ts";

async function fixture(t:import("node:test").TestContext,
 callback:(value:Record<string,unknown>)=>unknown){
 const dir=mkdtempSync(join(tmpdir(),"delemas-r206-"));
 const path=join(dir,"native.sock");
 const calls:Record<string,unknown>[]=[];
 const server=createServer({allowHalfOpen:true},socket=>{
  let input="";
  socket.on("data",b=>input+=b.toString("utf8"));
  socket.on("end",()=>{
   try{
    const request=JSON.parse(input) as Record<string,unknown>;
    calls.push(request);
    socket.end(JSON.stringify(callback(request)));
   }catch{socket.destroy();}
  });
 });
 await new Promise<void>(resolve=>server.listen(path,resolve));
 t.after(async()=>{
  await new Promise<void>(resolve=>server.close(()=>resolve()));
  rmSync(dir,{recursive:true,force:true});
 });
 return {path,calls};
}

test("native Rust transport binds Child DC and VP to the same local issuer",async t=>{
 const f=await fixture(t,input=>({ok:true,result:input.operation==="issue_child"
  ?{id:"urn:child:42",credentialSubject:{per:[{resource:"gitea://trusted",operation:"read_file"}]}}
  :{signed_vp:"private.signed.jwt"}}));
 const options={socketPath:f.path,token:"PRIVATE_ORCHESTRATOR_BEARER"};
 const issued=await invokeNativeCrypto(options,"issue_child",{
  credential_id:"urn:child:42",permissions:[{resource:"gitea://trusted",operation:"read_file"}]
 }) as {id:string};
 assert.equal(issued.id,"urn:child:42");
 const vp=await invokeNativeCrypto(options,"create_presentation",{
  credential_id:"urn:child:42",audience:"cloud-access-gateway",
  challenge:"trusted-gateway-nonce"
 }) as {signed_vp:string};
 assert.equal(vp.signed_vp,"private.signed.jwt");
 assert.equal(f.calls.length,2);
 assert.ok(f.calls.every(x=>x.token==="PRIVATE_ORCHESTRATOR_BEARER"));
 assert.deepEqual(f.calls.map(x=>x.operation),["issue_child","create_presentation"]);
});

test("native Rust transport never falls back to HTTP or leaks failures",async t=>{
 const f=await fixture(t,()=>({ok:false,error:"PRIVATE_SIGNER_KEY"}));
 await assert.rejects(invokeNativeCrypto({
  socketPath:f.path,token:"PRIVATE_BEARER"
 },"create_presentation",{credential_id:"any"}),(e:unknown)=>{
  assert.doesNotMatch(String(e),/PRIVATE_SIGNER_KEY/u);
  assert.match(String(e),/authorization denied/u);
  return true;
 });
 assert.equal(f.calls.length,1);
 await assert.rejects(invokeNativeCrypto({
  socketPath:"relative.sock",token:"PRIVATE_BEARER"
 },"issue_child",{}),/transport unavailable/u);
});

test("signed VP handler never falls back to Adapter HTTP when native socket exists",async t=>{
 const signed=await fixture(t,request=>({
  ok:true,result:{signed_vp:"native.private.vp"}
 }));
 const handler=new DelegationEvidenceHandler({
  adapterToken:"PRIVATE_BACKEND_TOKEN",
  nativeSocketPath:signed.path,
  evidence:{
   credential:"private.opaque.child",credential_id:"urn:child:42",
   presenter_id:"did:example:backend"
  }
 });
 const request={
  request_id:"native-task-1",audience:"cloud-access-gateway",
  challenge:"trusted-gateway-challenge",expires_at:new Date(Date.now()+60_000).toISOString(),
  required_permission:{resource:"gitea://trusted/files/a.ts",operation:"read_file"}
 };
 assert.equal(await handler.createPresentation(request),"native.private.vp");
 assert.equal(signed.calls.length,1);
 assert.equal(signed.calls[0].operation,"create_presentation");
 assert.equal(signed.calls[0].token,"PRIVATE_BACKEND_TOKEN");
 assert.deepEqual(signed.calls[0].body,{
  credential_id:"urn:child:42",
  disclosed_permissions:[request.required_permission],
  audience:request.audience,challenge:request.challenge
 });

 const denied=await fixture(t,()=>({ok:false,error:"PRIVATE_RUST_SIGNER_SECRET"}));
 const failing=new DelegationEvidenceHandler({
  adapterToken:"PRIVATE_BACKEND_TOKEN",
  nativeSocketPath:denied.path,
  evidence:{credential:"private.opaque.child",credential_id:"urn:child:42",
   presenter_id:"did:example:backend"}
 });
 await assert.rejects(failing.createPresentation({...request,request_id:"native-task-2"}),
  (error:unknown)=>{
   assert.match(String(error),/[Cc]ryptographic presentation unavailable/u);
   assert.doesNotMatch(String(error),/PRIVATE_RUST_SIGNER_SECRET/u);
   return true;
  });
 assert.equal(denied.calls.length,1);
});

test("canonical signed VP handler rejects missing native socket before HTTP",()=>{
 const oldFlag=process.env.APPROVED_RUNNER_NATIVE_MCP;
 process.env.APPROVED_RUNNER_NATIVE_MCP="1";
 try{
  assert.throws(()=>new DelegationEvidenceHandler({
   adapterToken:"PRIVATE_BACKEND_TOKEN",
   evidence:{credential:"private.opaque.child",credential_id:"urn:child:42",
    presenter_id:"did:example:backend"}
  }),/Canonical signed Task VP requires native Rust signer socket/u);
 }finally{
  if(oldFlag===undefined)delete process.env.APPROVED_RUNNER_NATIVE_MCP;
  else process.env.APPROVED_RUNNER_NATIVE_MCP=oldFlag;
 }
});

test("native approved Task VP works without any Adapter HTTP URL",async t=>{
 const native=await fixture(t,request=>({
  ok:true,result:{signed_vp:"r239-signed-rust-vp"}
 }));
 const old=process.env.APPROVED_RUNNER_NATIVE_MCP;
 process.env.APPROVED_RUNNER_NATIVE_MCP="1";
 try{
  const signed=new DelegationEvidenceHandler({
   adapterToken:"R239_PRIVATE_BACKEND",
   nativeSocketPath:native.path,
   evidence:{credential:"opaque.private.child",credential_id:"urn:r239:child",
    presenter_id:"did:example:backend"}
  });
  const result=await signed.createPresentation({
   request_id:"r239-req",audience:"cloud-access-gateway",
   challenge:"r239-nonce",expires_at:new Date(Date.now()+20000).toISOString(),
   required_permission:{resource:"gitea://trusted/files/feature.ts",operation:"read_file"}
  });
  assert.equal(result,"r239-signed-rust-vp");
  assert.equal(native.calls.length,1);
  assert.equal(native.calls[0].operation,"create_presentation");
  assert.equal(native.calls[0].token,"R239_PRIVATE_BACKEND");
  assert.equal(typeof native.calls[0].body,"object");
  assert.throws(()=>new DelegationEvidenceHandler({
   adapterToken:"R239_PRIVATE_BACKEND",
   evidence:{credential:"opaque.private.child",credential_id:"urn:r239:child",
    presenter_id:"did:example:backend"}
  }),/base URL|native Rust signer socket/u);
 }finally{
  if(old===undefined)delete process.env.APPROVED_RUNNER_NATIVE_MCP;
  else process.env.APPROVED_RUNNER_NATIVE_MCP=old;
 }
});

test("actual Agent VP signs via owner-private MCP subprocess using same native Rust socket",async t=>{
 const rust=await fixture(t,request=>({
  ok:true,result:{signed_vp:"signed.once.in.mcp.worker"}
 }));
 const handler=new DelegationEvidenceHandler({
  adapterToken:"PRIVATE_AGENT_NATIVE_BEARER",
  nativeSocketPath:rust.path,
  nativePresentationTransport:"mcp-stdio",
  evidence:{credential:"private.existing.child",
   credential_id:"urn:child:r3814",presenter_id:"did:example:backend"}
 });
 const challenge={
  request_id:"r3814-gateway-prepare",
  audience:"cloud-access-gateway",
  challenge:"original-gateway-nonce",
  expires_at:new Date(Date.now()+45000).toISOString(),
  required_permission:{resource:"gitea://trusted/files/test.ts",operation:"read_file"}
 };
 assert.equal(await handler.createPresentation(challenge),"signed.once.in.mcp.worker");
 assert.equal(rust.calls.length,1);
 assert.deepEqual(rust.calls[0],{
  token:"PRIVATE_AGENT_NATIVE_BEARER",
  operation:"create_presentation",
  body:{
   credential_id:"urn:child:r3814",
   disclosed_permissions:[challenge.required_permission],
   audience:challenge.audience,challenge:challenge.challenge
  }
 });
});

test("private Agent MCP signing never retries after native failure",async t=>{
 const rust=await fixture(t,()=>({
  ok:false,error:"PRIVATE_NATIVE_RUST_KEY_DO_NOT_LOG"
 }));
 const handler=new DelegationEvidenceHandler({
  adapterToken:"PRIVATE_AGENT_BEARER",
  nativeSocketPath:rust.path,
  nativePresentationTransport:"mcp-stdio",
  evidence:{credential:"opaque",credential_id:"urn:child:r3814",
   presenter_id:"did:example:backend"}
 });
 await assert.rejects(handler.createPresentation({
  request_id:"r3814-failed",
  audience:"cloud-access-gateway",challenge:"nonce",
  expires_at:new Date(Date.now()+60000).toISOString(),
  required_permission:{resource:"gitea://test",operation:"read_file"}
 }),error=>{
  assert.match(String(error),/[Cc]ryptographic presentation unavailable/u);
  assert.doesNotMatch(String(error),/PRIVATE_NATIVE_RUST_KEY/u);
  return true;
 });
 assert.equal(rust.calls.length,1);
});

test("non-native signed Agent may not choose private MCP signer",()=>{
 assert.throws(()=>new DelegationEvidenceHandler({
  adapterToken:"PRIVATE",
  nativePresentationTransport:"mcp-stdio",
  evidence:{credential:"opaque",credential_id:"some-child",
   presenter_id:"did:example:backend"}
 }),/Private MCP native presenter requires trusted Rust socket/u);
});

test("aborted original A2A Task cannot obtain a native MCP VP after Rust request",async t=>{
 const abort=new AbortController();
 const rust=await fixture(t,()=>{
  // This is deliberately in the trusted test Rust socket callback:
  // cancellation happens AFTER native IPC was sent but BEFORE a reply.
  abort.abort();
  return {ok:true,result:{signed_vp:"PRIVATE_CANCELLED_VP_NEVER_EXPOSE"}};
 });
 const handler=new DelegationEvidenceHandler({
  adapterToken:"PRIVATE_CANCELLED_BACKEND",
  nativeSocketPath:rust.path,
  nativePresentationTransport:"mcp-stdio",
  signal:abort.signal,
  evidence:{credential:"opaque-native-child",
   credential_id:"urn:r3820:child",presenter_id:"did:example:backend"}
 });
 const prepared={
  request_id:"r3820-real-task-cancel",
  audience:"cloud-access-gateway",
  challenge:"private-gateway-challenge",
  expires_at:new Date(Date.now()+60000).toISOString(),
  required_permission:{resource:"gitea://trusted/files/backend.ts",
   operation:"read_file"}
 };
 await assert.rejects(handler.createPresentation(prepared),e=>{
  assert.doesNotMatch(String(e),/PRIVATE_CANCELLED_VP_NEVER_EXPOSE/u);
  return true;
 });
 assert.equal(abort.signal.aborted,true);
 assert.equal(rust.calls.length,1);
});
