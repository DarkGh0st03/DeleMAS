/**
 * CapAgent mechanism, write-set permission order: Prepare, the presentation and Execute
 * (and the strict reverification) must follow ONE canonical order. CapAgent
 * verification is positional: each request binds the resources of the required
 * permissions it covers, in their order. Real CapAgentVerifier + real write-set harness
 * (Gateway admissions, owner staging, Execute, strict reverification, Gitea fake).
 */
import {existsSync} from "node:fs";
import test from "node:test";

import assert from "node:assert/strict";
import {setup,p,A,B,N1,branch,registry,mixed} from "./fixtures/write-set-harness.ts";
import {CapAgentProvider,CapAgentWallet,createCapAgentEngineerPort,loadCapAgentBinding,NATIVE_ADDON}
 from "../../capagent-mechanism/src/mechanism.mjs";
import {CapAgentVerifier} from "../../../apps/gateway/src/capagent-verifier.ts";

// Skipped when the binding is not built (packages/capagent-mechanism/native).
const skip=existsSync(NATIVE_ADDON)?false:"CapAgent binding not built";
const binding=(skip?null:loadCapAgentBinding()) as any;
const ids={engineer:"did:thesis:engineer",orchestrator:"did:thesis:orchestrator",
 backend:registry.backend.did,frontend:registry.frontend.did,test:registry.test.did};
const status={type:"BitstringStatusListEntry",statusPurpose:"revocation",statusListIndex:"1",statusListCredential:"x"};
const iso=()=>new Date().toISOString();
type Perm={resource:string;operation:string};

/** A CapAgent world whose Root/Child carry the Task's permissions, with the harness credential ids. */
async function capagent(perms:Perm[]){
 const provider=new CapAgentProvider(binding);
 const engineer=createCapAgentEngineerPort({binding,provider,identities:ids});
 const orch=new CapAgentWallet({binding,role:"orchestrator",identities:ids});
 const backend=new CapAgentWallet({binding,role:"backend",identities:ids});
 const root=await engineer.issueScopedOrchestratorRoot({credential_id:"urn:w:operational",valid_from:iso(),
  validity_seconds:900,credential_status:status,permissions:perms});
 orch.storeCredential({credential:root});
 const child=orch.issueChild({parent_credential_id:"urn:w:operational",credential_id:"urn:w:child",delegatee:"backend",
  valid_from:iso(),validity_seconds:600,credential_status:status,permissions:perms});
 backend.storeCredential({credential:child});
 const verifier=new CapAgentVerifier(binding,provider,ids);
 // What GatewayControlledToolClient does: ONE presentation over the Prepare items, in their order.
 const present=(disclosed:Perm[],audience:string,challenge:string)=>backend.createPresentation({
  credential_id:"urn:w:child",credential:child,disclosed_permissions:disclosed,audience,challenge}).signed_vp as string;
 return {verifier,present};
}
const permute=<T,>(xs:T[]):T[][]=>xs.length<=1?[xs]:xs.flatMap((x,i)=>permute([...xs.slice(0,i),...xs.slice(i+1)]).map(r=>[x,...r]));
// The harness grant (read A, read B, update A, update B, create N1).
const taskPerms=mixed;
const read=(h:{fake:{head(b:string):string|undefined;fileAt(s:string,p:string):{content:string}|undefined}},path:string)=>
 h.fake.fileAt(h.fake.head(branch)!,path)?.content;

for(const order of permute([
 {path:A,operation:"update_file",content:"A2\n"},{path:B,operation:"update_file",content:"B2\n"},
 {path:N1,operation:"create_file",content:"N1\n"}])){
 test("CapAgent write-set accepted in request order "+order.map(c=>c.path.split("/").pop()).join(","),{skip},async()=>{
  const cap=await capagent(taskPerms);
  const h=await setup({permissions:taskPerms,verifier:cap.verifier});
  try{
   await h.gate.beginTrustedSequentialWriteSetTask("task-ws","runtime-ws",h.hash);await h.readAll([A,B]);
   const out=h.prepareBatch(order);
   // ONE order: the items returned for the presentation equal the batch order, each item bound to its record.
   const batch=h.writeBatches.get(out.batch_id)!;
   assert.deepEqual(out.items.map(i=>i.request_id),[...batch.request_ids]);
   assert.deepEqual(out.items.map(i=>i.required_permission),batch.required_permissions.map(x=>({...x})));
   for(const it of out.items){const r=h.store.get(it.request_id)!;
    assert.equal(r.required_permission.resource,it.required_permission.resource);
    assert.equal(r.required_permission.operation,it.operation);
    assert.ok(r.required_permission.resource.endsWith("/"+it.path));}
   const res=out.items.map(i=>i.required_permission.resource);
   assert.deepEqual(res,[...res].sort(),"canonical order by resource");
   await h.stageBatch(out.batch_id);
   const vp=cap.present(out.items.map(i=>i.required_permission),out.audience,out.challenge);
   const decisions=[];
   for(const it of out.items)decisions.push(await h.execute(it.request_id,vp));
   assert.ok(decisions.every(d=>d.decision==="allow"),JSON.stringify(decisions.map(d=>d.decision)));
   assert.equal(read(h,A),"A2\n");assert.equal(read(h,B),"B2\n");assert.equal(read(h,N1),"N1\n");
  }finally{await h.close();}
 });
}

test("CapAgent verification stays strict: order, missing, extra, duplicate and operation mismatches are rejected",{skip},async()=>{
 const perms=[p("update_file",A),p("update_file",B),p("create_file",N1)];
 const cap=await capagent(perms);
 const reject=async(disclosed:Perm[],required:Perm[],label:string)=>{
  const ch="ch-"+label.replace(/\W/g,"");
  await assert.rejects(cap.verifier.verifyMultiple({presenter:"backend",audience:"aud",challenge:ch,
   required_permissions:required,signed_vp:cap.present(disclosed,"aud",ch)} as never),undefined,label);
 };
 const ok=async(disclosed:Perm[],required:Perm[])=>{const ch="ch-ok-"+disclosed.length;
  await cap.verifier.verifyMultiple({presenter:"backend",audience:"aud",challenge:ch,
   required_permissions:required,signed_vp:cap.present(disclosed,"aud",ch)} as never);};
 const [x,y,z]=perms as [Perm,Perm,Perm];
 await ok([x,y],[x,y]);
 await reject([x,y],[y,x],"evidence in a different order than the required permissions");
 await reject([x,y],[x,y,z],"missing permission (fewer requests than required)");
 await reject([x,y,z],[x,y],"extra permission (more requests than required)");
 // Duplicate: the wallet refuses to build the request, and the verifier refuses
 // on its own a presentation that covers the same permission twice.
 assert.throws(()=>cap.present([x,x],"aud","ch-dup"),/duplicate/u);
 const twice=[1,2].map(()=>JSON.parse(cap.present([x],"aud","ch-dup")));
 const dup={...twice[0],requests:twice.map((v,i)=>({covers:[i],request:v.requests[0].request}))};
 assert.notEqual(dup.requests[0].request,dup.requests[1].request);
 await assert.rejects(cap.verifier.verifyMultiple({presenter:"backend",audience:"aud",challenge:"ch-dup",
  required_permissions:[x,x],signed_vp:JSON.stringify(dup)} as never),undefined,"duplicate permission");
 await reject([x,y],[{...x,operation:"create_file"},y],"evidence bound to another operation");
 await reject([x,y],[{...x,resource:x.resource.replace("/a.ts","/zz.ts")},y],"evidence bound to another path");
});

test("Gateway still refuses duplicate, missing and extra writes and a VP over other permissions (CapAgent)",{skip},async()=>{
 const cap=await capagent(taskPerms);
 const h=await setup({permissions:taskPerms,verifier:cap.verifier});
 try{
  await h.gate.beginTrustedSequentialWriteSetTask("task-ws","runtime-ws",h.hash);await h.readAll([A,B]);
  assert.throws(()=>h.prepareBatch([{path:A,operation:"update_file",content:"x\n"},{path:A,operation:"update_file",content:"y\n"}]),/distinct/u);
  const missing=h.prepareBatch([{path:A,operation:"update_file",content:"A2\n"},{path:B,operation:"update_file",content:"B2\n"}]);
  await assert.rejects(h.stageBatch(missing.batch_id),undefined,"a write-set missing a signed write is refused at staging");
  assert.throws(()=>h.prepareBatch([{path:A,operation:"update_file",content:"A2\n"},{path:B,operation:"update_file",content:"B2\n"},
   {path:N1,operation:"create_file",content:"N1\n"},{path:"apps/backend/extra.ts",operation:"create_file",content:"x\n"}]),
   undefined,"an extra, unsigned write is refused at Prepare");
  assert.throws(()=>h.prepareBatch([{path:A,operation:"create_file",content:"A2\n"},{path:B,operation:"update_file",content:"B2\n"},
   {path:N1,operation:"create_file",content:"N1\n"}]),undefined,"a write bound to another operation is refused at Prepare");
 }finally{await h.close();}
 const h2=await setup({permissions:taskPerms,verifier:cap.verifier});
 try{
  await h2.gate.beginTrustedSequentialWriteSetTask("task-ws","runtime-ws",h2.hash);await h2.readAll([A,B]);
  const out=h2.prepareBatch([{path:N1,operation:"create_file",content:"N1\n"},{path:A,operation:"update_file",content:"A2\n"},
   {path:B,operation:"update_file",content:"B2\n"}]);
  await h2.stageBatch(out.batch_id);
  // VP over the right permissions but in the wrong (request) order, then over another set.
  const wrongOrder=cap.present([p("create_file",N1),p("update_file",A),p("update_file",B)],out.audience,out.challenge);
  await assert.rejects(h2.execute(out.items[0]!.request_id,wrongOrder),/Delegation proof was rejected/u);
  assert.equal(h2.fake.head(branch),h2.hash,"nothing published");
 }finally{await h2.close();}
});
