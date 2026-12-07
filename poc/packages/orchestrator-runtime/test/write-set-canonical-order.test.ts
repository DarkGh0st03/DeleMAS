/**
 * Write-set permission order: whatever order the model sends, Prepare builds
 * the batch in ONE canonical order (by resource) shared by the batch records,
 * the items returned for the presentation, Execute and the strict
 * reverification. Each item stays bound to its own record. Real Gateway
 * Prepare/Execute, admissions, owner staging and write-set executor over the
 * in-memory Gitea; the native verifier is the harness fixture.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {setup,A,B,N1,branch,mixed} from "./fixtures/write-set-harness.ts";

const permute=<T,>(xs:T[]):T[][]=>xs.length<=1?[xs]:
 xs.flatMap((x,i)=>permute([...xs.slice(0,i),...xs.slice(i+1)]).map(r=>[x,...r]));

for(const order of permute([
 {path:A,operation:"update_file",content:"A2\n"},{path:B,operation:"update_file",content:"B2\n"},
 {path:N1,operation:"create_file",content:"N1\n"}])){
 test("write-set published in request order "+order.map(c=>c.path.split("/").pop()).join(","),async()=>{
  const h=await setup({permissions:mixed});
  const seen:unknown[][]=[];
  const original=h.verifier.verifyMultiple.bind(h.verifier);
  h.verifier.verifyMultiple=(async(r:{required_permissions:unknown[]})=>{
   seen.push(structuredClone(r.required_permissions));return original(r as never);}) as never;
  try{
   await h.gate.beginTrustedSequentialWriteSetTask("task-ws","runtime-ws",h.hash);await h.readAll([A,B]);
   const out=h.prepareBatch(order);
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
   const decisions=[];
   for(const it of out.items)decisions.push(await h.execute(it.request_id));
   assert.ok(decisions.every(d=>d.decision==="allow"),JSON.stringify(decisions.map(d=>d.decision)));
   // First Execute and strict reverification both receive the canonical order.
   assert.equal(seen.length,2);
   for(const required of seen)assert.deepEqual(required,out.items.map(i=>i.required_permission));
   const head=h.fake.head(branch)!;
   assert.equal(h.fake.fileAt(head,A)?.content,"A2\n");
   assert.equal(h.fake.fileAt(head,B)?.content,"B2\n");
   assert.equal(h.fake.fileAt(head,N1)?.content,"N1\n");
  }finally{await h.close();}
 });
}
