import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp,rm,readdir,readFile,writeFile,chmod} from "node:fs/promises";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {TrustedOperationalRecoveryStore}
  from "../src/trusted-operational-recovery-store.ts";

const sessionId="signed-engineer-handoff-crash",baseRevision="b".repeat(40);
const operational={sessionId,baseRevision,credentialId:"urn:test:operational-issue"};
async function setup(){
  const home=await mkdtemp(join(tmpdir(),"two-root-crash-recovery-"));
  const operationalDir=join(home,"operational");
  const {mkdir}=await import("node:fs/promises");
  await mkdir(operationalDir,{mode:0o700});
  return {
    home,operationalDir,
    operational:new TrustedOperationalRecoveryStore(operationalDir),
    close:()=>rm(home,{recursive:true,force:true})
  };
}

test("a pending operational intent survives a restart and blocks reuse until retired",async()=>{
  const f=await setup();
  try{
    // The intent MUST exist before any external issuance.
    await f.operational.recordIntent(operational);
    const restarted=new TrustedOperationalRecoveryStore(f.operationalDir);
    assert.equal((await restarted.pending()).length,1);
    await assert.rejects(restarted.assertFreshSession(sessionId),/orphaned root intent/);
    await assert.rejects(restarted.assertFreshSession("another-session"),/orphaned root intent/);
    await assert.rejects(restarted.recordIntent({
      ...operational,credentialId:"urn:test:second-operational-root"
    }),/orphaned root intent/);
    // Retirement must name exactly the recorded Root.
    await assert.rejects(restarted.markReconciled({
      ...operational,credentialId:"urn:test:other-root"
    }),/does not match immutable issued-root intent/);
    assert.equal((await restarted.pending()).length,1);
    await restarted.markReconciled(operational);
    await restarted.assertClean();
    await restarted.retiredForSession(sessionId,baseRevision,operational.credentialId);
    // A retired session is never a fresh approval.
    await assert.rejects(restarted.assertFreshSession(sessionId),
      /reconciled session cannot be reused/);
    await restarted.assertFreshSession("another-session");
  }finally{await f.close();}
});

test("retired root tombstone cannot be overwritten by a duplicate pending record",async()=>{
  const f=await setup();
  try{
    await f.operational.recordIntent(operational);
    await f.operational.markReconciled(operational);
    const [retired]=await readdir(f.operationalDir);
    const retiredPath=join(f.operationalDir,retired);
    const original=await readFile(retiredPath,"utf8");
    // Even deliberate presence of both names is an integrity failure.
    const pending=join(f.operationalDir,retired.replace(".retired.",".pending."));
    await writeFile(pending,JSON.stringify({
      schema_version:1,
      session_id:sessionId,base_revision:baseRevision,
      credential_id:"urn:test:forged-new-root"})+"\n",{mode:0o600});
    await assert.rejects(f.operational.pending(),/duplicate retired and pending/);
    await assert.rejects(f.operational.markReconciled({
      ...operational,credentialId:"urn:test:forged-new-root"
    }),error=>(error as NodeJS.ErrnoException).code==="EEXIST");
    assert.equal(await readFile(retiredPath,"utf8"),original);
  }finally{await f.close();}
});

test("operational recovery rejects corrupted or publicly readable journal",async()=>{
  const f=await setup();
  try{
    await f.operational.recordIntent(operational);
    const [entry]=await readdir(f.operationalDir);
    const path=join(f.operationalDir,entry);
    await writeFile(path,"{");
    await assert.rejects(f.operational.pending(),/unsafe or incomplete recovery record/);
    await writeFile(path,"{"+ " ".repeat(90));
    await assert.rejects(f.operational.pending(),/Unexpected end of JSON input|Expected property name|JSON/);
    await rm(path);
    await chmod(f.operationalDir,0o755);
    await assert.rejects(f.operational.assertClean(),/owner-only/);
  }finally{await f.close();}
});
