import assert from "node:assert/strict";
import test from "node:test";
import {CREATE_STAGING_PREFIX,RESERVED_STAGING_PREFIXES,UPDATE_STAGING_PREFIX,
  WRITE_SET_STAGING_PREFIX,WRITE_SET_STAGING_REF,isReservedStagingBranch} from "../src/staging-refs.ts";
import {GiteaClient} from "../src/gitea-client.ts";
import {ProviderConflictError} from "../src/errors.ts";

test("current and earlier staging prefixes are all reserved",()=>{
  for(const prefix of [UPDATE_STAGING_PREFIX,CREATE_STAGING_PREFIX,WRITE_SET_STAGING_PREFIX,
    "feature/r302-internal-","feature/r3832-create-","feature/w2-write-set-"]){
    assert.ok(RESERVED_STAGING_PREFIXES.includes(prefix),prefix);
    assert.equal(isReservedStagingBranch(prefix+"0".repeat(28)),true,prefix);
  }
  for(const branch of ["feature/sample-change","feature/delemas-staging","feature/w2-write","main"])
    assert.equal(isReservedStagingBranch(branch),false,branch);
  assert.match(WRITE_SET_STAGING_PREFIX+"a".repeat(28),WRITE_SET_STAGING_REF);
  assert.doesNotMatch("feature/w2-write-set-"+"a".repeat(28),WRITE_SET_STAGING_REF);
});

test("no reserved staging ref can be a CAS target or a create target",async()=>{
  let calls=0;
  const client=new GiteaClient({baseUrl:"http://g.invalid",token:"t",owner:"thesis",
    repository:"sample-app",baseBranch:"main",fetchFn:async()=>{calls++;return Response.json({});}});
  for(const prefix of RESERVED_STAGING_PREFIXES){
    const branch=prefix+"x";
    await assert.rejects(client.updateFileWithHeadCas({branch,path:"a.ts",content:"x",message:"m",
      requestId:"r",expectedHeadSha:"a".repeat(40),expectedBlobSha:"b".repeat(40)}),ProviderConflictError,branch);
    await assert.rejects(client.createFileWithHeadCas({branch,path:"a.ts",content:"x",message:"m",
      requestId:"r",expectedHeadSha:"a".repeat(40)}),ProviderConflictError,branch);
    await assert.rejects(client.casBranchToCommit(branch,"a".repeat(40),"b".repeat(40)),ProviderConflictError,branch);
  }
  assert.equal(calls,0,"denied before any Gitea request");
});
