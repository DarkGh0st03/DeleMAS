import {SAMPLE_PROJECT_PROFILE} from "../../../packages/plan-contracts/test/fixtures/sample-project-profile.mjs";
import assert from "node:assert/strict";
import test from "node:test";
import { RunnerClient } from "../src/runner-client.ts";
import {projectProfileDigest,validateProjectProfile} from "../../../packages/plan-contracts/src/project-profile.mjs";
const PROFILE_SHA=projectProfileDigest(SAMPLE_PROJECT_PROFILE);

const request = {
  request_id: "req-runner-client",
  repository: "gitea://gitea.local/thesis/sample-app",
  branch: "feature/sample-change",
  commit_sha: "a".repeat(40),
  profile: "poc-default" as const
};

test("RunnerClient sends the exact authorized SHA and validates the response binding", async () => {
  let observedBody: unknown;
  let observedAuthorization = "";

  const client = new RunnerClient({projectProfile:SAMPLE_PROJECT_PROFILE,
    baseUrl: "http://runner.internal:8095/",
    gatewayToken: "gateway-runner-secret",
    fetchFn: async (_url, init) => {
      observedAuthorization = String((init?.headers as Record<string, string>)?.authorization);
      observedBody = JSON.parse(String(init?.body));
      return new Response(
        JSON.stringify({
          request_id: request.request_id,
          repository: request.repository,
          branch: request.branch,
          tested_commit_sha: request.commit_sha,
          runner_profile: "poc-default",project_profile_sha256:PROFILE_SHA,
          status: "pass",
          phases: [
            { phase: "dependency_install", status: "pass" }
          ],
          project_tests: {
            status: "pass",
            phases: [{ phase: "dependency_install", status: "pass" }]
          },
          log_reference: "runner-log://abc"
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    }
  });

  const result = await client.run(request);

  assert.equal(observedAuthorization, "Bearer gateway-runner-secret");
  assert.deepEqual(observedBody,{...request,project_profile:SAMPLE_PROJECT_PROFILE,project_profile_sha256:PROFILE_SHA});
  assert.equal(result.tested_commit_sha, request.commit_sha);
  assert.equal(result.status, "pass");
  assert.equal(result.project_tests?.status, "pass");
});

test("RunnerClient fails closed on a mismatched tested SHA", async () => {
  const client = new RunnerClient({projectProfile:SAMPLE_PROJECT_PROFILE,
    baseUrl: "http://runner.internal:8095",
    gatewayToken: "gateway-runner-secret",
    fetchFn: async () =>
      new Response(
        JSON.stringify({
          request_id: request.request_id,
          repository: request.repository,
          branch: request.branch,
          tested_commit_sha: "b".repeat(40),
          runner_profile: "poc-default",project_profile_sha256:PROFILE_SHA,
          status: "pass",
          phases: []
        }),
        { status: 200 }
      )
  });

  await assert.rejects(
    () => client.run(request),
    /does not match the authorized request/u
  );
});

test("RunnerClient maps Runner failures to provider unavailability", async () => {
  const client = new RunnerClient({projectProfile:SAMPLE_PROJECT_PROFILE,
    baseUrl: "http://runner.internal:8095",
    gatewayToken: "gateway-runner-secret",
    fetchFn: async () =>
      new Response(JSON.stringify({ error: "runner_execution_failed" }), {
        status: 503
      })
  });

  await assert.rejects(
    () => client.run(request),
    /Controlled Test Runner returned HTTP 503/u
  );
});


test("AUD-010: Gateway caller abort reaches outgoing authenticated Runner HTTP request",async()=>{
  const aborter=new AbortController();
  let requestStarted!:()=>void;
  const started=new Promise<void>(resolve=>{requestStarted=resolve;});
  let receivedSignal:AbortSignal|undefined;
  const client=new RunnerClient({projectProfile:SAMPLE_PROJECT_PROFILE,
    baseUrl:"http://runner.internal:8095",
    gatewayToken:"gateway-runner-secret",
    fetchFn:async(_url,init)=>{
      receivedSignal=init?.signal as AbortSignal|undefined;
      assert.ok(receivedSignal);
      assert.equal((init?.headers as Record<string,string>).authorization,
        "Bearer gateway-runner-secret");
      requestStarted();
      return await new Promise<Response>((_resolve,reject)=>{
        receivedSignal!.addEventListener("abort",()=>reject(new Error("runner request canceled")),{once:true});
      });
    }
  });
  const promise=client.run(request,aborter.signal);
  await started;
  aborter.abort();
  await assert.rejects(promise,/Controlled Test Runner request failed/);
  assert.equal(receivedSignal?.aborted,true);
});

test("AUD-010: already aborted Gateway signal prevents a Runner HTTP call",async()=>{
  const aborter=new AbortController();
  aborter.abort();
  let calls=0;
  const client=new RunnerClient({projectProfile:SAMPLE_PROJECT_PROFILE,
    baseUrl:"http://runner.internal:8095",
    gatewayToken:"gateway-runner-secret",
    fetchFn:async()=>{calls++;return new Response("{}");}
  });
  await assert.rejects(client.run(request,aborter.signal),/request failed/);
  assert.equal(calls,0);
});

test("RunnerClient accepts only bounded Vitest paths in a genuine failure",async()=>{
  const client=new RunnerClient({projectProfile:SAMPLE_PROJECT_PROFILE,
    baseUrl:"http://runner.internal:8095",
    gatewayToken:"private-runner-token",
    fetchFn:async()=>new Response(JSON.stringify({
      request_id:request.request_id,
      repository:request.repository,
      branch:request.branch,
      tested_commit_sha:request.commit_sha,
      runner_profile:"poc-default",project_profile_sha256:PROFILE_SHA,status:"fail",
      phases:[{phase:"frontend_tests",status:"fail"}],
      project_tests:{status:"fail",
        phases:[{phase:"frontend_tests",status:"fail"}]},
      failing_test_files:[
        "tests/frontend/access.test.tsx",
        "tests/frontend/../private.test.ts",
        "tests/backend/internal.test.ts",
        "src/outside-profile.test.ts"
      ],
      secret:"DO_NOT_DISCLOSE"
    }),{status:200})
  });
  const result=await client.run(request);
  // Any test source of the approved profile; never paths outside it.
  assert.deepEqual(result.failing_test_files,["tests/frontend/access.test.tsx",
    "tests/backend/internal.test.ts"]);
  assert.ok(!JSON.stringify(result).includes("DO_NOT_DISCLOSE"));
});

test("RunnerClient carries failed test messages only for kept failing files",async()=>{
  const ok={file:"tests/frontend/access.test.tsx",test:"access > hides admin link",
    message:"AssertionError: expected true to be false"};
  const body=(test_failures:unknown)=>({request_id:request.request_id,repository:request.repository,
    branch:request.branch,tested_commit_sha:request.commit_sha,runner_profile:"poc-default",
    project_profile_sha256:PROFILE_SHA,status:"fail",
    phases:[{phase:"frontend_tests",status:"fail"}],
    project_tests:{status:"fail",phases:[{phase:"frontend_tests",status:"fail"}]},
    failing_test_files:["tests/frontend/access.test.tsx","src/outside-profile.test.ts"],test_failures});
  const run=(test_failures:unknown)=>new RunnerClient({projectProfile:SAMPLE_PROJECT_PROFILE,
    baseUrl:"http://runner.internal:8095",gatewayToken:"private-runner-token",
    fetchFn:async()=>new Response(JSON.stringify(body(test_failures)),{status:200})}).run(request);
  assert.deepEqual((await run([ok])).test_failures,[ok]);
  // A message for a file outside the profile, or a malformed one, is dropped.
  for(const bad of [[{...ok,file:"src/outside-profile.test.ts"}],[{...ok,message:"x\n    at y"}],"text"])
    assert.equal((await run(bad)).test_failures,undefined);
  // A PASS can never carry failure messages.
  const pass=new RunnerClient({projectProfile:SAMPLE_PROJECT_PROFILE,
    baseUrl:"http://runner.internal:8095",gatewayToken:"private-runner-token",
    fetchFn:async()=>new Response(JSON.stringify({...body([ok]),status:"pass",failing_test_files:undefined}),{status:200})});
  await assert.rejects(pass.run(request),/contradictory failure evidence/u);
});

test("RunnerClient carries compiler error messages only for a failed typecheck",async()=>{
  const error={file:"apps/backend/src/users/user.service.ts",line:41,code:"TS2339",
    message:"Property 'workEmail' does not exist on type 'UserSummary'."};
  const run=(phase:string)=>new RunnerClient({projectProfile:SAMPLE_PROJECT_PROFILE,
    baseUrl:"http://runner.internal:8095",gatewayToken:"private-runner-token",
    fetchFn:async()=>new Response(JSON.stringify({request_id:request.request_id,
      repository:request.repository,branch:request.branch,tested_commit_sha:request.commit_sha,
      runner_profile:"poc-default",project_profile_sha256:PROFILE_SHA,status:"fail",
      phases:[{phase,status:"fail"}],project_tests:{status:"fail",phases:[{phase,status:"fail"}]},
      typecheck_errors:[error]}),{status:200})}).run(request);
  assert.deepEqual((await run("typecheck")).typecheck_errors,[error]);
  assert.equal((await run("backend_tests")).typecheck_errors,undefined);
});

test("RunnerClient carries only valid fileless TypeScript codes",async()=>{
  const secret="PRIVATE_COMPILER_MESSAGE";
  const fixture={request_id:request.request_id,repository:request.repository,
    branch:request.branch,tested_commit_sha:request.commit_sha,
    runner_profile:"poc-default",project_profile_sha256:PROFILE_SHA,status:"fail",
    phases:[{phase:"typecheck",status:"fail"}],
    typecheck_error_codes:["TS2304","TS2688"],private_message:secret};
  const run=async data=>new RunnerClient({projectProfile:SAMPLE_PROJECT_PROFILE,
    baseUrl:"http://runner.internal:8095",gatewayToken:"private-runner-token",
    fetchFn:async()=>new Response(JSON.stringify(data),{status:200})
  }).run(request);
  const actual=await run(fixture);
  assert.deepEqual(actual.typecheck_error_codes,["TS2304","TS2688"]);
  assert.ok(!JSON.stringify(actual).includes(secret));
  const malformed=await run({...fixture,typecheck_error_codes:["TS2688","TS2304"]});
  assert.deepEqual(malformed.typecheck_error_codes,[]);
  const nonCompiler=await run({...fixture,phases:[{phase:"frontend_tests",status:"fail"}]});
  assert.equal(nonCompiler.typecheck_error_codes,undefined);
});


test("RunnerClient carries JUnit failed-test messages only for a phase that declares a failure report",async()=>{
  const ok={file:"tests/e2e/access.spec.ts",test:"admin sees the list",
    message:"Location: tests/e2e/access.spec.ts:12:39\nError: locator.click: Test timeout of 30000ms exceeded."};
  const profileWith=(report:"junit"|undefined)=>validateProjectProfile({...JSON.parse(JSON.stringify(SAMPLE_PROJECT_PROFILE)),
    phases:SAMPLE_PROJECT_PROFILE.phases.map(p=>p.name==="playwright_e2e"
      ?{name:p.name,command:p.command,...(report?{failure_report:report}:{})}:{...p}),
    test_sources:{roots:["tests/backend","tests/frontend","tests/e2e"],suffixes:[".test.ts",".test.tsx",".spec.ts"]}});
  const run=(profile:ReturnType<typeof validateProjectProfile>)=>new RunnerClient({projectProfile:profile,
    baseUrl:"http://runner.internal:8095",gatewayToken:"private-runner-token",
    fetchFn:async()=>new Response(JSON.stringify({request_id:request.request_id,repository:request.repository,
      branch:request.branch,tested_commit_sha:request.commit_sha,runner_profile:"poc-default",
      project_profile_sha256:projectProfileDigest(profile),status:"fail",
      phases:profile.phases.map((p,i)=>({phase:p.name,status:i<5?"pass":"fail"})),
      project_tests:{status:"fail",phases:profile.phases.map((p,i)=>({phase:p.name,status:i<5?"pass":"fail"}))},
      failing_test_files:["tests/e2e/access.spec.ts"],test_failures:[ok]}),{status:200})}).run(request);
  const junit=await run(profileWith("junit"));
  assert.deepEqual(junit.failing_test_files,["tests/e2e/access.spec.ts"]);
  assert.deepEqual(junit.test_failures,[ok]);
  // The same data for a phase without a declared report is ignored.
  const undeclared=await run(profileWith(undefined));
  assert.equal(undeclared.failing_test_files,undefined);
  assert.equal(undeclared.test_failures,undefined);
});
