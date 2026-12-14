import {SAMPLE_PROJECT_PROFILE} from "../../../packages/plan-contracts/test/fixtures/sample-project-profile.mjs";
import {validateProjectProfile} from "../../../packages/plan-contracts/src/project-profile.mjs";
import {projectProfileDigest} from "../../../packages/plan-contracts/src/project-profile.mjs";
import assert from "node:assert/strict";
import test from "node:test";
import { resolve } from "node:path";
import {spawnSync} from "node:child_process";
import {
  IsolatedDockerRunnerExecutor,
  isolatedDockerCliEnvironment
} from "../src/isolated-executor.ts";

const request = {
  request_id: "req-run-6b",
  repository: "gitea://gitea.local/thesis/sample-app",
  branch: "feature/sample-change",
  commit_sha: "a".repeat(40),
  profile: "poc-default" as const,
  project_profile: SAMPLE_PROJECT_PROFILE,
  project_profile_sha256: projectProfileDigest(SAMPLE_PROJECT_PROFILE)
};
// A Vitest phase also writes its JSON report (source of failed test messages).
const runnerFixedPhaseCommands = SAMPLE_PROJECT_PROFILE.phases.map(p => ({phase: p.name,
  command: p.failure_report === "vitest"
    ? `${p.command} --reporter=default --reporter=json --outputFile=/tmp/runner-${p.name}-vitest.json`
    : p.command}));

const config = {
  gitea_base_url: "http://127.0.0.1:3000",
  gitea_token: "runner-read-only-secret",
  phase_timeout_ms: 10_000,
  log_dir: "/tmp/delemas-runner-test-logs"
};

test("Phase 6B fixed pipeline contains no caller-controlled command", () => {
  assert.deepEqual(
    runnerFixedPhaseCommands.map((entry) => entry.phase),
    [
      "dependency_install",
      "typecheck",
      "backend_tests",
      "frontend_tests",
      "build",
      "playwright_e2e"
    ]
  );
  assert.equal(
    runnerFixedPhaseCommands.some((entry) => entry.command.includes(request.request_id)),
    false
  );
});

test("Phase 6B Playwright phase boots the controlled app services before E2E", () => {
  const command = runnerFixedPhaseCommands.find(
    (entry) => entry.phase === "playwright_e2e"
  )?.command;
  assert.ok(command);
  assert.match(command, /npm run start -w @sample\/backend/u);
  assert.match(command, /npm run dev -w @sample\/frontend/u);
  assert.match(command, /wait_port 3000/u);
  assert.match(command, /wait_port 5173/u);
  // One shared mutable Backend is used by all project specs. Baseline
  // ACTIVE observations must not overlap the suspension transition.
  assert.match(command, /npm run test:e2e -- --workers=1(?:$|[ ;])/u);
});

test("isolated executor pins branch head to the exact requested SHA and destroys its container", async () => {
  const calls: Array<{ command: string; args: string[] }> = [];
  let fetchCount = 0;

  const executor = new IsolatedDockerRunnerExecutor(config, {
    fetch_fn: async () => {
      fetchCount += 1;
      if (fetchCount === 1) {
        return new Response(
          JSON.stringify({ commit: { id: request.commit_sha } }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      return new Response(Buffer.from("fake-tar-gz"), {
        status: 200,
        headers: { "content-type": "application/gzip" }
      });
    },
    command_runner: async (command, args) => {
      calls.push({ command, args });
      return {
        exit_code: 0,
        stdout: "",
        stderr: "",
        timed_out: false
      };
    }
  });

  const result = await executor.run(request);

  assert.equal(result.status, "pass");
  assert.equal(result.tested_commit_sha, request.commit_sha);
  assert.equal(result.phases.length, result.project_tests?.phases.length,
    "PASS reports only the phases of the project profile");

  const dockerExecCalls = calls.filter(
    (call) => call.command === "docker" &&
      call.args[0] === "exec" && call.args[2] === "bash"
  );
  assert.equal(calls.some((call) => call.command === "tar"), false,
    "Archive extraction must not depend on host tar");
  const extract = calls.find((call) =>
    call.command === "docker" && call.args[0] === "exec" &&
    call.args[2] === "tar");
  assert.ok(extract, "Runner must extract archive inside its Linux container");
  assert.deepEqual(extract.args.slice(2, 6),
    ["tar", "-xzf", "/workspace/.runner-source.tar.gz", "-C"]);
  assert.deepEqual(
    dockerExecCalls.map((call) => call.args.at(-1)),
    runnerFixedPhaseCommands.map((entry) => entry.command)
  );

  const cleanup = calls.find(
    (call) =>
      call.command === "docker" &&
      call.args[0] === "rm" &&
      call.args[1] === "-f"
  );
  assert.ok(cleanup, "expected ephemeral container cleanup");
});

test("isolated executor fails closed before materialization when branch head changed", async () => {
  const calls: Array<{ command: string; args: string[] }> = [];

  const executor = new IsolatedDockerRunnerExecutor(config, {
    fetch_fn: async () =>
      new Response(
        JSON.stringify({ commit: { id: "b".repeat(40) } }),
        { status: 200, headers: { "content-type": "application/json" } }
      ),
    command_runner: async (command, args) => {
      calls.push({ command, args });
      return {
        exit_code: 0,
        stdout: "",
        stderr: "",
        timed_out: false
      };
    }
  });

  await assert.rejects(
    () => executor.run(request),
    /exact-SHA precondition failed/u
  );
  assert.deepEqual(calls, []);
});

test("fixed pipeline stops after a failing phase and marks later phases skipped", async () => {
  let fetchCount = 0;
  let execCount = 0;

  const executor = new IsolatedDockerRunnerExecutor(config, {
    fetch_fn: async () => {
      fetchCount += 1;
      if (fetchCount === 1) {
        return new Response(JSON.stringify({ commit: { id: request.commit_sha } }), {
          status: 200,
          headers: { "content-type": "application/json" }
        });
      }
      return new Response(Buffer.from("fake-tar-gz"), { status: 200 });
    },
    command_runner: async (command, args) => {
      if (command === "docker" && args[0] === "exec" && args[2] === "bash") {
        execCount += 1;
        if (execCount === 2) {
          return {
            exit_code: 2,
            stdout: "",
            stderr: "apps/backend/src/users/user.ts(23,7): error TS2304: PRIVATE_CODE",
            timed_out: false
          };
        }
      }
      return {
        exit_code: 0,
        stdout: "",
        stderr: "",
        timed_out: false
      };
    }
  });

  const result = await executor.run(request);

  assert.equal(result.status, "fail");
  assert.equal(result.phases[0].status, "pass");
  assert.equal(result.phases[1].status, "fail");
  assert.equal(result.phases[2].status, "skipped");
  assert.deepEqual(result.typecheck_diagnostics,[{
    path:"apps/backend/src/users/user.ts",line:23,column:7,code:"TS2304"
  }]);
  // The compiler message reaches the repair loop as bounded untrusted data.
  assert.deepEqual(result.typecheck_errors,[{
    file:"apps/backend/src/users/user.ts",line:23,code:"TS2304",message:"PRIVATE_CODE"
  }]);
  assert.equal(execCount, 2);
});

test("Runner fails closed on Linux-container archive extraction error and cleans Docker",async()=>{
  const calls:Array<{command:string;args:string[]}>= [];
  let fetchCount=0;
  const executor=new IsolatedDockerRunnerExecutor(config,{
    fetch_fn:async()=>{
      fetchCount++;
      if(fetchCount===1)return new Response(JSON.stringify({
        commit:{id:request.commit_sha}
      }),{status:200,headers:{"content-type":"application/json"}});
      return new Response(Buffer.from("invalid archive"),{status:200});
    },
    command_runner:async(command,args)=>{
      calls.push({command,args});
      const failed=command==="docker" && args[0]==="exec" && args[2]==="tar";
      return {exit_code:failed?2:0,stdout:"",stderr:failed?"UNTRUSTED ARCHIVE DETAILS":"",timed_out:false};
    }
  });
  await assert.rejects(()=>executor.run(request),
    /Could not materialize exact repository archive: container tar exit 2/u);
  assert.ok(calls.some(call=>call.command==="docker"&&call.args[0]==="rm"&&call.args[1]==="-f"),
    "Isolated Runner container must be cleaned after extraction failure");
  assert.equal(calls.some(call=>call.command==="tar"),false);
  assert.equal(calls.some(call=>call.command==="docker"&&call.args[0]==="exec"&&call.args[2]==="bash"),
    false,"Never start project tests after untrusted archive extraction failure");
});

function archiveFixtureFetch() {
  let calls = 0;
  return async (): Promise<Response> => {
    calls += 1;
    if (calls === 1) {
      return new Response(JSON.stringify({ commit: { id: request.commit_sha } }), { status: 200 });
    }
    return new Response(Buffer.from("fake-tar-gz"), { status: 200 });
  };
}

test("AUD-009: ambiguous Docker create failure still removes its unique container name", async () => {
  const commands: string[] = [];
  const executor = new IsolatedDockerRunnerExecutor(config, {
    fetch_fn: archiveFixtureFetch(),
    command_runner: async (command, args) => {
      commands.push(command + " " + args.join(" "));
      return { exit_code: args[0] === "create" ? 2 : 0, stdout: "", stderr: "", timed_out: false };
    }
  });
  await assert.rejects(() => executor.run(request), /Could not create isolated Runner container/u);
  assert.equal(commands.some(cmd => cmd.startsWith("docker rm -f delemas-runner-")), true);
});

test("AUD-009: a failed Docker remove invalidates even an otherwise passing run", async () => {
  const executor = new IsolatedDockerRunnerExecutor(config, {
    fetch_fn: archiveFixtureFetch(),
    command_runner: async (_command, args) => ({
      exit_code: args[0] === "rm" ? 9 : 0,
      stdout: "",
      stderr: args[0] === "rm" ? "daemon unavailable" : "",
      timed_out: false
    })
  });
  await assert.rejects(() => executor.run(request), /Runner Docker container cleanup failed/u);
});

test("AUD-009: no-such-container is safe after failed Docker create", async () => {
  const executor = new IsolatedDockerRunnerExecutor(config, {
    fetch_fn: archiveFixtureFetch(),
    command_runner: async (_command, args) => ({
      exit_code: args[0] === "create" ? 1 : args[0] === "rm" ? 1 : 0,
      stdout: "",
      stderr: args[0] === "rm" ? "Error response from daemon: No such container: removed" : "",
      timed_out: false
    })
  });
  await assert.rejects(() => executor.run(request), /Could not create isolated Runner container/u);
});

test("AUD-009: timed-out Docker create also triggers cleanup attempt", async () => {
  let sawRm = false;
  const executor = new IsolatedDockerRunnerExecutor(config, {
    fetch_fn: archiveFixtureFetch(),
    command_runner: async (_command, args) => {
      if (args[0] === "rm") sawRm = true;
      return { exit_code: 1, stdout: "", stderr: "", timed_out: args[0] === "create" };
    }
  });
  await assert.rejects(() => executor.run(request), /Runner Docker container cleanup failed/u);
  assert.equal(sawRm, true);
});


test("AUD-010: total Runner budget cannot exceed Gateway reserve",()=>{
  assert.throws(()=>new IsolatedDockerRunnerExecutor({
    ...config,total_timeout_ms:840_001
  }),/total timeout/);
  assert.throws(()=>new IsolatedDockerRunnerExecutor({
    ...config,total_timeout_ms:0
  }),/total timeout/);
  assert.doesNotThrow(()=>new IsolatedDockerRunnerExecutor({
    ...config,total_timeout_ms:840_000
  }));
});

test("AUD-010: caller abort during Docker work cancels run and still removes container",async()=>{
  const controller=new AbortController();
  const commands:Array<{args:string[];timeout:number;hasSignal:boolean}>=[];
  const executor=new IsolatedDockerRunnerExecutor({
    ...config,total_timeout_ms:10_000
  },{
    fetch_fn:archiveFixtureFetch(),
    command_runner:async(_command,args,options)=>{
      commands.push({args,timeout:options.timeout_ms,hasSignal:Boolean(options.signal)});
      if(args[0]==="start")controller.abort(new Error("caller disconnected"));
      return {exit_code:0,stdout:"",stderr:"",timed_out:false};
    }
  });
  await assert.rejects(()=>executor.run(request,controller.signal),
    /caller disconnected/);
  assert.ok(commands.some(x=>x.args[0]==="create"));
  assert.ok(commands.some(x=>x.args[0]==="start"));
  const cleanup=commands.find(x=>x.args[0]==="rm"&&x.args[1]==="-f");
  assert.ok(cleanup,"Even canceled work must remove its unique Docker container");
  assert.equal(cleanup.hasSignal,false,"Cleanup must not inherit aborted caller signal");
  assert.equal(cleanup.timeout,10_000,"Preserve smaller cleanup timeout");
  assert.equal(commands.some(x=>x.args[0]==="cp"),false);
  assert.ok(commands.filter(x=>x.args[0]!=="rm").every(x=>x.hasSignal));
});

test("AUD-010: total budget limits per-stage wait and keeps a short independent cleanup",async()=>{
  const seen:Array<{args:string[];timeout:number;hasSignal:boolean}>=[];
  const executor=new IsolatedDockerRunnerExecutor({
    ...config,phase_timeout_ms:600_000,total_timeout_ms:900
  },{
    fetch_fn:archiveFixtureFetch(),
    command_runner:async(_command,args,options)=>{
      seen.push({args,timeout:options.timeout_ms,hasSignal:Boolean(options.signal)});
      return {exit_code:0,stdout:"",stderr:"",timed_out:false};
    }
  });
  const result=await executor.run(request);
  assert.equal(result.status,"pass");
  const commands=seen.filter(x=>x.args[0]!=="rm");
  assert.ok(commands.length>=7);
  assert.ok(commands.every(x=>x.timeout>0&&x.timeout<=900));
  assert.ok(commands.every(x=>x.hasSignal));
  const cleanup=seen.find(x=>x.args[0]==="rm");
  assert.ok(cleanup);
  assert.equal(cleanup.timeout,30_000);
  assert.equal(cleanup.hasSignal,false);
});

test("AUD-010: expiration mid-pipeline cannot return PASS and cleanup runs",async()=>{
  let sawCreate=false,sawCleanup=false;
  const executor=new IsolatedDockerRunnerExecutor({
    ...config,total_timeout_ms:80,phase_timeout_ms:600_000
  },{
    fetch_fn:archiveFixtureFetch(),
    command_runner:async(_command,args)=>{
      if(args[0]==="create"){
        sawCreate=true;
        await new Promise(resolve=>setTimeout(resolve,125));
      }
      if(args[0]==="rm")sawCleanup=true;
      return {exit_code:0,stdout:"",stderr:"",timed_out:false};
    }
  });
  await assert.rejects(()=>executor.run(request));
  assert.equal(sawCreate,true);
  assert.equal(sawCleanup,true);
});

test("Vitest failed suites return only bounded filenames without raw error text",async()=>{
  let fetchCount=0;
  const worker=new IsolatedDockerRunnerExecutor(config,{
    fetch_fn:async()=>{
      fetchCount++;
      return fetchCount===1
        ?new Response(JSON.stringify({commit:{id:request.commit_sha}}),
            {status:200,headers:{"content-type":"application/json"}})
        :new Response(Buffer.from("test-archive"),{status:200});
    },
    command_runner:async(command,args)=>{
      if(command==="docker"&&args[0]==="exec"&&args[2]==="bash"&&
         String(args[4]).includes("vitest run tests/frontend")){
        return {exit_code:1,timed_out:false,
          stdout:" FAIL  tests/frontend/access.test.tsx > " +
            "SECRET_TEST_TITLE_MUST_NOT_LEAK",
          stderr:"AssertionError PRIVATE_ASSERTION_CONTENT"};
      }
      return {exit_code:0,timed_out:false,stdout:"",stderr:""};
    }
  });
  const result=await worker.run(request);
  assert.equal(result.status,"fail");
  assert.deepEqual(result.failing_test_files,["tests/frontend/access.test.tsx"]);
  assert.ok(!JSON.stringify(result).includes("SECRET_TEST_TITLE"));
  assert.ok(!JSON.stringify(result).includes("PRIVATE_ASSERTION"));
  assert.equal(result.phases.find(p=>p.phase==="build")?.status,"skipped");
});

test("A real Playwright command failure produces sanitized locations on exact SHA and cleans up",async()=>{
  let fetched=0,cleaned=false;
  const worker=new IsolatedDockerRunnerExecutor(config,{
    fetch_fn:async()=>++fetched===1
      ?new Response(JSON.stringify({commit:{id:request.commit_sha}}),{status:200})
      :new Response(Buffer.from("test-archive"),{status:200}),
    command_runner:async(_command,args)=>{
      if(args[0]==="rm")cleaned=true;
      if(args[0]==="exec"&&String(args[4]).includes("npm run test:e2e"))
        return {exit_code:1,timed_out:false,stdout:
          "tests/e2e/user-profile.spec.ts:8:55\nexpect(locator).toBeVisible() failed\nPRIVATE_SOURCE",
          stderr:"PRIVATE_CREDENTIAL"};
      return {exit_code:0,timed_out:false,stdout:"",stderr:""};
    }
  });
  const result=await worker.run(request);
  assert.equal(result.tested_commit_sha,request.commit_sha);
  assert.equal(result.phases.find(p=>p.phase==="playwright_e2e")?.status,"fail");
  assert.equal(result.project_e2e_failure?.locations[0]?.check_id,"user-profile");
  assert.equal(cleaned,true);
  assert.doesNotMatch(JSON.stringify(result),/PRIVATE_SOURCE|PRIVATE_CREDENTIAL/);
});

test("host Docker CLI subprocess strips every inherited Gemini, GitHub, injected Node and shell credential",()=>{
 const parent={
  PATH:process.env.PATH??"/usr/bin",
  HOME:process.env.HOME??"/tmp",
  DOCKER_HOST:"unix:///var/run/docker.sock",
  GEMINI_API_KEY:"forbidden-google-secret",
  GOOGLE_API_KEY:"forbidden-second-google-secret",
  OPENAI_API_KEY:"forbidden-openai-secret",
  GH_TOKEN:"forbidden-github-token",
  GITHUB_TOKEN:"forbidden-github-app-token",
  ACTIONS_ID_TOKEN_REQUEST_TOKEN:"forbidden-oidc-token",
  ACTIONS_ID_TOKEN_REQUEST_URL:"https://example.invalid/oidc",
  NODE_OPTIONS:"--require malicious-bootstrap.js",
  LD_PRELOAD:"/tmp/malicious.so",
  HTTPS_PROXY:"https://user:password@example.invalid",
  UNSCOPED_BEARER_TOKEN:"forbidden-private-token"
 };
 const safe=isolatedDockerCliEnvironment(parent);
 assert.equal(Object.getPrototypeOf(safe),null);
 assert.equal(safe.PATH,parent.PATH);
 assert.equal(safe.HOME,parent.HOME);
 assert.equal(safe.DOCKER_HOST,parent.DOCKER_HOST);
 for(const key of Object.keys(parent).filter(k=>![
  "PATH","HOME","DOCKER_HOST"
 ].includes(k)))assert.equal(safe[key],undefined,key);
 assert.equal(JSON.stringify(safe).includes("forbidden"),false);
 const probe=spawnSync(process.execPath,["-e",
  "process.stdout.write(JSON.stringify({google:process.env.GEMINI_API_KEY,github:process.env.GH_TOKEN,oidc:process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN,docker:process.env.DOCKER_HOST,preload:process.env.LD_PRELOAD}))"
 ],{encoding:"utf8",timeout:5000,env:safe});
 assert.equal(probe.status,0);
 assert.deepEqual(JSON.parse(probe.stdout),{
  docker:"unix:///var/run/docker.sock"
 });
});

test("Docker subprocess allowlist ignores unknown keys, empty and control-character values",()=>{
 const input={
  HOME:"/home/runner",DOCKER_HOST:"tcp://docker.local:2376",
  DOCKER_TLS_VERIFY:"1",DOCKER_CERT_PATH:"/home/runner/.docker/certs",
  DOCKER_CONFIG:"/home/runner/.docker",
  EXFILTRATION_ENDPOINT:"https://elsewhere.invalid",
  LANG:"en_US.UTF-8",
  PATH:"/bin:\n/tmp/evil",
  TMPDIR:"/tmp\0injected",
  TEMP:""
 };
 const env=isolatedDockerCliEnvironment(input);
 assert.deepEqual({...env},{
  HOME:input.HOME,DOCKER_HOST:input.DOCKER_HOST,
  DOCKER_TLS_VERIFY:"1",DOCKER_CERT_PATH:input.DOCKER_CERT_PATH,
  DOCKER_CONFIG:input.DOCKER_CONFIG,LANG:input.LANG
 });
});


// A JUnit phase: the profile command writes JUnit XML to $DELEMAS_TEST_REPORT.
const JUNIT_PROFILE = validateProjectProfile({...JSON.parse(JSON.stringify(SAMPLE_PROJECT_PROFILE)),
  phases: SAMPLE_PROJECT_PROFILE.phases.map(p => p.name === "playwright_e2e"
    ? {name: p.name, command: "PLAYWRIGHT_JUNIT_OUTPUT_NAME=\"$DELEMAS_TEST_REPORT\" npm run test:e2e -- --reporter=line,junit",
       failure_report: "junit"} : {...p}),
  test_sources: {roots: ["tests/backend", "tests/frontend", "tests/e2e"], suffixes: [".test.ts", ".test.tsx", ".spec.ts"]}});
const junitRequest = {...request, project_profile: JUNIT_PROFILE, project_profile_sha256: projectProfileDigest(JUNIT_PROFILE)};
const E2E_REPORT = `<testsuites><testsuite name="access.spec.ts">
<testcase name="admin sees the list" classname="access.spec.ts"><failure message="locator.click: Test timeout">
<![CDATA[  access.spec.ts:7:1 › admin sees the list ──
    Error: locator.click: Test timeout of 30000ms exceeded.
    Call log:
      - waiting for getByText('Someone')
      12 |   await page.getByText("Someone").click();
        at /workspace/tests/e2e/access.spec.ts:12:39]]></failure></testcase>
<testcase name="passes" classname="access.spec.ts"/></testsuite></testsuites>`;
function junitWorker(opts:{exit:number;report?:{exit_code:number;stdout:string};timedOut?:boolean},calls:string[][]){
  let fetched=0;
  return new IsolatedDockerRunnerExecutor(config,{
    fetch_fn:async()=>++fetched===1
      ?new Response(JSON.stringify({commit:{id:request.commit_sha}}),{status:200})
      :new Response(Buffer.from("test-archive"),{status:200}),
    command_runner:async(_command,args)=>{
      calls.push(args);
      if(args[0]==="exec"&&args.includes("bash")&&String(args.at(-1)).includes("npm run test:e2e"))
        return {exit_code:opts.exit,timed_out:opts.timedOut===true,stdout:"1 failed",stderr:"PRIVATE_STDERR"};
      if(args[0]==="exec"&&args[2]==="head")
        return {exit_code:opts.report?.exit_code??1,timed_out:false,stdout:opts.report?.stdout??"",stderr:""};
      if(args[0]==="exec"&&args[2]==="find")
        return {exit_code:0,timed_out:false,stdout:"./tests/e2e/access.spec.ts\n./tests/backend/a.test.ts\n",stderr:""};
      return {exit_code:0,timed_out:false,stdout:"",stderr:""};
    }
  });
}

test("JUnit phase failure: failed tests with messages from the Runner-owned report path",async()=>{
  const calls:string[][]=[];
  const result=await junitWorker({exit:1,report:{exit_code:0,stdout:E2E_REPORT}},calls).run(junitRequest);
  assert.equal(result.status,"fail");
  assert.equal(result.tested_commit_sha,request.commit_sha);
  const exec=calls.find(a=>a[0]==="exec"&&String(a.at(-1)).includes("npm run test:e2e"))!;
  assert.deepEqual(exec.slice(1,3),["-e","DELEMAS_TEST_REPORT=/tmp/runner-playwright_e2e-junit.xml"]);
  assert.deepEqual(calls.find(a=>a[2]==="head")?.slice(3),["-c",String(4*1024*1024+1),"/tmp/runner-playwright_e2e-junit.xml"]);
  assert.deepEqual(calls.find(a=>a[2]==="find")?.slice(3),["./tests/backend","./tests/frontend","./tests/e2e","-type","f"]);
  assert.deepEqual(result.failing_test_files,["tests/e2e/access.spec.ts"]);
  assert.deepEqual(result.test_failures,[{file:"tests/e2e/access.spec.ts",test:"admin sees the list",
    message:"Location: tests/e2e/access.spec.ts:12:39\nError: locator.click: Test timeout of 30000ms exceeded.\n    Call log:\n      - waiting for getByText('Someone')"}]);
  assert.doesNotMatch(JSON.stringify(result),/PRIVATE_STDERR/u);
  // Vitest phases keep their own reporter flags; no report variable for them.
  assert.ok(calls.filter(a=>String(a.at(-1)).includes("vitest run")).every(a=>!a.includes("-e")));
});

test("JUnit phase: a missing, malformed or timed-out report keeps the FAIL with no messages",async()=>{
  for(const opts of [{exit:1},{exit:1,report:{exit_code:0,stdout:"<html>not junit"}},
    {exit:124,timedOut:true,report:{exit_code:0,stdout:E2E_REPORT}}]){
    const calls:string[][]=[];
    const result=await junitWorker(opts,calls).run(junitRequest);
    assert.equal(result.status,"fail");
    assert.equal(result.phases.find(p=>p.phase==="playwright_e2e")?.status,"fail");
    assert.equal(result.failing_test_files,undefined);
    assert.equal(result.test_failures,undefined);
    if(opts.timedOut)assert.equal(calls.some(a=>a[2]==="head"),false,"no report read after a timeout");
  }
});

test("JUnit phase PASS: the report is never read and cannot change the outcome",async()=>{
  const calls:string[][]=[];
  const result=await junitWorker({exit:0,report:{exit_code:0,stdout:E2E_REPORT}},calls).run(junitRequest);
  assert.equal(result.status,"pass");
  assert.equal(calls.some(a=>a[2]==="head"||a[2]==="find"),false);
  assert.equal(result.test_failures,undefined);
});

test("JUnit phase with a version-2 test-source profile resolves files with its conventions",async()=>{
  const v2=validateProjectProfile({...JSON.parse(JSON.stringify(JUNIT_PROFILE)),
    test_sources:{version:2,roots:["tests/e2e"],conventions:[{suffix:".spec",extension:".ts"}]}});
  const calls:string[][]=[];
  const result=await junitWorker({exit:1,report:{exit_code:0,stdout:E2E_REPORT}},calls)
    .run({...junitRequest,project_profile:v2,project_profile_sha256:projectProfileDigest(v2)});
  assert.deepEqual(calls.find(a=>a[2]==="find")?.slice(3),["./tests/e2e","-type","f"]);
  assert.deepEqual(result.failing_test_files,["tests/e2e/access.spec.ts"]);
  assert.equal(result.test_failures?.[0]?.test,"admin sees the list");
});
