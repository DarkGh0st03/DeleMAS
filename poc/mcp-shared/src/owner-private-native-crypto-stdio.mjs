/**
 * Real, owner-private MCP stdio -> SINGLE native Rust CryptoRuntime.
 *
 * Unlike the acknowledgement-only broker, the isolated MCP process
 * performs the authenticated native Rust socket call and returns its result.
 * No second signer, HTTP listener, A2A route, model FunctionTool or fallback.
 * The owner supplies a role-scoped Rust socket bearer only across its private
 * stdio channel, NEVER via process argv/env or an agent/model prompt.
 *
 * Root issuance/revocation remain exclusively direct Engineer -> Rust.
 */
import {randomUUID,createHash} from "node:crypto";
import {fileURLToPath} from "node:url";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {emitTiming,monotonicMs,elapsedMs} from "./experiment-timing.mjs";
import {cryptoSizes} from "./native-rust-transport.mjs";
import {StdioClientTransport}
 from "@modelcontextprotocol/sdk/client/stdio.js";
import {McpServer} from "@modelcontextprotocol/sdk/server/mcp.js";
import {StdioServerTransport}
 from "@modelcontextprotocol/sdk/server/stdio.js";
import {z} from "zod";
import {OWNER_PRIVATE_CRYPTO_OPERATIONS as OPERATIONS}
 from "./owner-private-crypto-catalog.mjs";

const MODES=Object.freeze({
 child_issue:Object.freeze({operation:"issue_child",tool:OPERATIONS.child_issue.tool,
  error:OPERATIONS.child_issue.error}),
 presentation_create:Object.freeze({operation:"create_presentation",
  tool:OPERATIONS.presentation_create.tool,
  error:OPERATIONS.presentation_create.error})
});
const SELF=fileURLToPath(import.meta.url);
const REF=/^owner_crypto_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const object=value=>value!==null&&typeof value==="object"&&!Array.isArray(value);
const validSocket=value=>typeof value==="string"&&value.startsWith("/")&&
  value.length<=100&&value.trim()===value&&value.length>1;
const validToken=value=>typeof value==="string"&&
  value.length>0&&value.length<=8192;
const validTimeout=value=>Number.isSafeInteger(value)&&value>=1&&value<=120000;
const validSignal=value=>value===undefined||
  (value!==null&&typeof value==="object"&&
   typeof value.aborted==="boolean"&&
   typeof value.addEventListener==="function"&&
   typeof value.removeEventListener==="function");

/**
 * Trusted OWNER ONLY. The operation cannot be chosen by an MCP client or
 * model; the worker's catalog is bound before the SDK connection opens.
 * Result (signed DC or VP) travels back only in this private MCP pipe.
 */
export function createOwnerPrivateNativeCryptoMcpSession(
 operation,config,body
){
 const mode=Object.hasOwn(MODES,operation)?MODES[operation]:undefined;
 if(!mode||!config||!validSocket(config.socketPath)||
    !validToken(config.bearerToken)||
    !validTimeout(config.timeoutMs??10000)||
    !validSignal(config.signal)||
    !object(body))throw Error("Owner-private native MCP configuration unavailable");
 const request=structuredClone(body);
 if(Buffer.byteLength(JSON.stringify(request))>110000)
  throw Error(mode.error);
 const ref="owner_crypto_"+randomUUID();
 let started=false,closed=false,client,transport,closing;
 const close=()=>{
  if(closing)return closing;
  closed=true;
  closing=(async()=>{
   try{await client?.close();}catch{/* no retry */}
   try{await transport?.close();}catch{/* broken wire */}
  })();
  return closing;
 };
 return Object.freeze({
  async invokeOnce(){
   if(started||closed||config.signal?.aborted)throw Error(mode.error);
   started=true;
   // Native IPC's own timeout does not bound a dead MCP handshake or
   // tool-discovery request. Bound the TOTAL lifetime (startup + request),
   // retaining 5 seconds for Node/SDK startup and shutdown overhead.
   const sessionBudgetMs=(config.timeoutMs??10000)+5000;
   // Measurement only, opt-in: MCP phases of this one cryptographic operation.
   const mark={start:monotonicMs()};let measured,measuredOk=false;
   let interrupt;
   const interrupted=new Promise((_,reject)=>{interrupt=reject;});
   // The first abort can race with the first MCP connect await.
   // Register a handler immediately so no rejected promise is unobserved.
   void interrupted.catch(()=>undefined);
   const onAbort=()=>{
    interrupt(Error(mode.error));
    void close();
   };
   let deadline;
   try{
    config.signal?.addEventListener("abort",onAbort,{once:true});
    deadline=setTimeout(onAbort,sessionBudgetMs);
    // Keep the watchdog referenced: a stalled handshake must settle even
    // when no subprocess or socket remains alive.
    if(closed||config.signal?.aborted)throw Error(mode.error);
    // No bearer, signed credential, source, API key or inherited secret
    // appears in the child environment or command line.
    transport=new StdioClientTransport({
     command:process.execPath,
     args:["--experimental-strip-types",SELF],
     env:{
      OWNER_PRIVATE_NATIVE_MCP_WORKER:"1",
      OWNER_PRIVATE_MCP_OPERATION:operation,
      OWNER_PRIVATE_MCP_REF:ref,
      PATH:process.env.PATH??"/usr/bin:/bin"
     },stderr:"pipe"
    });
    client=new Client({name:"trusted-owner-native-crypto-client",
      version:"0.1.0"},{capabilities:{}});
    await Promise.race([client.connect(transport),interrupted]);
    mark.connected=monotonicMs();
    if(closed||config.signal?.aborted)throw Error(mode.error);
    const catalog=await Promise.race([client.listTools(),interrupted]);
    mark.listed=monotonicMs();
    if(catalog.tools.length!==1||catalog.tools[0]?.name!==mode.tool||
       closed||config.signal?.aborted)
     throw Error(mode.error);
    // A Task cancelled during MCP discovery must never dispatch a
    // cryptographic native Rust call afterwards.
    const response=await Promise.race([client.callTool({
     name:mode.tool,
     arguments:{
      request_ref:ref,
      socket_path:config.socketPath,
      bearer_token:config.bearerToken,
      timeout_ms:config.timeoutMs??10000,
      native_body:request
     }
    }),interrupted]);
    mark.called=monotonicMs();
    const data=response.structuredContent;
    if(closed||response.isError===true||!object(data)||
       Object.keys(data).sort().join(",")!==
        "native_result,ok,request_ref,worker_pid"||
       data.ok!==true||data.request_ref!==ref||
       !Number.isSafeInteger(data.worker_pid)||data.worker_pid<=0||
       data.worker_pid===process.pid||!object(data.native_result))
     throw Error(mode.error);
    measured=data.native_result;measuredOk=true;
    return structuredClone(data.native_result);
   }catch{
    // Never pass raw MCP stdout/stderr, Rust denial or credential bytes to
    // an untrusted caller or diagnostic record.
    throw Error(mode.error);
   }finally{
    clearTimeout(deadline);
    config.signal?.removeEventListener("abort",onAbort);
    const closeStarted=monotonicMs();
    await close();
    const at=(a,b)=>a!==undefined&&b!==undefined?Math.round((b-a)*1000)/1000:null;
    emitTiming("mcp_crypto_timing",{operation:mode.operation,ok:measuredOk,
     spawn_connect_ms:at(mark.start,mark.connected),list_tools_ms:at(mark.connected,mark.listed),
     call_ms:at(mark.listed,mark.called),close_ms:elapsedMs(closeStarted),total_ms:elapsedMs(mark.start),
     ...cryptoSizes(mode.operation,request,measured)});
   }
  },
  close
 });
}

/**
 * MCP process lifecycle selected by the trusted OWNER process environment
 * (never by A2A, ADK, model or tool input). Fail-closed on unknown values.
 *  per-operation  (default) one private MCP process per cryptographic operation
 *  session        opt-in: one private MCP process per wallet and execution session
 */
export function ownerMcpLifecycle(env=process.env){
 const value=env.DELEMAS_MCP_LIFECYCLE;
 if(value===undefined||value==="")return "per-operation";
 if(value!=="per-operation"&&value!=="session")
  throw Error("Unknown DELEMAS_MCP_LIFECYCLE");
 return value;
}

/**
 * Opt-in, trusted OWNER ONLY: ONE persistent private MCP worker for ONE
 * wallet (socket) and ONE operation, for the lifetime of an execution session.
 * - Bound at spawn to its operation and its wallet socket (non-secret env);
 *   a call naming another socket is refused by the worker.
 * - Every call carries the role bearer and a FRESH single-use request_ref;
 *   the worker refuses a repeated ref and pins the bearer by its SHA-256
 *   fingerprint at the first call (a different wallet's bearer is refused).
 *   No bearer, request, credential or VP is kept between calls.
 * - Calls are serialized (one in flight per worker).
 * - Any failure, timeout, abort or protocol anomaly DISCARDS the process:
 *   the operation fails and is never retried; a later operation spawns a
 *   new worker. close() terminates the process (session end, Stop, error).
 * Authorization is unchanged: owner checks before dispatch, Rust wallet
 * checks per call, Gateway verification of every VP.
 */
export function createOwnerPrivateNativeCryptoMcpWorker(operation,config){
 const mode=Object.hasOwn(MODES,operation)?MODES[operation]:undefined;
 if(!mode||!config||!validSocket(config.socketPath)||
    !validTimeout(config.timeoutMs??10000))
  throw Error("Owner-private native MCP configuration unavailable");
 const socketPath=config.socketPath,timeoutMs=config.timeoutMs??10000;
 let active,closed=false,seq=0,queue=Promise.resolve();
 const at=(a,b)=>a!==undefined&&b!==undefined?Math.round((b-a)*1000)/1000:null;
 const discard=(w,reason)=>{
  if(!w||w.stopping)return w?.stopping;
  w.dead=true;
  if(active===w)active=undefined;
  const started=monotonicMs();
  w.stopping=(async()=>{
   try{await w.client?.close();}catch{/* no retry */}
   try{await w.transport?.close();}catch{/* broken wire */}
   emitTiming("mcp_worker_timing",{phase:reason==="close"?"close":"discard",reason,
    operation:mode.operation,worker_seq:w.seq,calls_served:w.calls,ms:elapsedMs(started),
    lifetime_ms:elapsedMs(w.started)});
  })();
  return w.stopping;
 };
 const spawn=async interrupted=>{
  const w={seq:++seq,calls:0,dead:false,started:monotonicMs()};
  active=w;
  // As in the one-shot worker: no bearer, credential, source or inherited
  // secret in the child environment or command line. The socket path and
  // the operation are public bindings, fixed for the worker's lifetime.
  w.transport=new StdioClientTransport({
   command:process.execPath,
   args:["--experimental-strip-types",SELF],
   env:{
    OWNER_PRIVATE_NATIVE_MCP_WORKER:"1",
    OWNER_PRIVATE_MCP_OPERATION:operation,
    OWNER_PRIVATE_MCP_LIFECYCLE:"session",
    OWNER_PRIVATE_MCP_SOCKET:socketPath,
    PATH:process.env.PATH??"/usr/bin:/bin"
   },stderr:"pipe"
  });
  w.client=new Client({name:"trusted-owner-native-crypto-session-client",
   version:"0.1.0"},{capabilities:{}});
  w.client.onclose=()=>{w.dead=true;if(active===w)active=undefined;};
  await Promise.race([w.client.connect(w.transport),interrupted]);
  // A long-lived child must never block on an unread stderr pipe; its
  // content is discarded unread (never logged: it could carry Rust text).
  w.transport.stderr?.on("data",()=>undefined);
  const connected=monotonicMs();
  if(w.dead||closed)throw Error(mode.error);
  const catalog=await Promise.race([w.client.listTools(),interrupted]);
  const listed=monotonicMs();
  if(catalog.tools.length!==1||catalog.tools[0]?.name!==mode.tool||w.dead||closed)
   throw Error(mode.error);
  w.spawn_connect_ms=at(w.started,connected);w.list_tools_ms=at(connected,listed);
  emitTiming("mcp_worker_timing",{phase:"spawn",operation:mode.operation,worker_seq:w.seq,
   spawn_connect_ms:w.spawn_connect_ms,list_tools_ms:w.list_tools_ms});
  return w;
 };
 const run=async(bearerToken,body,signal)=>{
  if(closed||signal?.aborted)throw Error(mode.error);
  const request=structuredClone(body);
  const ref="owner_crypto_"+randomUUID();
  const mark={start:monotonicMs()};let measured,measuredOk=false,reused=false,w;
  let interrupt;
  const interrupted=new Promise((_,reject)=>{interrupt=reject;});
  void interrupted.catch(()=>undefined);
  const onAbort=()=>{interrupt(Error(mode.error));void discard(active,"abort");};
  const onDeadline=()=>{interrupt(Error(mode.error));void discard(active,"timeout");};
  // Bound the whole operation: a call on a live worker has no startup cost;
  // a call that must spawn keeps the one-shot 5-second startup margin.
  const deadline=setTimeout(onDeadline,timeoutMs+(active&&!active.dead?2000:5000));
  try{
   signal?.addEventListener("abort",onAbort,{once:true});
   w=active&&!active.dead?active:undefined;
   reused=!!w;
   if(!w)w=await spawn(interrupted);
   mark.listed=monotonicMs();
   if(closed||w.dead||signal?.aborted)throw Error(mode.error);
   w.calls++;
   const response=await Promise.race([w.client.callTool({
    name:mode.tool,
    arguments:{request_ref:ref,socket_path:socketPath,bearer_token:bearerToken,
     timeout_ms:timeoutMs,native_body:request}
   }),interrupted]);
   mark.called=monotonicMs();
   const data=response.structuredContent;
   if(closed||w.dead||response.isError===true||!object(data)||
      Object.keys(data).sort().join(",")!=="native_result,ok,request_ref,worker_pid"||
      data.ok!==true||data.request_ref!==ref||
      !Number.isSafeInteger(data.worker_pid)||data.worker_pid<=0||
      data.worker_pid===process.pid||(w.pid!==undefined&&data.worker_pid!==w.pid)||
      !object(data.native_result))
    throw Error(mode.error);
   w.pid=data.worker_pid;
   measured=data.native_result;measuredOk=true;
   return structuredClone(data.native_result);
  }catch{
   // Fail closed: never pass raw MCP output or Rust denials; the process is
   // discarded and the operation is NOT retried (no state survives).
   await discard(w??active,"failure");
   throw Error(mode.error);
  }finally{
   clearTimeout(deadline);
   signal?.removeEventListener("abort",onAbort);
   emitTiming("mcp_crypto_timing",{operation:mode.operation,ok:measuredOk,lifecycle:"session",reused,
    worker_seq:w?.seq??null,
    spawn_connect_ms:reused?0:(w?.spawn_connect_ms??null),list_tools_ms:reused?0:(w?.list_tools_ms??null),
    call_ms:at(mark.listed,mark.called),close_ms:0,total_ms:elapsedMs(mark.start),
    ...cryptoSizes(mode.operation,request,measured)});
  }
 };
 return Object.freeze({
  lifecycle:"session",
  operation:mode.operation,
  /** One serialized operation; bearer and body are used for this call only. */
  invoke(bearerToken,body,signal){
   if(closed||!validToken(bearerToken)||!object(body)||!validSignal(signal)||
      Buffer.byteLength(JSON.stringify(body))>110000)
    return Promise.reject(Error(mode.error));
   const next=queue.then(()=>run(bearerToken,body,signal));
   queue=next.catch(()=>undefined);
   return next;
  },
  /** Session end, Stop or failure: terminate the process; later calls fail. */
  async close(){
   closed=true;
   await discard(active,"close");
   await queue;
  },
  get alive(){return !!active&&!active.dead;},
  get workerPid(){return active&&!active.dead?active.pid:undefined;}
 });
}

async function runWorker(){
 const op=process.env.OWNER_PRIVATE_MCP_OPERATION;
 if(process.env.OWNER_PRIVATE_MCP_LIFECYCLE==="session")return runSessionWorker(op);
 const ref=process.env.OWNER_PRIVATE_MCP_REF;
 const mode=Object.hasOwn(MODES,op??"")?MODES[op]:undefined;
 if(!mode||!REF.test(ref??"")){process.exitCode=1;return;}
 // Loaded ONLY in the child process. The original Engineer's native Rust
 // addon remains the sole signing service, accessible by authenticated IPC.
 const {invokeNativeCryptoWire}=await import(
  "./native-rust-transport.mjs");
 let consumed=false;
 const server=new McpServer({
  name:"owner-private-native-rust-mcp",version:"0.1.0"
 });
 server.registerTool(mode.tool,{
  description:"Trusted one-shot Rust IPC; no public client or model access",
  inputSchema:{
   request_ref:z.literal(ref),
   socket_path:z.string().min(2).max(100),
   bearer_token:z.string().min(1).max(8192),
   timeout_ms:z.number().int().min(1).max(120000),
   native_body:z.record(z.string(),z.unknown())
  }
 },async({request_ref,socket_path,bearer_token,timeout_ms,native_body})=>{
  if(consumed||request_ref!==ref||!validSocket(socket_path)||
     !validToken(bearer_token)||!validTimeout(timeout_ms))
   return {isError:true,content:[{type:"text",text:"request_denied"}]};
  consumed=true; // no retry even if native Rust response is ambiguous
  try{
   const result=await invokeNativeCryptoWire({
    socketPath:socket_path,token:bearer_token,timeoutMs:timeout_ms
   },mode.operation,native_body);
   if(!object(result))throw Error("denied");
   const ack={ok:true,request_ref:ref,worker_pid:process.pid,
    native_result:result};
   return {structuredContent:ack,
    content:[{type:"text",text:"private_native_rust_result_ready"}]};
  }catch{
   return {isError:true,content:[{type:"text",text:"request_denied"}]};
  }
 });
 await server.connect(new StdioServerTransport());
}

/** Session worker: bound operation and wallet socket; single-use refs,
 * pinned bearer fingerprint, one call at a time, nothing kept between calls. */
async function runSessionWorker(op){
 const mode=Object.hasOwn(MODES,op??"")?MODES[op]:undefined;
 const boundSocket=process.env.OWNER_PRIVATE_MCP_SOCKET;
 if(!mode||!validSocket(boundSocket)){process.exitCode=1;return;}
 const {invokeNativeCryptoWire}=await import("./native-rust-transport.mjs");
 const usedRefs=new Set();
 let busy=false,pinned;
 const server=new McpServer({name:"owner-private-native-rust-mcp-session",version:"0.1.0"});
 const denied={isError:true,content:[{type:"text",text:"request_denied"}]};
 server.registerTool(mode.tool,{
  description:"Trusted session-scoped Rust IPC for one wallet; no public client or model access",
  inputSchema:{
   request_ref:z.string().regex(REF),
   socket_path:z.string().min(2).max(100),
   bearer_token:z.string().min(1).max(8192),
   timeout_ms:z.number().int().min(1).max(120000),
   native_body:z.record(z.string(),z.unknown())
  }
 },async({request_ref,socket_path,bearer_token,timeout_ms,native_body})=>{
  if(busy||usedRefs.has(request_ref)||!REF.test(request_ref)||usedRefs.size>=10000||
     socket_path!==boundSocket||!validToken(bearer_token)||!validTimeout(timeout_ms))
   return denied;
  const fingerprint=createHash("sha256").update(bearer_token,"utf8").digest("hex");
  if(pinned!==undefined&&fingerprint!==pinned)return denied;
  pinned??=fingerprint;
  usedRefs.add(request_ref); // single use, even if the Rust answer is ambiguous
  busy=true;
  try{
   const result=await invokeNativeCryptoWire({
    socketPath:boundSocket,token:bearer_token,timeoutMs:timeout_ms
   },mode.operation,native_body);
   if(!object(result))throw Error("denied");
   return {structuredContent:{ok:true,request_ref,worker_pid:process.pid,native_result:result},
    content:[{type:"text",text:"private_native_rust_result_ready"}]};
  }catch{
   return denied;
  }finally{busy=false;}
 });
 await server.connect(new StdioServerTransport());
}
// No arbitrary caller can start a signer by importing this module.
if(process.env.OWNER_PRIVATE_NATIVE_MCP_WORKER==="1")await runWorker();
