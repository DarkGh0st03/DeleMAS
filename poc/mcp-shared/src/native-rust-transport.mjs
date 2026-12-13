import {createConnection} from "node:net";
import {emitTiming,monotonicMs,elapsedMs,jsonBytes} from "./experiment-timing.mjs";

/**
 * Shared owner-private IPC wire to the ONE Rust CryptoRuntime.
 * No extra signer, HTTP endpoint, public MCP endpoint or model tool.
 * Both the native Agent port and the isolated private MCP worker use
 * this single bounded, role-authenticated wire implementation.
 */
export async function invokeNativeCryptoWire(
 config,operation,body
){
 const {socketPath,token}=config,timeout=config.timeoutMs??10000;
 if(typeof socketPath!=="string"||!socketPath.startsWith("/")||
    socketPath.trim()!==socketPath||socketPath.length>100||
    !token||typeof token!=="string"||token.length>8192||
    !Number.isSafeInteger(timeout)||timeout<1||timeout>120000)
  throw Error("Native Rust cryptographic transport unavailable");
 if(!["issue_child","create_presentation","store_credential","read_issued_root",
       "read_credential_status"].includes(operation))
  throw Error("Native Rust cryptographic transport unavailable");
 const request=JSON.stringify({token,operation,body});
 if(Buffer.byteLength(request)>128*1024)
  throw Error("Native Rust cryptographic request too large");
 const started=monotonicMs();
 return new Promise((resolve,reject)=>{
  let settled=false,total=0;
  const chunks=[];
  const socket=createConnection({path:socketPath,allowHalfOpen:true});
  const done=(error,result)=>{
   if(settled)return;
   settled=true;socket.destroy();
   // Measurement only, opt-in (sizes and counts, never content or the bearer).
   emitTiming("native_crypto_ipc_timing",{operation,ok:!error,round_trip_ms:elapsedMs(started),
    request_bytes:jsonBytes(body),response_bytes:total,
    ...cryptoSizes(operation,body,result)});
   if(error)reject(error);else resolve(result);
  };
  socket.setTimeout(timeout,()=>
   done(Error("Native Rust cryptographic transport unavailable")));
  socket.once("connect",()=>socket.end(request));
  socket.on("data",bytes=>{
   if(settled)return;
   total+=bytes.length;
   if(total>1024*1024)
    done(Error("Native Rust cryptographic response too large"));
   else chunks.push(bytes);
  });
  socket.once("end",()=>{
   if(settled)return;
   try{
    const parsed=JSON.parse(Buffer.concat(chunks).toString("utf8"));
    if(!parsed||typeof parsed!=="object"||Array.isArray(parsed)||
       parsed.ok!==true||!parsed.result||
       typeof parsed.result!=="object"||Array.isArray(parsed.result))
     throw Error("denied");
    done(undefined,parsed.result);
   }catch{done(Error("Native Rust cryptographic authorization denied"));}
  });
  socket.once("error",()=>done(
   Error("Native Rust cryptographic transport unavailable")));
 });
}

/** DeleMAS credential subject presented in a VP (JWS payload); undefined for
 * any other format (e.g. CapAgent), so that its counts stay null. */
function presentedSubject(jws){
 try{
  const part=jws.split(".")[1];
  const payload=JSON.parse(Buffer.from(part,"base64url").toString("utf8"));
  return payload?.verifiableCredential?.[0]?.credentialSubject;
 }catch{return undefined;}
}
/** Measurement: DeleMAS evidence structure counts of one credential subject
 * (no values): chain depth, metadata witnesses (one per credential), leaf
 * permission witnesses, distinct ancestor evidence permissions and their
 * witnesses. Empty for a subject that is not a DeleMAS Delegation Credential. */
export function evidenceCounts(subject){
 if(!subject||typeof subject!=="object"||!Array.isArray(subject.pw)||
    !Array.isArray(subject.hierarchy))return {};
 const entries=subject.hierarchy;
 if(!entries.every(e=>Array.isArray(e?.pp)&&Array.isArray(e?.pw)))return {};
 const sum=f=>entries.reduce((n,e)=>n+f(e),0);
 return {depth:entries.length,metadata_witnesses:entries.length+1,
  permission_witnesses_leaf:subject.pw.length,
  ancestor_permissions:sum(e=>e.pp.length),
  permission_witnesses_ancestor:sum(e=>e.pw.length)};
}
/** Measurement: permission counts and credential/evidence sizes only. */
export function cryptoSizes(operation,body,result){
 const count=v=>Array.isArray(v)?v.length:undefined;
 const out={};
 const granted=count(body?.permissions),disclosed=count(body?.disclosed_permissions);
 if(granted!==undefined)out.permissions=granted;
 if(disclosed!==undefined)out.disclosed_permissions=disclosed;
 if(result&&typeof result==="object"){
  if(typeof result.signed_vp==="string"){
   out.evidence_bytes=Buffer.byteLength(result.signed_vp,"utf8");
   Object.assign(out,evidenceCounts(presentedSubject(result.signed_vp)));
  }
  if(operation==="issue_child"){
   const b=jsonBytes(result);if(b!==null)out.credential_bytes=b;
   Object.assign(out,evidenceCounts(result?.credentialSubject));
  }
 }
 return out;
}
