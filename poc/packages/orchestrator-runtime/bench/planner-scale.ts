/**
 * Offline Planner scalability measurement (no network, no model provider).
 *
 *   node --experimental-strip-types bench/planner-scale.ts OUT.json [PLANNER_MODULE] [--sizes 100,500,...] [--reps N]
 *
 * For deterministic repository snapshots of N paths (files plus non-root
 * directories), runs the real ADK read-only Planner with a scripted model and
 * records the request ADK sends on the first and second model turns:
 *  - Gemini shape: the LlmRequest contents, system instruction and tool
 *    declarations as ADK hands them to the Gemini SDK;
 *  - Claude shape: the Messages payload built by the real Claude adapter
 *    (`toClaudeRequest`).
 * Also records the serialized snapshot, a signed Planning checkpoint with a
 * representative proposal, and wall time. Token figures are OFFLINE ESTIMATES
 * (UTF-8 bytes / 4), never provider-reported counts.
 *
 * PLANNER_MODULE defaults to ../src/trusted-adk-planner.ts; pass another copy
 * (for example the code of an earlier commit) to measure a baseline.
 */
import {writeFileSync} from "node:fs";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";
import {generateKeyPairSync} from "node:crypto";
import {BaseLlm,type LlmRequest,type LlmResponse,type BaseLlmConnection} from "@google/adk";
import {toClaudeRequest} from "../../agent-runtime/src/anthropic-adk-model.mjs";
import * as checkpointModule from "../src/trusted-authority-planning-checkpoint.ts";
const {signAuthorityPlanningCheckpoint}=checkpointModule;
const capacity=(checkpointModule as any).assertCheckpointCapacity as ((s:unknown)=>number)|undefined;

const args=process.argv.slice(2);
const out=args.shift()!;
const moduleArg=args[0]&&!args[0].startsWith("--")?args.shift()!:"../src/trusted-adk-planner.ts";
const opt=(k:string,d:string)=>{const i=args.indexOf(k);return i>=0?args[i+1]!:d;};
const sizes=opt("--sizes","100,500,1000,2000,3000").split(",").map(Number);
const reps=Number(opt("--reps","5"));
const {TrustedAdkReadOnlyPlanner}=await import(moduleArg.startsWith(".")?
  new URL(moduleArg,import.meta.url).href:pathToFileURL(resolve(moduleArg)).href);

const EXT=["ts","tsx","js","json","md","css","test.ts"];
const WORDS=["account","billing","catalog","invoice","order","profile","report","search","session","user"];
/**
 * Deterministic tree: N = files + non-root directories (the console counts
 * both). About 15% directories, depth 2-4, average path length about 40
 * characters ("short") or about 90 ("long", deeper package-style prefixes).
 */
export function fixture(n:number,style:"short"|"long"="short"){
  const nDirs=Math.max(2,Math.round(n*0.15)),nFiles=n-nDirs;
  const prefix=style==="long"?"packages/enterprise-application-core/src/main/typescript/org/example/":"src/";
  const top=prefix.replace(/\/$/u,"");
  const directories=[""];
  const parts=top.split("/");for(let i=1;i<=parts.length;i++)directories.push(parts.slice(0,i).join("/"));
  let k=0;
  while(directories.length-1<nDirs){
    const w=WORDS[k%WORDS.length]!,depth=k%3;
    const base=prefix+w+"-"+Math.floor(k/WORDS.length);
    if(!directories.includes(base))directories.push(base);
    if(depth>=1&&directories.length-1<nDirs)directories.push(base+"/components");
    if(depth>=2&&directories.length-1<nDirs)directories.push(base+"/components/internal");
    k++;
  }
  const leafDirs=directories.filter(d=>d.startsWith(prefix));
  const files:string[]=[];
  for(let i=0;files.length<nFiles;i++){
    const d=leafDirs[i%leafDirs.length]!;
    files.push(d+"/"+WORDS[(i*7)%WORDS.length]+"-item-"+i+"."+EXT[i%EXT.length]);
  }
  return {
    session_id:"scale-session-"+n,
    repository:{authority:"gitea.local",owner:"thesis",repository:"scale-"+n},
    base_revision:"a".repeat(40),hierarchical_preliminary_read:true,
    directories:directories.slice(0,nDirs+1),files
  };
}
const AGENTS={
  backend:{did:"did:example:backend",card_ref:"trusted:backend"},
  frontend:{did:"did:example:frontend",card_ref:"trusted:frontend"},
  test:{did:"did:example:test",card_ref:"trusted:test"}
};
/** A representative proposal: 20 reads and 20 updates (40 permissions). */
function draft(files:readonly string[]){
  const picked=files.filter(f=>f.endsWith(".ts")).slice(0,20);
  return {requested_permissions:[
    ...picked.map(path=>({operation:"read_file",resource_type:"file",path})),
    ...picked.map(path=>({operation:"update_file",resource_type:"file",path}))],
    assumptions:[],uncertainties:[]};
}
class Scripted extends BaseLlm{
  requests:LlmRequest[]=[];
  readonly path:string;readonly output:unknown;
  constructor(path:string,output:unknown){super({model:"offline-scale-script"});this.path=path;this.output=output;}
  override async *generateContentAsync(r:LlmRequest):AsyncGenerator<LlmResponse,void>{
    this.requests.push(JSON.parse(JSON.stringify({contents:r.contents,config:{systemInstruction:(r.config as any)?.systemInstruction,tools:(r.config as any)?.tools,maxOutputTokens:(r.config as any)?.maxOutputTokens}})));
    if(this.requests.length===1){
      yield {content:{role:"model",parts:[{functionCall:{id:"r1",name:"read_file",
        args:{branch:"main",path:this.path}}}]}};return;
    }
    yield {content:{role:"model",parts:[{text:JSON.stringify(this.output)}]}};
  }
  override connect(_r:LlmRequest):Promise<BaseLlmConnection>{return Promise.reject(Error("offline"));}
}
const bytes=(v:unknown)=>Buffer.byteLength(typeof v==="string"?v:JSON.stringify(v),"utf8");
const est=(b:number)=>Math.ceil(b/4);
function shapes(r:LlmRequest){
  const cfg:any=r.config??{};
  const gemini={contents:r.contents,systemInstruction:cfg.systemInstruction,tools:cfg.tools};
  const claude=toClaudeRequest(r,{model:"claude-sonnet-5-5",effort:"medium",maxOutputTokens:12288}) as any;
  const firstText=(r.contents?.[0]?.parts?.[0] as any)?.text??"";
  return {
    gemini_request_bytes:bytes(gemini),gemini_tools_bytes:bytes(cfg.tools??[]),
    claude_request_bytes:bytes(claude),claude_tools_bytes:bytes(claude.tools??[]),
    system_bytes:bytes(cfg.systemInstruction??""),first_message_bytes:bytes(firstText),
    gemini_request_tokens_estimate:est(bytes(gemini)),claude_request_tokens_estimate:est(bytes(claude))
  };
}
const {privateKey}=generateKeyPairSync("ed25519");
const pem=privateKey.export({type:"pkcs8",format:"pem"}).toString();
const median=(xs:number[])=>{const s=[...xs].sort((a,b)=>a-b);return s.length?s[Math.floor((s.length-1)/2)]!:null;};

const results:any[]=[];
for(const style of ["short","long"] as const){
  for(const n of sizes){
    const sp=fixture(n,style);
    const target=sp.files.find(f=>f.endsWith(".ts"))!;
    const ms:number[]=[];let first:any,second:any,checkpointBytes=0,proposalBytes=0;
    for(let rep=0;rep<reps;rep++){
      const model=new Scripted(target,draft(sp.files));
      const t0=performance.now();
      const result=await new TrustedAdkReadOnlyPlanner({
        snapshot:sp,requirement:"Add a status filter to the report list, with tests.",
        planId:"scale-plan",workBranch:"feature/scale",agents:AGENTS,model,maxOutputTokens:12288,
        ...(process.env.SCALE_DEBUG?{onObservation:(e:any)=>console.error("obs",JSON.stringify(e))}:{}),
        readPort:{async invoke(tool:string,a:any){
          return {provider:"gitea",performed:true,tool,branch:"main",path:a.path,
            revision:sp.base_revision,content:"export const value = 1;\n"};}}
      }).proposeAuthority();
      ms.push(performance.now()-t0);
      if(rep===0){
        first=shapes(model.requests[0]!);second=shapes(model.requests[1]!);
        const now=Date.now();
        const cp=signAuthorityPlanningCheckpoint({snapshot:sp as any,proposal:result,keyId:"bench",
          privateKeyPem:pem,issuedAt:new Date(now).toISOString(),expiresAt:new Date(now+600000).toISOString()});
        checkpointBytes=bytes(cp)+1;proposalBytes=bytes(cp.proposal);
      }
    }
    const avgPath=Math.round([...sp.files,...sp.directories].reduce((s,p)=>s+p.length,0)/(sp.files.length+sp.directories.length));
    // Hypothetical alternative, NOT implemented: the same file list grouped by directory.
    const grouped:Record<string,string[]>={};
    for(const f of sp.files){const i=f.lastIndexOf("/");(grouped[f.slice(0,i)]??=[]).push(f.slice(i+1));}
    results.push({style,paths:n,flat_file_list_bytes:bytes(sp.files),grouped_file_list_bytes_hypothetical:bytes(grouped),files:sp.files.length,directories:sp.directories.length-1,avg_path_chars:avgPath,
      snapshot_bytes:bytes(sp),checkpoint_bytes:checkpointBytes,checkpoint_proposal_bytes:proposalBytes,
      checkpoint_limit_bytes:262144,checkpoint_fits:checkpointBytes<=262144,
      checkpoint_lower_bound_bytes:capacity?(()=>{try{return capacity(sp);}catch{return "refused before Planning";}})():null,
      turn1:first,turn2:second,planner_run_ms_median:+median(ms)!.toFixed(1),reps});
    console.log(style,n,"turn1 gemini",first.gemini_request_bytes,"tools",first.gemini_tools_bytes,"claude",first.claude_request_bytes,"checkpoint",checkpointBytes,"ms",median(ms)!.toFixed(1));
  }
}
writeFileSync(out,JSON.stringify({schema:"delemas-planner-scale/v1",planner_module:moduleArg,
  token_note:"*_tokens_estimate = UTF-8 bytes / 4: an offline estimate, not a provider-reported count",
  node:process.version,results},null,1));
