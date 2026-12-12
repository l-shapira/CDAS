#!/usr/bin/env node
/** GNU Make audit, intended to run inside the disposable CDAS worker. */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";

const root = fs.realpathSync(path.resolve(process.argv[2] || "."));
const options = new Set(process.argv.slice(3));
const full = options.has("--full");
if (!options.has("--allow-make")) throw new Error("GNU Make evaluation requires --allow-make.");
const timeout = 300000;
const maxBuffer = 128 * 1024 * 1024;
const makeExe = process.env.CDAS_MAKE || "make";
const report = { schema: "cdas.cpp_makefile_audit.v2", root, configuration: { full, jobs: Math.max(2,Math.min(128,Number(process.env.CDAS_MAKE_JOBS)||8)), parallel_repeats: 5, timeout_ms: timeout, max_output_bytes: maxBuffer, shuffle_supported: /--shuffle/.test((spawnSync(makeExe,["--help"],{encoding:"utf8",timeout:15000,maxBuffer:2*1024*1024,shell:false}).stdout)||"") }, makefiles: [], findings: [], checks: { grammar: [], collisions: [], build: [], incremental: [], cleanup: [], parallel: [] }, limitations: ["Makefile parsing and dry runs may execute Make functions or recursive sub-makes; the auditor runs inside the isolated CDAS worker.","Compiler command extraction is conservative and may not observe hidden, dynamically constructed, or response-file commands.","Sampled parallel builds can reveal output divergence but cannot prove that races are absent.","Header mutation testing is excluded."] };
const makeNames = new Set(["GNUmakefile", "makefile", "Makefile"]);
const sourceRe = /\.(?:c|cc|cpp|cxx|c\+\+|C|m|mm)$/;
const objectRe = /\.(?:o|obj|lo|os)$/i;
const artifactRe = /\.(?:o|obj|lo|os|a|lib|so(?:\.\d+)*|dll|dylib|exe|d|dep|pdb|ilk|gcno|gcda|pch|gch|map)$/i;
const shuffleSupported = report.configuration.shuffle_supported;
function findMakefiles(dir) {
  const found = [];
  const stack = [dir];
  while (stack.length) {
    const at = stack.pop();
    for (const ent of fs.readdirSync(at, { withFileTypes: true }).sort((a,b) => a.name.localeCompare(b.name))) {
      if (ent.name === ".git" || ent.isSymbolicLink()) continue;
      const file = path.join(at, ent.name);
      if (ent.isDirectory()) stack.push(file);
      else if (ent.isFile() && makeNames.has(ent.name)) found.push(file);
    }
  }
  const byDir = new Map();
  const priority = new Map([["GNUmakefile",0],["makefile",1],["Makefile",2]]);
  for (const file of found.sort((a,b) => a.localeCompare(b))) {
    const dir = path.dirname(file), current = byDir.get(dir);
    if (!current || priority.get(path.basename(file)) < priority.get(path.basename(current))) byDir.set(dir,file);
  }
  return [...byDir.values()].sort((a,b) => a.localeCompare(b));
}
function inventory(dir, hashes = false) {
  const out = new Map(), stack = [dir];
  while (stack.length) {
    const at = stack.pop();
    for (const ent of fs.readdirSync(at, { withFileTypes: true })) {
      if (ent.name === ".git" || ent.isSymbolicLink()) continue;
      const file = path.join(at, ent.name), rel = path.relative(dir, file).split(path.sep).join("/");
      if (ent.isDirectory()) { stack.push(file); continue; }
      if (!ent.isFile()) continue;
      const st = fs.statSync(file);
      out.set(rel, { size: st.size, mtime: st.mtimeMs, mode: st.mode, hash: hashes ? crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex") : null });
    }
  }
  return out;
}
function delta(a,b) {
  const added=[], removed=[], modified=[], timestampChanged=[];
  for (const [f,v] of b) { const old=a.get(f); if (!old) added.push(f); else if (old.hash !== null && v.hash !== null ? old.hash !== v.hash || old.mode !== v.mode : old.size !== v.size || old.mtime !== v.mtime || old.mode !== v.mode) modified.push(f); else if(old.mtime!==v.mtime) timestampChanged.push(f); }
  for (const f of a.keys()) if(!b.has(f)) removed.push(f);
  return {added,removed,modified,timestampChanged};
}
function run(args, cwd, label) {
  const env={...process.env, LC_ALL:"C"};
  for(const k of ["MAKEFLAGS","MFLAGS","MAKEOVERRIDES","MAKEFILES","GNUMAKEFLAGS"]) delete env[k];
  const r=spawnSync(makeExe,args,{cwd,env,encoding:"utf8",timeout,maxBuffer,shell:false});
  return {label,args,status:r.status,signal:r.signal||null,error:r.error?.message||null,stdout:r.stdout||"",stderr:r.stderr||""};
}
function finding(severity,code,message,evidence={}) { report.findings.push({severity,code,message,evidence}); }
function commandObjects(text) {
  const mappings=[];
  for(const line of text.split(/\r?\n/)) {
    const tokens=line.match(/(?:[^\s"']+|"(?:\\.|[^"\\])*"|'[^']*')+/g)||[];
    const ci=tokens.findIndex(t=>/(?:^|[\\/])(?:[\w.-]*)(?:gcc|g\+\+|clang|clang\+\+|cc|c\+\+)(?:-\d+(?:\.\d+)*)?(?:\.exe)?$/i.test(t.replace(/["']/g,"")));
    if(ci<0) continue;
    const args=tokens.slice(ci+1).map(t=>t.replace(/^['"]|['"]$/g,""));
    if(!args.includes("-c")&&!args.some(a=>/^\/c$/i.test(a))) continue;
    let output=null; const sources=[];
    for(let i=0;i<args.length;i++) { if(args[i]==="-o") output=args[++i]||null; else if(args[i].startsWith("-o")&&args[i].length>2) output=args[i].slice(2); else if(sourceRe.test(args[i])&&!args[i].startsWith("-")) sources.push(args[i]); }
    for(const source of sources) mappings.push({source:path.normalize(source).replaceAll("\\","/"),object:path.normalize(output||`${path.basename(source,path.extname(source))}.o`).replaceAll("\\","/"),command:line});
  }
  return mappings;
}
function manifest(before,after,commands) { const change=delta(before,after); const files=new Set([...change.added,...change.modified,...change.timestampChanged,...commands.map(c=>c.object)]); return Object.fromEntries([...files].sort().flatMap(f=>{const v=after.get(f);return v?[[f,v.hash]]:[]})); }
function compare(a,b) { const missing=Object.keys(a).filter(k=>!(k in b)), extra=Object.keys(b).filter(k=>!(k in a)), different=Object.keys(a).filter(k=>k in b&&a[k]!==b[k]); return {missing,extra,different}; }
function copyWorkspace(src,label) { const dest=fs.mkdtempSync(path.join(os.tmpdir(),`cdas-make-${label}-`)); fs.cpSync(src,path.join(dest,"work"),{recursive:true,dereference:false,filter:p=>path.basename(p)!==".git"}); return {base:dest,dir:path.join(dest,"work")}; }
function removeWorkspace(w) { fs.rmSync(w.base,{recursive:true,force:true}); }
function auditMakefile(file) {
  const cwd=path.dirname(file), rel=path.basename(file), text=fs.readFileSync(file,"utf8");
  const item={path:path.relative(root,file).split(path.sep).join("/"),cwd:path.relative(root,cwd).split(path.sep).join("/")||".",grammar:"NOT_RUN"};
  report.makefiles.push(item);
  for(const [i,line] of text.split(/\r?\n/).entries()) {
    if(/\$\((?:shell|file|eval)\b|\$\{(?:shell|file|eval)\b|^[^#]*!=/.test(line)) finding("warning","DYNAMIC_MAKE_EVALUATION","Makefile has parse-time dynamic or side-effect-capable evaluation.",{path:item.path,line:i+1});
    if(/\brm\s+.*-[a-z]*r[a-z]*f/i.test(line)||/\brm\s+.*-[a-z]*f[a-z]*r/i.test(line)) finding("warning","RECURSIVE_DELETE","Make recipe contains recursive deletion; clean scope is checked against the disposable copy.",{path:item.path,line:i+1});
  }
  const version=spawnSync(makeExe,["--version"],{encoding:"utf8",timeout:15000,maxBuffer:1024*1024,shell:false});
  report.toolchain={make:makeExe,version:(version.stdout||"").split(/\r?\n/)[0]||null};
  if(version.status!==0||!/GNU Make/i.test(version.stdout||"")){item.grammar="UNAVAILABLE";finding("error","GNU_MAKE_REQUIRED","The configured executable is not verified GNU Make.",{make:makeExe});return;}
  const db=run(["-f",rel,"-qp"],cwd,"database");
  const diagnostics=db.stderr.split(/\r?\n/).filter(Boolean);
  const grammarErrors=diagnostics.filter(s=>/missing separator|unterminated|extraneous|recipe commences before first target|missing target pattern|multiple target patterns|mixed implicit and normal rules|empty variable name|missing endef|missing endif/i.test(s));
  item.grammar=db.error||db.signal?"INCOMPLETE":grammarErrors.length||db.status===2?"FAILED":"PASS";
  report.checks.grammar.push({makefile:item.path,status:item.grammar,exit_code:db.status,diagnostics});
  for(const d of grammarErrors) finding("error","GNU_MAKE_GRAMMAR_ERROR",d,{path:item.path});
  if(db.error||db.signal) finding("error","GNU_MAKE_INCOMPLETE",db.error||`terminated by ${db.signal}`,{path:item.path});
  else if(db.status===2&&grammarErrors.length===0) finding("error","GNU_MAKE_EVALUATION_FAILED","GNU Make database evaluation failed.",{path:item.path,diagnostics});
  const dry=run(["-f",rel,"-n","-B","-j1"],cwd,"dry-run");
  const planned=commandObjects(dry.stdout+"\n"+dry.stderr);
  const byObject=new Map(); for(const m of planned){const k=m.object.toLowerCase();if(!byObject.has(k))byObject.set(k,[]);byObject.get(k).push(m);}
  const collisions=[...byObject].filter(([,ms])=>new Set(ms.map(m=>m.source)).size>1).map(([object,mappings])=>({object,mappings}));
  report.checks.collisions.push({makefile:item.path,mappings:planned,collisions});
  for(const c of collisions) finding("error","OBJECT_FILE_COLLISION","Distinct source files are planned to write the same object output.",c);
  if(dry.status!==0) finding("error","MAKE_DRY_RUN_FAILED",dry.stderr.slice(0,4000),{path:item.path});
  if(!full||item.grammar!=="PASS") return;
  // Build, incremental, cleanup, and parallel experiments are isolated in throwaway copies.
  const cleanTarget="clean";
  const buildOne=(label,jobs,shuffleSeed=null)=>{
    const w=copyWorkspace(root,label);
    try {
      const localFile=path.join(w.dir,item.path); const localCwd=path.dirname(localFile); const localRel=path.basename(localFile);
      const initial=inventory(w.dir,true);
      const pre=run(["-f",localRel,"-j1",cleanTarget],localCwd,`${label}-preclean`);
      const cleanUnavailable=pre.status!==0&&/No rule to make target ['"]clean['"]/.test(pre.stderr);
      if(pre.status!==0&&!cleanUnavailable) return {label,status:"PRE_CLEAN_FAILED",stderr:pre.stderr.slice(0,4000)};
      if(cleanUnavailable) finding("info","CLEAN_TARGET_NOT_DECLARED","Makefile has no clean target; this run starts from a fresh disposable workspace copy and that copy is removed after the audit.",{makefile:item.path,run:label});
      const before=inventory(w.dir,true);
      const precleanDelta=delta(initial,before);
      const unsafePreclean=precleanDelta.removed.filter(f=>!artifactRe.test(f));
      if(unsafePreclean.length) finding("error","CLEAN_REMOVED_INPUT","Pre-build clean removed preexisting non-artifact files in the disposable workspace.",{makefile:item.path,run:label,files:unsafePreclean});
      const existingArtifacts=[...before.keys()].filter(f=>artifactRe.test(f));
      if(existingArtifacts.length) finding("warning","PARALLEL_BASELINE_INCOMPLETE","Artifacts survived pre-build clean, so this run may not represent a clean build.",{makefile:item.path,run:label,files:existingArtifacts});
      const args=["-f",localRel,`-j${jobs}`,"--output-sync=target",...(shuffleSeed===null||!shuffleSupported?[]:[`--shuffle=${shuffleSeed}`])];
      const built=run(args,localCwd,`${label}-build`);
      const after=inventory(w.dir,true), deltaBuild=delta(before,after);
      const commandMap=commandObjects(built.stdout+"\n"+built.stderr);
      const outputs=manifest(before,after,commandMap);
      let incremental=null, cleanup=null;
      if(built.status===0&&jobs===1&&shuffleSeed===null){
        const inc=run(args,localCwd,`${label}-incremental`); const incDelta=delta(after,inventory(w.dir,true)); incremental={exit_code:inc.status,rewritten_objects:[...incDelta.modified,...incDelta.timestampChanged].filter(f=>objectRe.test(f))};
        const clean=cleanUnavailable?null:run(["-f",localRel,"-j1",cleanTarget],localCwd,`${label}-clean`); const cleaned=inventory(w.dir,true); const generated=[...deltaBuild.added,...deltaBuild.modified,...deltaBuild.timestampChanged]; const residual=generated.filter(f=>cleaned.has(f)); const remain=residual.filter(f=>artifactRe.test(f)); cleanup=cleanUnavailable?{status:"NOT_DECLARED",residual_artifacts:remain,residual_generated_files:residual.filter(f=>!artifactRe.test(f)),workspace_copy_removed_in_finally:true}:{status:"CHECKED",exit_code:clean?.status??null,residual_artifacts:remain,residual_generated_files:residual.filter(f=>!artifactRe.test(f)),deleted_originals:delta(initial,cleaned).removed.filter(f=>!generated.includes(f)),modified_originals:delta(initial,cleaned).modified,preclean_removed:precleanDelta.removed};
      }
      return {label,status:built.status===0?"BUILT":"FAILED",exit_code:built.status,stderr:built.stderr.slice(0,4000),manifest:outputs,compiler_commands:commandMap,generated_files:[...deltaBuild.added,...deltaBuild.modified,...deltaBuild.timestampChanged],preclean_removed:precleanDelta.removed,existing_artifacts:existingArtifacts,incremental,cleanup};
    } finally { removeWorkspace(w); }
  };
  const serial=[buildOne("serial-a",1),buildOne("serial-b",1)];
  report.checks.build.push(...serial);
  for(const r of serial){if(r.incremental) report.checks.incremental.push(r.incremental);if(r.cleanup) report.checks.cleanup.push(r.cleanup);if(r.status!=="BUILT")finding("error","SERIAL_BUILD_FAILED","Serial clean build did not complete.",{makefile:item.path,run:r.label,stderr:r.stderr});if(r.incremental?.exit_code!==0||r.incremental?.rewritten_objects?.length)finding("warning","INCREMENTAL_REBUILD_OBSERVED","Unchanged second build failed or rewrote object files.",{run:r.label,...r.incremental});if(r.cleanup?.status==="CHECKED"&&(r.cleanup.exit_code!==0||r.cleanup.residual_artifacts?.length||r.cleanup.residual_generated_files?.length||r.cleanup.deleted_originals?.length||r.cleanup.modified_originals?.length))finding("warning","CLEANUP_FINDING","Cleanup failed, left generated files, or changed preexisting files.",{run:r.label,...r.cleanup});}
  if(serial.every(r=>r.status==="BUILT")){
    const stableSerial=compare(serial[0].manifest,serial[1].manifest);
    const unstable=new Set([...stableSerial.missing,...stableSerial.extra,...stableSerial.different]);
    const jobs=Math.max(2,Math.min(128,Number(process.env.CDAS_MAKE_JOBS)||8));
    for(let i=0;i<5;i++){
      const parallel=buildOne(`parallel-${i}`,jobs,10001+i);
      const difference=parallel.status==="BUILT"?compare(serial[0].manifest,parallel.manifest):null;
      const stableDifferences=difference&&{missing:difference.missing.filter(f=>!unstable.has(f)),extra:difference.extra.filter(f=>!unstable.has(f)),different:difference.different.filter(f=>!unstable.has(f))};
      report.checks.parallel.push({run:parallel,shuffle_seed:shuffleSupported?10001+i:null,shuffle_supported:shuffleSupported,difference,stable_differences:stableDifferences,serial_baseline_difference:stableSerial});
      if(parallel.status!=="BUILT"||stableDifferences?.missing.length||stableDifferences?.extra.length||stableDifferences?.different.length)finding("warning","PARALLEL_BUILD_DIVERGENCE","Parallel build failed or its stable artifact set/content differed from the two serial builds.",{makefile:item.path,parallel:parallel.label,difference,stable_differences:stableDifferences,stderr:parallel.stderr});
    }
  }
}

const files=findMakefiles(root);
if(!files.length) finding("error","MAKEFILE_MISSING","Recursive repository scan found no GNU Make definitions.",{root});
for(const file of files) auditMakefile(file);
report.summary={makefiles:report.makefiles.length,errors:report.findings.filter(f=>f.severity==="error").length,warnings:report.findings.filter(f=>f.severity==="warning").length,status:"PASS"};
if(report.summary.errors) report.summary.status="FAIL";
process.stdout.write(`${JSON.stringify(report)}\n`);
if(report.summary.errors) process.exitCode=2;
