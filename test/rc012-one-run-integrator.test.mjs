import test from 'node:test';
import assert from 'node:assert/strict';
import {parsePinnedPRs,admitPinnedPR,decideMerge,writeBoundedGitArchive}
  from '../tools/rc012-one-run-integrator.mjs';

const A='a'.repeat(40),B='b'.repeat(40),C='c'.repeat(40);
const repo='GOD13emad/ChatGPTRemoteCommander';
const pr=(number,sha,headRepo=repo)=>({
  number,state:'open',head:{sha,repo:{full_name:headRepo}},
  base:{sha:B,repo:{full_name:repo}}
});

test('accepts only explicitly pinned distinct same-repo PR heads',()=>{
  assert.deepEqual(parsePinnedPRs('816@'+A+',817@'+B),[
    {number:816,sha:A},{number:817,sha:B}
  ]);
  assert.equal(admitPinnedPR(pr(816,A),{number:816,sha:A}).sha,A);
});

test('rejects malformed, duplicate, uppercase and oversized PR selection',()=>{
  for(const s of ['',',','816','816@'+A+',816@'+B,'0@'+A,
    '816@'+A.toUpperCase(),'816@'+A+',','1@'+A+',2@'+B+',3@'+C+
    ',4@'+A+',5@'+B+',6@'+C+',7@'+A+',8@'+B+',9@'+C+
    ',10@'+A+',11@'+B+',12@'+C+',13@'+A]){
    assert.throws(()=>parsePinnedPRs(s));
  }
});

test('fails closed on moved, closed, forked or cross-base PR',()=>{
  const pin={number:816,sha:A};
  assert.throws(()=>admitPinnedPR(pr(816,B),pin),/CHANGED/);
  assert.throws(()=>admitPinnedPR({...pr(816,A),state:'closed'},pin),/CHANGED/);
  assert.throws(()=>admitPinnedPR(pr(816,A,'other/project'),pin),/CHANGED/);
  assert.throws(()=>admitPinnedPR({...pr(816,A),base:{repo:{full_name:'x/y'},sha:B}},pin),/CHANGED/);
});

test('deduplicates ancestry and equivalent merge trees but preserves novel changes',()=>{
  assert.equal(decideMerge({ancestor:true,currentTree:A,proposedTree:B}),'SKIP_ANCESTOR');
  assert.equal(decideMerge({ancestor:false,currentTree:A,proposedTree:A}),
    'SKIP_TREE_EQUIVALENT');
  assert.equal(decideMerge({ancestor:false,currentTree:A,proposedTree:B}),'MERGE');
  assert.throws(()=>decideMerge({ancestor:false,currentTree:'not-tree',proposedTree:B}),
    /TREE_PROOF_INVALID/);
});

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';

// Disposable synthetic Git history; not a write into the product repository.
test('disposable Git integration merges a novel PR and skips tree-equivalent sibling',
  {skip:process.platform==='win32',timeout:45000},()=>{
    const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-one-run-fixture-'));
    const source=path.join(root,'origin');
    const checkout=path.join(root,'candidate');
    const bin=path.join(root,'bin');
    const temp=path.join(root,'runner-temp');
    fs.mkdirSync(source);fs.mkdirSync(bin);fs.mkdirSync(temp);
    const execute=(command,args,cwd,env=process.env)=>{
      const x=spawnSync(command,args,{cwd,env,encoding:'utf8',timeout:30000,maxBuffer:1024*1024});
      assert.equal(x.status,0,x.stderr||x.error?.message);
      return x.stdout.trim();
    };
    const git=(cwd,...args)=>execute('git',args,cwd);
    try{
      git(source,'init','-b','main');
      git(source,'config','user.name','RC012 Test');
      git(source,'config','user.email','rc012@example.invalid');
      fs.writeFileSync(path.join(source,'fixture.txt'),'base\n');
      git(source,'add','fixture.txt');
      git(source,'commit','-m','base');
      const base=git(source,'rev-parse','HEAD');
      git(source,'checkout','-b','candidateA');
      fs.writeFileSync(path.join(source,'fixture.txt'),'same candidate\n');
      git(source,'commit','-am','candidate A');
      const headA=git(source,'rev-parse','HEAD');
      git(source,'update-ref','refs/pull/816/head',headA);
      git(source,'checkout','main');
      git(source,'checkout','-b','candidateB');
      fs.writeFileSync(path.join(source,'fixture.txt'),'same candidate\n');
      git(source,'commit','-am','candidate B');
      const headB=git(source,'rev-parse','HEAD');
      git(source,'update-ref','refs/pull/820/head',headB);
      git(source,'checkout','main');
      git(root,'clone','--no-hardlinks',source,checkout);
      git(checkout,'checkout','--detach',base);
      const fakeGH=path.join(bin,'gh');
      fs.writeFileSync(fakeGH,`#!/usr/bin/env node
const sha=process.argv[3]?.endsWith('/816')?process.env.FIXTURE_A:
  process.argv[3]?.endsWith('/820')?process.env.FIXTURE_B:null;
if(process.argv[2]!=='api'||!sha)process.exit(2);
const number=Number(process.argv[3].split('/').pop());
const repo={full_name:'GOD13emad/ChatGPTRemoteCommander'};
console.log(JSON.stringify({number,state:'open',head:{sha,repo},base:{sha:process.env.FIXTURE_BASE,repo}}));
`,{mode:0o700});
      const target=fileURLToPath(new URL('../tools/rc012-one-run-integrator.mjs',import.meta.url));
      const env={...process.env,PATH:bin+path.delimiter+process.env.PATH,
        GITHUB_REPOSITORY:repo,RC012_ONE_RUN_NOPROMOTE:'1',
        RC012_BASE_SHA:base,RC012_PR_PINS:'816@'+headA+',820@'+headB,
        FIXTURE_A:headA,FIXTURE_B:headB,FIXTURE_BASE:base,
        GITHUB_RUN_ID:'fixture',GITHUB_RUN_ATTEMPT:'1',RUNNER_TEMP:temp,TMPDIR:temp};
      const result=spawnSync(process.execPath,[target],{
        cwd:checkout,env,encoding:'utf8',timeout:30000});
      assert.equal(result.status,0,result.stderr);
      const dirs=fs.readdirSync(temp).filter(n=>/^rc012-one-run-[A-Za-z0-9]+$/.test(n));
      assert.equal(dirs.length,1);
      const out=path.join(temp,dirs[0]);
      assert.equal(fs.statSync(out).mode&0o777,0o700);
      const report=JSON.parse(fs.readFileSync(path.join(out,'integration-manifest.json'),'utf8'));
      assert.equal(report.state,'CANDIDATE_PREPARED');
      assert.deepEqual(report.prs.map(p=>p.action),['MERGE','SKIP_TREE_EQUIVALENT']);
      assert.equal(report.gates.codeQL,'NOT_RUN');
      assert.equal(report.releaseAllowed,false);
      const archive=fs.readFileSync(path.join(out,'candidate-source.tar'));
      assert.equal(createHash('sha256').update(archive).digest('hex'),
        report.candidate.archiveSha256);
      assert.equal(report.candidate.tree,git(checkout,'rev-parse','HEAD^{tree}'));
      assert.equal(report.candidate.deltaBundle.name,'candidate-delta.bundle');
      const bundleFile=path.join(out,'candidate-delta.bundle');
      const bundleBytes=fs.readFileSync(bundleFile);
      assert.equal(createHash('sha256').update(bundleBytes).digest('hex'),
        report.candidate.deltaBundle.sha256);
      const restored=path.join(root,'restored');
      git(root,'clone','--no-hardlinks',source,restored);
      git(restored,'checkout','--detach',base);
      git(restored,'bundle','verify',bundleFile);
      git(restored,'fetch',bundleFile,'HEAD');
      assert.equal(git(restored,'rev-parse','FETCH_HEAD'),report.candidate.commit);
      git(restored,'checkout','--detach',report.candidate.commit);
      assert.equal(git(restored,'rev-parse','HEAD^{tree}'),report.candidate.tree);
    }finally{
      fs.rmSync(root,{recursive:true,force:true});
      assert.equal(fs.existsSync(root),false);
    }
  });

test('archive writer stops before the limit and removes rejected payload from upload surface',
  {timeout:30000},async()=>{
    const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-bounded-archive-'));
    const stage=path.join(root,'upload');
    fs.mkdirSync(stage);
    try{
      const execute=(...args)=>{
        const x=spawnSync('git',args,{cwd:root,encoding:'utf8',timeout:12000});
        assert.equal(x.status,0,x.stderr);
      };
      execute('init','-q');
      execute('config','user.name','RC012 QA');
      execute('config','user.email','qa@example.invalid');
      fs.writeFileSync(path.join(root,'source.mjs'),'export const example=true;\n');
      execute('add','source.mjs');execute('commit','-qm','QA source');
      const archive=path.join(stage,'candidate-source.tar');
      await assert.rejects(writeBoundedGitArchive({cwd:root,output:archive,maxBytes:512}),
        /SOURCE_ARCHIVE_EXCEEDS_BUDGET/);
      assert.equal(fs.existsSync(archive),false,'Rejected TAR must not remain in upload scope');
      fs.writeFileSync(path.join(stage,'integration-manifest.json'),'{"state":"BLOCKED"}\n');
      fs.writeFileSync(path.join(stage,'final-report.md'),'BLOCKED\n');
      assert.deepEqual(fs.readdirSync(stage).sort(),
        ['final-report.md','integration-manifest.json']);
      const validSize=await writeBoundedGitArchive({cwd:root,output:archive,
        maxBytes:1024*1024});
      assert.ok(validSize>512);
      assert.equal(fs.statSync(archive).size,validSize);
    }finally{
      fs.rmSync(root,{recursive:true,force:true});
      assert.equal(fs.existsSync(root),false);
    }
  });


test('delta bundle writer applies a streaming byte cap and removes rejected binary payload',
  {timeout:30000},async()=>{
    const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-bundle-budget-'));
    try{
      const git=(...args)=>{
        const x=spawnSync('git',args,{cwd:root,encoding:'utf8',timeout:12000});
        assert.equal(x.status,0,x.stderr);
        return x.stdout.trim();
      };
      git('init','-q');
      git('config','user.name','RC012 QA');
      git('config','user.email','qa@example.invalid');
      fs.writeFileSync(path.join(root,'first.txt'),'a\n');
      git('add','.');git('commit','-qm','base');
      const base=git('rev-parse','HEAD');
      fs.writeFileSync(path.join(root,'second.txt'),'b\n');
      git('add','.');git('commit','-qm','candidate');
      const bundle=path.join(root,'candidate-delta.bundle');
      await assert.rejects(writeBoundedGitArchive({cwd:root,output:bundle,
        maxBytes:64,bundleRevisions:['HEAD','^'+base]}),
        /SOURCE_DELTA_BUNDLE_EXCEEDS_BUDGET/);
      assert.equal(fs.existsSync(bundle),false);
      const n=await writeBoundedGitArchive({cwd:root,output:bundle,
        maxBytes:32*1024*1024,bundleRevisions:['HEAD','^'+base]});
      assert.ok(n>64);
      assert.equal(fs.statSync(bundle).size,n);
      git('bundle','verify',bundle);
    }finally{
      fs.rmSync(root,{recursive:true,force:true});
      assert.equal(fs.existsSync(root),false);
    }
  });
