#!/usr/bin/env node
// CI-only source interop: bind the V1/V2 test to the exact checked-out Git
// object, never to an environment-selected module path. This runner has no
// install, network, OS-owner grant, mTLS or production promotion effect.
import {execFileSync} from 'node:child_process';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {runPinnedInterop} from './run-pinned-v2-interop.mjs';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../..');
try{
  const head=execFileSync('git',['-C',root,'rev-parse','--verify','HEAD'],{
    encoding:'utf8',timeout:15000,windowsHide:true,maxBuffer:16384
  }).trim();
  if(!/^[a-f0-9]{40}$/.test(head))
    throw new Error('V101_CI_CHECKOUT_SHA_UNTRUSTED');
  // On GitHub's PR merge checkout GITHUB_SHA is the exact current checkout.
  if(process.env.GITHUB_ACTIONS==='true'&&
    (typeof process.env.GITHUB_SHA!=='string'||process.env.GITHUB_SHA!==head))
    throw new Error('V101_CI_CHECKOUT_SHA_MISMATCH');
  runPinnedInterop({repository:root,commit:head});
  process.stdout.write('V101_CI_EXACT_HEAD_INTEROP_PASS '+head+'\n');
}catch(error){
  process.stderr.write((error.code||error.message||'V101_CI_INTEROP_FAILED')+'\n');
  process.exitCode=1;
}