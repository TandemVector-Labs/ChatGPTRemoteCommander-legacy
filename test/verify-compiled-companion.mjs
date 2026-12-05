#!/usr/bin/env node
// Dedicated companion verification CLI; imported verification logic has no CLI dispatch.
import {verifyCompiledCompanion} from './verify-compiled-companion-core.mjs';
// Strict fixed argument grammar; no caller-selectable admission bypass.
const fail=(condition,code)=>{if(!condition)throw Error(code);};

try{
    const args=process.argv.slice(2),map=new Map();
    for(let i=0;i<args.length;i+=2){
      fail(i+1<args.length&&['--companion-root','--source-manifest','--expected-commit'].includes(args[i])
        &&!map.has(args[i]),'COMPANION_CLI_ARGUMENTS');
      map.set(args[i],args[i+1]);
    }
    fail(map.size===3,'COMPANION_CLI_REQUIRED');
    console.log(JSON.stringify(verifyCompiledCompanion({
      companionRoot:map.get('--companion-root'),
      sourceManifest:map.get('--source-manifest'),
      expectedCommit:map.get('--expected-commit')
    })));
  }catch(err){
    console.error(JSON.stringify({status:'COMPILED_COMPANION_HASH_FAIL',
      code:String(err?.message||err)}));
    process.exitCode=2;
  }
