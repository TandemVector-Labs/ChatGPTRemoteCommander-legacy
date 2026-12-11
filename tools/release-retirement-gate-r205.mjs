#!/usr/bin/env node
// R205 CLI only: fail-closed read-only admission. No argv-controlled import gate.
// The inspection library may be imported without running the CLI.
import {inspectRetirement} from './release-retirement-inspection-r205.mjs';

function args(argv){
  const got={};
  if(argv.length % 2 !== 0)throw Error('INVALID_ARGUMENT');
  for(let i=0;i<argv.length;i+=2){
    if(!['--state-root','--release-root','--candidate','--install-dir'].includes(argv[i])||!argv[i+1])
      throw Error('INVALID_ARGUMENT');
    const key=argv[i].slice(2).replace(/-([a-z])/g,(_,c)=>c.toUpperCase());
    if(Object.hasOwn(got,key))throw Error('DUPLICATE_ARGUMENT');
    got[key]=argv[i+1];
  }
  return got;
}
let result;
try{result=inspectRetirement(args(process.argv.slice(2)));}
catch{result={status:'DEFER',reason:['R205_GUARD_INTERNAL_ERROR']};}
console.log(JSON.stringify(result));
process.exitCode=result.status==='ALLOW'?0:3;
