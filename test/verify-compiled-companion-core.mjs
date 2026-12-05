#!/usr/bin/env node
// Native package verifier delegates to the exact contract used by the GUI.
import integrity from '../packaging/unified/companion-integrity.cjs';
const fail=(ok,code)=>{if(!ok)throw Error(code);};
export function verifyCompiledCompanion(options){
  fail(typeof options?.sourceManifest==='string','COMPANION_ARGUMENTS_INVALID');
  return integrity.verifyCompanion(options);
}
