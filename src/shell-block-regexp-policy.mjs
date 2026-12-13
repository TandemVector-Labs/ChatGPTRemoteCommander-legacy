/**
 * Conservative synchronous Shell deny regex subset for owner config.
 * This is intentionally not a complete general-purpose regex sandbox.
 * Unrecognized policy syntax must block execution rather than be ignored.
 */
const MAX_PATTERN_CHARS=256;
const MAX_COMMAND_BYTES=8192;
function reject(){throw new Error('SHELL_BLOCK_PATTERN_UNSAFE');}
export function commandWithinPatternLimit(command){
  return typeof command==='string' && Buffer.byteLength(command,'utf8')<=MAX_COMMAND_BYTES;
}
export function compileBoundedShellBlockPattern(raw){
  if(typeof raw!=='string'||!raw||raw.length>MAX_PATTERN_CHARS)reject();
  // Backreferences/lookarounds, repeated groups and brace repetitions
  // are outside this bounded policy subset. Do not silently skip the rule.
  if(/\\[1-9]|\(\?/.test(raw)||/[)](?:[+*?]|\{\d)/.test(raw)
     ||/(?<!\\)[{]/.test(raw)
     ||((raw.includes('.*')||raw.includes('.+'))&&!['.*','^.*$','.+','^.+$'].includes(raw)))reject();
  let escaped=false,inClass=false,last='',quantified=0;
  for(const ch of raw){
    if(escaped){escaped=false;last='atom';continue;}
    if(ch==='\\'){escaped=true;last='escape';continue;}
    if(ch==='['){if(inClass)reject();inClass=true;last='[';continue;}
    if(ch===']'){if(!inClass)reject();inClass=false;last='atom';continue;}
    if(inClass)continue;
    if(ch==='*'||ch==='+'||ch==='?'){
      if(last!=='atom'||++quantified>1)reject();
      last='quantifier';
    }else{
      last=ch===')'||ch==='.'||ch==='$'||ch==='^'||/[a-zA-Z0-9]/.test(ch)?'atom':ch;
    }
  }
  if(inClass||escaped)reject();
  try{return new RegExp(raw,'i');}
  catch{reject();}
}
