import path from 'node:path';
import os from 'node:os';
import { createAgentExtensionRegistry } from '../src/agent-extensions.mjs';

const args=process.argv.slice(2);
// Inspect is read-only. Nevertheless, command selection is a code-owned
// whitelist: no argv-supplied prototype names or ambiguous mode spellings
// may influence the path chosen by the local inspection CLI.
const INSPECT_COMMANDS=Object.freeze({
  '--root':'root','--id':'id','--capability':'capability',
  '--task':'task','--skill':'skill','--help':'help'
});
const roots=[];
const capabilities=[];
let id=null;
let task=null;
let skillId=null;
for(let i=0;i<args.length;i++){
  const command=Object.hasOwn(INSPECT_COMMANDS,args[i])
    ?INSPECT_COMMANDS[args[i]]:null;
  if(command==='root' && args[i+1]) roots.push(path.resolve(args[++i]));
  else if(command==='id' && args[i+1]) id=args[++i];
  else if(command==='capability' && args[i+1]) capabilities.push(args[++i]);
  else if(command==='task' && args[i+1]) task=args[++i];
  else if(command==='skill' && args[i+1]) skillId=args[++i];
  else if(command==='help'){
    console.log('Usage: node tools/agent-extension-inspect.mjs [--root DIR] [--id ID] [--capability CAP]... [--task TEXT] [--skill ID]');
    process.exit(0);
  } else {
    console.error('AGENT_EXTENSION_INSPECT_ARGUMENT_INVALID');
    process.exit(2);
  }
}
if(!roots.length) roots.push(path.join(os.homedir(),'.agents','extensions'));
const registry=createAgentExtensionRegistry({directories:roots});
let out;
try {
  if(skillId) out=registry.execute('agent_extension_skill',{id:skillId});
  else if(task) out=registry.execute('agent_extension_route',{task});
  else if(id) out=registry.execute('agent_extension_get',{id});
  else if(capabilities.length) out=registry.execute('agent_extension_match',{capabilities});
  else out=registry.execute('agent_extension_list',{});
} catch(error) {
  console.error(error.message);
  process.exit(2);
}
console.log(JSON.stringify(out,null,2));
