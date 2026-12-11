import fs from 'node:fs';
import path from 'node:path';

function boundedFixtureInteger(value,fallback,maximum){
 const number=Number(value??fallback);
 if(!Number.isSafeInteger(number)||number<1||number>maximum){
  process.stderr.write('TUNNEL_FIXTURE_UNBOUNDED_INPUT\n');
  process.exit(2);
 }
 return number;
}
const scratch=fs.lstatSync('.');
if(!/^rc-tunnel-[A-Za-z0-9-]+$/.test(path.basename(process.cwd()))
  || !scratch.isDirectory() || scratch.isSymbolicLink()
  || (process.platform!=='win32'&&(scratch.uid!==process.getuid()||(scratch.mode&0o077)!==0))){
 process.stderr.write('TUNNEL_FIXTURE_SCRATCH_REQUIRED\n');
 process.exit(2);
}
const chunks = boundedFixtureInteger(process.argv[2],12,128);
const chunkBytes = boundedFixtureInteger(process.argv[3],65536,1024*1024);
if(chunks*chunkBytes>8*1024*1024){
 process.stderr.write('TUNNEL_FIXTURE_UNBOUNDED_INPUT\n');
 process.exit(2);
}
try {
 fs.writeFileSync('child.pid',String(process.pid)+'\n',{flag:'wx',mode:0o600});
} catch {
 process.stderr.write('TUNNEL_FIXTURE_PID_RECEIPT_DENIED\n');
 process.exit(2);
}
for (let i = 0; i < chunks; i += 1) {
  const byte = 65 + (i % 26);
  // Keep the size proof on the branch that performs the allocation.
  if (chunkBytes <= 1048576) {
    const chunk = Buffer.alloc(chunkBytes, byte);
    await new Promise((resolve, reject) => {
      const stream = i % 5 === 4 ? process.stderr : process.stdout;
      if (stream.write(chunk)) resolve();
      else {
        stream.once('drain', resolve);
        stream.once('error', reject);
      }
    });
  } else process.exit(2);
  await new Promise(resolve => setTimeout(resolve, 8));
}
process.stdout.write(Buffer.from('TUNNEL_CHILD_DONE\n'));
