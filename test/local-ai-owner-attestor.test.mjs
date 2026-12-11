import test from 'node:test';
import assert from 'node:assert/strict';
import {createLinuxOllamaOwnerAttestor} from '../src/local-ai-owner-attestor.mjs';
const sample='  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n 29: 0100007F:2CAA 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 22978 2 0000000000000000 100 0 0 10 0\n';
function mockProc({uid=1000,processUid=1000,exe='/usr/local/bin/ollama',fd='socket:[22978]',tcp=sample,tcpAfter=tcp}={}){
 let reads=0;
 return {
  readFileSync(p){
   if(p==='/proc/net/tcp')return ++reads===1?tcp:tcpAfter;
   if(p==='/proc/2031/status')return 'Name:\tollama\nUid:\t'+[processUid,processUid,processUid,processUid].join('\t')+'\n';
   throw Error('unexpected read '+p);
  },
  readdirSync(p){
   if(p==='/proc')return ['2031','self','9999'];
   if(p==='/proc/2031/fd')return ['4'];
   throw Error('no accessible children '+p);
  },
  statSync(p){if(p==='/proc/2031')return {uid};throw Error('ENOENT');},
  readlinkSync(p){if(p==='/proc/2031/exe')return exe;
   if(p==='/proc/2031/fd/4')return fd;throw Error('ENOENT');}
 };
}
const input={endpoint:'http://127.0.0.1:11434',authorization:{hostId:'host-1',ownerOsPrincipalId:'uid:1000'}};
function attestor(filesystem,extra={}) {
 return createLinuxOllamaOwnerAttestor({platform:'linux',currentUid:()=>1000,filesystem,clock:()=>1730000000000,...extra});
}
test('Linux procfs binds exact listener port, inode, PID and OS uid without a shell',async()=>{
 const result=await attestor(mockProc())(input);
 assert.deepEqual(result,{verified:true,scope:'OWNER_PROVIDER',endpoint:input.endpoint,
  hostId:'host-1',osPrincipalId:'uid:1000',pid:2031,observedAtMs:1730000000000});
});
test('wrong UID, fake executable, wrong socket, changed listener fail closed',async()=>{
 for(const opts of [
 {uid:2000},{processUid:2000},{exe:'/usr/bin/not-ollama'},
 {fd:'socket:[22979]'},{tcpAfter:sample.replace('22978','22979')},
 {tcp:sample.replace('0100007F:2CAA','00000000:2CAA')},
 {tcp:sample.replace('0100007F:2CAA','0100007F:2CAB')},
 {tcp:sample.replace(' 1000 0 22978',' 1001 0 22978')},
 {tcp:sample+sample.split('\n')[1]+'\n'}
 ]) {
  const result=await attestor(mockProc(opts))(input);
  assert.deepEqual(result,{verified:false,reason:'OWNER_PROCESS_NOT_ATTESTED'});
 }
});
test('unmatched or missing trusted owner identity cannot attest',async()=>{
 const same=attestor(mockProc());
 assert.equal((await same({endpoint:input.endpoint,authorization:{hostId:'host-1',ownerOsPrincipalId:'uid:2000'}})).verified,false);
 assert.equal((await same({endpoint:input.endpoint,authorization:{hostId:'host-1'}})).verified,false);
 assert.equal((await same({endpoint:'http://[::1]:11434',authorization:input.authorization})).verified,false);
 assert.equal((await attestor(mockProc(),{currentUid:()=>2000})(input)).verified,false);
});
test('Windows is explicitly unverified rather than inferring ownership from loopback',async()=>{
 const result=await createLinuxOllamaOwnerAttestor({platform:'win32',filesystem:mockProc()})(input);
 assert.deepEqual(result,{verified:false,reason:'OWNER_PROCESS_NOT_ATTESTED'});
});
