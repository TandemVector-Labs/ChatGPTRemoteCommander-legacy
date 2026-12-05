import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';
import { classifyToolSchemaCompatibility, evaluateSchemaContinuity, validateLocalSchemaEndpoint, fetchToolSchema } from '../tools/schema-continuity-gate.mjs';

// WHATWG Fetch forbids these high-numbered ports, even on loopback.
// A user-configured OS ephemeral range may include 6667 or 10080.
const FETCH_BLOCKED_TEST_PORTS=new Set([
  1719,1720,1723,2049,3659,4045,4190,5060,5061,6000,6566,
  6665,6666,6667,6668,6669,6679,6697,10080
]);
function server(handler){return http.createServer(handler);}
async function listen(s){
  // Keep the OS-assigned ephemeral selection, but reject Fetch forbidden
  // ports (for example 6667) before ever creating a URL. Hosted Windows
  // and Linux ephemeral ranges can include these otherwise-valid listeners.
  for(let attempt=0;attempt<32;attempt++){
    await new Promise((resolve,reject)=>{
      const cleanup=()=>{s.off('error',onError);s.off('listening',onListening);};
      const onError=error=>{cleanup();reject(error);};
      const onListening=()=>{cleanup();resolve();};
      s.once('error',onError);s.once('listening',onListening);
      s.listen(0,'127.0.0.1');
    });
    const address=s.address();
    if(!address||typeof address==='string'
      ||!Number.isSafeInteger(address.port)||address.port<1)
      throw Error('SAFE_TEST_PORT_UNAVAILABLE');
    // Never use a URL at a Fetch-blocked port; retry with another OS port.
    if(address.port>=1024&&!FETCH_BLOCKED_TEST_PORTS.has(address.port))
      return address.port;
    await close(s);
  }
  throw Error('SAFE_TEST_PORT_UNAVAILABLE');
}
async function close(s){
  // Revoke actively held HTTP sockets after stopping new requests. A lingering
  // test connection must not keep the Windows qualification child alive.
  await new Promise((resolve,reject)=>{
    s.close(error=>error?reject(error):resolve());
    s.closeAllConnections();
  });
}
function schemaServer(tools){return server(async(req,res)=>{for await(const _ of req){}const data=Buffer.from(JSON.stringify({jsonrpc:'2.0',id:1,result:{tools}}));res.writeHead(200,{'content-type':'application/json','content-length':data.length,'connection':'close'});res.end(data);});}
function statusServer(schemaContinuity){return server((req,res)=>{const data=Buffer.from(JSON.stringify({ok:true,router:true,schemaContinuity}));res.writeHead(200,{'content-type':'application/json','content-length':data.length,'connection':'close'});res.end(data);});}
const tool=(required=[])=>({name:'write_text',inputSchema:{type:'object',properties:{path:{type:'string'},requestId:{type:'string'}},required}});

async function run(oldTools,newTools,continuity){
 const a=schemaServer(oldTools),b=schemaServer(newTools),r=statusServer(continuity);
 try{
  // Sequential creation leaves no pending listen task after an error.
  const ap=await listen(a),bp=await listen(b),rp=await listen(r);
  return await evaluateSchemaContinuity({oldUrl:`http://127.0.0.1:${ap}/mcp`,candidateUrl:`http://127.0.0.1:${bp}/mcp`,routerUrl:`http://127.0.0.1:${rp}/router/status`});
 }finally{
  await Promise.all([a,b,r].filter(s=>s.listening).map(close));
 }
}

test('schema fixture requests OS-assigned ephemeral loopback port',async()=>{
 const fixture=server((_req,res)=>res.end('ok'));
 const original=fixture.listen.bind(fixture);
 let requested;
 fixture.listen=function(port,...args){requested=port;return original(port,...args);};
 try{
  const port=await listen(fixture);
  assert.equal(requested,0,'must not pin a predictable or excluded port');
  assert.equal(fixture.address().address,'127.0.0.1');
  assert.ok(Number.isInteger(port)&&port>0);
 }finally{if(fixture.listening)await close(fixture);}
});

test('parallel schema preflights are isolated by OS loopback allocation',async()=>{
 const results=await Promise.all(Array.from({length:6},()=>run(
   [tool([])],[tool([])],null
 )));
 assert.equal(results.length,6);
 for(const result of results){assert.equal(result.ok,true);assert.equal(result.decision,'UNCHANGED_SCHEMA');}
});

test('R479 fixture teardown closes an intentionally active HTTP request',{timeout:2500},async()=>{
  const fixture=server((_req,_res)=>{}); // deliberate pending HTTP response
  const port=await listen(fixture);
  const incoming=once(fixture,'request');
  const client=http.get('http://127.0.0.1:'+port+'/pending');
  client.on('error',()=>{}); // connection is deliberately aborted at teardown
  try{
    await incoming;
    await close(fixture);
    assert.equal(fixture.listening,false);
  }finally{
    client.destroy();
    if(fixture.listening)await close(fixture);
  }
});

test('unchanged tool schema does not require negotiated refresh',async()=>{const x=await run([tool([])],[tool([])],null);assert.equal(x.ok,true);assert.equal(x.decision,'UNCHANGED_SCHEMA');});
test('changed tool schema blocks without router continuity support',async()=>{const x=await run([tool([])],[tool(['requestId'])],null);assert.equal(x.ok,false);assert.equal(x.decision,'ROUTER_CONTINUITY_UNSUPPORTED');});
test('changed tool schema blocks after any legacy MCP traffic',async()=>{const x=await run([tool([])],[tool(['requestId'])],{legacyMcpSeen:true,toolsListSubscribers:1});assert.equal(x.ok,false);assert.equal(x.decision,'LEGACY_HOST_SEEN');});
test('changed tool schema blocks when tools-list refresh is not negotiated',async()=>{const x=await run([tool([])],[tool(['requestId'])],{legacyMcpSeen:false,toolsListSubscribers:0});assert.equal(x.ok,false);assert.equal(x.decision,'TOOLS_LIST_REFRESH_UNNEGOTIATED');});
test('changed tool schema passes with modern negotiated refresh and no legacy host',async()=>{const x=await run([tool([])],[tool(['requestId'])],{legacyMcpSeen:false,toolsListSubscribers:1});assert.equal(x.ok,true);assert.equal(x.decision,'NEGOTIATED_REFRESH');});


test('backward-compatible enum extension passes without negotiated refresh',async()=>{
  const old=[{name:'operation_start',inputSchema:{type:'object',additionalProperties:false,properties:{tool:{type:'string',enum:['run_shell','run_project_command']}},required:['tool']}}];
  const next=[{name:'operation_start',inputSchema:{type:'object',additionalProperties:false,properties:{tool:{type:'string',enum:['run_shell','run_project_command','copy_path','move_path','delete_path']}},required:['tool']}}];
  const x=await run(old,next,null);
  assert.equal(x.ok,true);
  assert.equal(x.backwardCompatible,true);
  assert.equal(x.decision,'BACKWARD_COMPATIBLE_SCHEMA');
});

test('classifier allows additive tools and optional properties',()=>{
  const old=[{name:'x',inputSchema:{type:'object',additionalProperties:false,properties:{a:{type:'string'}},required:['a']}}];
  const next=[
    {name:'x',inputSchema:{type:'object',additionalProperties:false,properties:{a:{type:'string'},b:{type:'integer'}},required:['a']}},
    {name:'new_tool',inputSchema:{type:'object',properties:{}}}
  ];
  assert.deepEqual(classifyToolSchemaCompatibility(old,next),{compatible:true,reasons:[]});
});

test('classifier rejects removed tools, new required fields and narrowed constraints',()=>{
  const base={name:'x',inputSchema:{type:'object',additionalProperties:false,properties:{a:{type:'string',maxLength:100},mode:{type:'string',enum:['a','b']}},required:['a']}};
  assert.equal(classifyToolSchemaCompatibility([base],[]).compatible,false);
  const required={...base,inputSchema:{...base.inputSchema,required:['a','mode']}};
  assert.match(classifyToolSchemaCompatibility([base],[required]).reasons.join('|'),/required_added/);
  const narrowedEnum={...base,inputSchema:{...base.inputSchema,properties:{...base.inputSchema.properties,mode:{type:'string',enum:['a']}}}};
  assert.match(classifyToolSchemaCompatibility([base],[narrowedEnum]).reasons.join('|'),/enum_narrowed/);
  const narrowedLength={...base,inputSchema:{...base.inputSchema,properties:{...base.inputSchema.properties,a:{type:'string',maxLength:10}}}};
  assert.match(classifyToolSchemaCompatibility([base],[narrowedLength]).reasons.join('|'),/maxLength_narrowed/);
});

test('native snapshot prefix widening is forward-only and does not waive other pattern changes',async()=>{
  const current={name:'workspace_target_reconcile',inputSchema:{type:'object',properties:{snapshotId:{type:'string',pattern:'^[sbn][0-9a-f]{8}$'}},additionalProperties:false}};
  const old=structuredClone(current);old.inputSchema.properties.snapshotId.pattern='^[sb][0-9a-f]{8}$';
  const forward=await run([old],[current],null);
  assert.equal(forward.ok,true);assert.equal(forward.decision,'BACKWARD_COMPATIBLE_SCHEMA');
  const reverse=await run([current],[old],null);
  assert.equal(reverse.ok,false);assert.match(reverse.compatibilityReasons.join('|'),/pattern_changed/);
  const other=structuredClone(current);other.name='other_tool';const otherOld=structuredClone(old);otherOld.name='other_tool';
  assert.equal(classifyToolSchemaCompatibility([otherOld],[other]).compatible,false);
  const different=structuredClone(current);different.inputSchema.properties.snapshotId.pattern='^[sbn][0-9a-f]{7}$';
  assert.equal(classifyToolSchemaCompatibility([old],[different]).compatible,false);
  const required=structuredClone(current);required.inputSchema.required=['snapshotId'];
  assert.equal(classifyToolSchemaCompatibility([old],[required]).compatible,false);
});

test('classifier rejects newly imposed pattern and closed additional properties',()=>{
  const old=[{name:'x',inputSchema:{type:'object',properties:{a:{type:'string'}}}}];
  const pattern=[{name:'x',inputSchema:{type:'object',properties:{a:{type:'string',pattern:'^x$'}}}}];
  assert.match(classifyToolSchemaCompatibility(old,pattern).reasons.join('|'),/pattern_changed/);
  const closed=[{name:'x',inputSchema:{type:'object',additionalProperties:false,properties:{a:{type:'string'}}}}];
  assert.match(classifyToolSchemaCompatibility(old,closed).reasons.join('|'),/additional_properties_narrowed/);
});

test('SSRF guard rejects remote, credentialed, redirectable and malformed schema endpoints before I/O',async()=>{
  for(const value of [
    'http://example.com:47831/mcp',
    'http://10.0.0.1:47831/mcp',
    'http://user:password@127.0.0.1:47831/mcp',
    'http://127.0.0.1:47831/mcp?token=x',
    'http://127.0.0.1:47831/mcp#secret',
    'file:///tmp/mcp',
    'https://127.0.0.1:47831/mcp',
    'http://127.0.0.1:47831/evil',
    'http://127.0.0.1:47831/mcp/../secret',
    'http://127.0.0.1:47831/mcp%2f..%2fadmin',
    'http://127.0.0.1/mcp'
  ]){
    assert.throws(()=>validateLocalSchemaEndpoint(value),/SCHEMA_ENDPOINT_/);
    await assert.rejects(evaluateSchemaContinuity({
      oldUrl:value,candidateUrl:'http://127.0.0.1:47832/mcp',
      routerUrl:'http://127.0.0.1:47833/router/status'
    }),/SCHEMA_ENDPOINT_/);
  }
  assert.equal(validateLocalSchemaEndpoint('http://127.0.0.1:47831/mcp','mcp'),
    'http://127.0.0.1:47831/mcp');
  assert.equal(validateLocalSchemaEndpoint('http://[::1]:47831/router/status','router'),
    'http://[::1]:47831/router/status');
  assert.throws(()=>validateLocalSchemaEndpoint('http://127.0.0.1:47831/mcp','router'),/SCHEMA_ENDPOINT_LOOPBACK_REQUIRED/);
});

test('SSRF guard blocks redirects from a loopback schema endpoint to a different destination',async()=>{
 const source=server((req,res)=>{res.writeHead(302,{location:'http://example.com/'});res.end();});
 const port=await listen(source);
 try{
  await assert.rejects(evaluateSchemaContinuity({
    oldUrl:`http://127.0.0.1:${port}/mcp`,
    candidateUrl:`http://127.0.0.1:${port}/mcp`,
    routerUrl:`http://127.0.0.1:${port}/router/status`
  }),/redirect|fetch failed/i);
 }finally{await close(source);}
});

test('schema endpoint reconstruction retains canonical permitted loopback forms',()=>{
  for(const host of ['127.0.0.1','localhost','[::1]']){
    for(const endpoint of ['/mcp','/router/status']){
      const input=`http://${host}:47831${endpoint}`;
      const role=endpoint==='/mcp'?'mcp':'router';
      assert.equal(validateLocalSchemaEndpoint(input,role),
        `http://${host==='localhost'?'127.0.0.1':host}:47831${endpoint}`);
    }
  }
});

test('schema preflight rejects an unsafe later endpoint before contacting the first',async()=>{
  let requests=0;
  const source=server((_req,res)=>{requests+=1;res.end('{}');});
  const port=await listen(source);
  const safe=`http://127.0.0.1:${port}/mcp`;
  try{
    await assert.rejects(evaluateSchemaContinuity({
      oldUrl:safe,candidateUrl:'http://example.com:47832/mcp',
      routerUrl:'http://127.0.0.1:47833/router/status'
    }),/SCHEMA_ENDPOINT_LOOPBACK_REQUIRED/);
    await assert.rejects(evaluateSchemaContinuity({
      oldUrl:safe,candidateUrl:safe,routerUrl:'http://10.0.0.1:47833/router/status'
    }),/SCHEMA_ENDPOINT_LOOPBACK_REQUIRED/);
    assert.equal(requests,0);
  }finally{await close(source);}
});

test('schema transport uses numeric loopback and rejects role mismatch before I/O',async()=>{
 const original=globalThis.fetch;const calls=[];
 try{
  globalThis.fetch=async(url,options)=>{calls.push([String(url),options.method,options.redirect]);return {ok:true,json:async()=>({result:{tools:[]}})};};
  await fetchToolSchema('http://localhost:47831/mcp');
  assert.deepEqual(calls,[['http://127.0.0.1:47831/mcp','POST','error']]);
  await fetchToolSchema('http://[::1]:47831/mcp');
  assert.deepEqual(calls[1],['http://[::1]:47831/mcp','POST','error']);
  await assert.rejects(fetchToolSchema('http://127.0.0.1:47831/router/status'),/SCHEMA_ENDPOINT_/);
  assert.equal(calls.length,2);
 }finally{globalThis.fetch=original;}
});
