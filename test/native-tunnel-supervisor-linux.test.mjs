import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import os from 'node:os';
import childProcess from 'node:child_process';
import {syncBuiltinESMExports} from 'node:module';
import {profileEnvironmentReferences} from '../src/tunnel-child-environment.mjs';
import {parseNativeHealthPort,parseNativeLastPoll,parseNativeControlPlaneOrigin,chooseNativeRecovery,parseNativePollObservation,nativePollObservation,nativeRecoveryCheck,nativeTunnelChildEnvironment}
  from '../src/native-tunnel-supervisor-linux.mjs';

const now=1_800_000_000_000;
const ownLast=now-420_000;
const startedAt=now-600_000;
const stale=id=>({profile:id,last:now-410_000});
const fresh=id=>({profile:id,last:now-10_000});
const baseline=()=>({now,startedAt,ownLast,
  peers:[stale('emad-mmz'),stale('saeid-mmz')],
  marker:null,previous:null});

test('watchdog state refuses an aliased home before creating owner storage',
 {skip:process.platform!=='linux'},async()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-watchdog-ancestor-'));
  const actual=path.join(root,'actual'),alias=path.join(root,'alias');
  const previous=process.env.HOME;
  try{
    fs.mkdirSync(actual,{mode:0o700});
    fs.symlinkSync(actual,alias,'dir');
    process.env.HOME=alias;
    assert.equal(os.homedir(),alias);
    await assert.rejects(nativeRecoveryCheck({profile:'qa',
      ownPort:0,startedAt:Date.now()}),/NATIVE_TUNNEL_WATCHDOG_STATE_UNTRUSTED/);
    assert.equal(fs.existsSync(path.join(actual,'.local')),false,
      'unsafe ancestor must be rejected before creating any watchdog storage');
    const outside=path.join(root,'outside');
    fs.mkdirSync(outside,{mode:0o700});
    fs.symlinkSync(outside,path.join(actual,'.local'),'dir');
    process.env.HOME=actual;
    await assert.rejects(nativeRecoveryCheck({profile:'qa',
      ownPort:0,startedAt:Date.now()}),/NATIVE_TUNNEL_WATCHDOG_STATE_UNTRUSTED/);
    assert.deepEqual(fs.readdirSync(outside),[],
      'symlinked .local must not receive created state files');
  }finally{
    if(previous===undefined)delete process.env.HOME;else process.env.HOME=previous;
    fs.rmSync(root,{recursive:true,force:true});
  }
});

test('owner Tunnel child passes only safe runtime keys and profile-referenced env values',()=>{
  const source={
    PATH:'/attacker/bin',HOME:'/home/owner',USER:'owner',LOGNAME:'owner',
    LANG:'C.UTF-8',LC_ALL:'C.UTF-8',XDG_RUNTIME_DIR:'/run/user/1000',
    control_plane_api_key:'synthetic-old-control',CONTROL_PLANE_API_KEY:'synthetic-old-control',
    OpenAI_Api_Key:'synthetic-api-key',OPENAI_API_KEY:'synthetic-api-key-2',
    GITHUB_TOKEN:'synthetic-github-token',AWS_SECRET_ACCESS_KEY:'synthetic-cloud-secret',
    SSH_AUTH_SOCK:'/run/user/1000/ssh-agent',NODE_OPTIONS:'--require=/tmp/inject.cjs',
    LD_PRELOAD:'/tmp/inject.so',HTTPS_PROXY:'http://proxy.example:8080',
    HTTP_PROXY:'http://ambient-proxy.example:8080',MCP_RUNTIME_HEADER_VALUE:'synthetic-mcp-secret',
    TMPDIR:'/tmp/untrusted',HOME_OVERRIDE:'/tmp/attacker-home'
  };
  const profile=`control_plane:
  api_key: env:CONTROL_PLANE_API_KEY
  extra_headers:
    X-Internal-Auth: env:MCP_RUNTIME_HEADER_VALUE # explicit profile secret
mcp:
  http_proxy: env:HTTPS_PROXY
  # legacy example: env:GITHUB_TOKEN
  unused: env:OPENAI_API_KEY
  owner_home: env:HOME
`;
  const env=nativeTunnelChildEnvironment('synthetic-new-control',source,profile,'linux');
  assert.deepEqual(env,{
    PATH:'/usr/bin:/bin:/usr/sbin:/sbin',
    HOME:'/home/owner',USER:'owner',LOGNAME:'owner',LANG:'C.UTF-8',LC_ALL:'C.UTF-8',
    XDG_RUNTIME_DIR:'/run/user/1000',MCP_RUNTIME_HEADER_VALUE:'synthetic-mcp-secret',
    HTTPS_PROXY:'http://proxy.example:8080',CONTROL_PLANE_API_KEY:'synthetic-new-control'
  });
  assert.throws(()=>nativeTunnelChildEnvironment('   '),/NATIVE_TUNNEL_CREDENTIAL_EMPTY/);
  assert.deepEqual([...profileEnvironmentReferences(profile)],[
    'CONTROL_PLANE_API_KEY','MCP_RUNTIME_HEADER_VALUE','HTTPS_PROXY','OPENAI_API_KEY','HOME'
  ]);
});

test('Windows Tunnel child environment is case-insensitive, bounded, and excludes runtime injection',()=>{
  const source={
    SystemRoot:'Z:\\untrusted-system-root',WINDIR:'D:\\attacker',USERPROFILE:'C:\\Users\\owner',
    APPDATA:'C:\\Users\\owner\\AppData\\Roaming',
    LOCALAPPDATA:'C:\\Users\\owner\\AppData\\Local',
    TEMP:'C:\\Users\\owner\\AppData\\Local\\Temp',
    PATH:'C:\\attacker',GITHUB_TOKEN:'ambient-token',SSH_AUTH_SOCK:'\\.\\pipe\\ssh-agent',
    NODE_OPTIONS:'--require=C:\\inject.js',LD_PRELOAD:'C:\\inject.dll',
    COMSPEC:'C:\\Users\\owner\\Downloads\\untrusted.cmd',PATHEXT:'.CMD;.JS',
    https_proxy:'http://profile-proxy.example:8080',MCP_HEADER_SECRET:'profile-secret'
  };
  const env=nativeTunnelChildEnvironment('verified-control-key',source,
    'proxy: env:HTTPS_PROXY\nheader: env:MCP_HEADER_SECRET\nloader: env:NODE_OPTIONS\nsystemroot: env:WINDIR\ncommand: env:COMSPEC\nsuffixes: env:PATHEXT','win32');
  assert.deepEqual(env,{
    SYSTEMROOT:'C:\\Windows',WINDIR:'C:\\Windows',USERPROFILE:'C:\\Users\\owner',
    APPDATA:'C:\\Users\\owner\\AppData\\Roaming',
    LOCALAPPDATA:'C:\\Users\\owner\\AppData\\Local',
    TEMP:'C:\\Users\\owner\\AppData\\Local\\Temp',
    PATH:'C:\\Windows\\System32;C:\\Windows;C:\\Windows\\System32\\Wbem',
    HTTPS_PROXY:'http://profile-proxy.example:8080',MCP_HEADER_SECRET:'profile-secret',
    CONTROL_PLANE_API_KEY:'verified-control-key'
  });
});

test('Windows Tunnel rejects case-variant interpreter and extension overrides while retaining approved runtime inputs',()=>{
  const source={
    cOmSpEc:'C:\\Users\\owner\\Downloads\\untrusted.cmd',
    pAtHeXt:'.JS;.CMD',
    SystemRoot:'D:\\untrusted',
    TMP:'C:\\Users\\owner\\AppData\\Local\\Temp',
    approved_proxy:'http://owner-proxy.example:8080'
  };
  const env=nativeTunnelChildEnvironment(null,source,
    'command: env:cOmSpEc\nextensions: env:PaThExT\nproxy: env:APPROVED_PROXY','win32');
  assert.equal(Object.keys(env).some(key=>key.toUpperCase()==='COMSPEC'),false);
  assert.equal(Object.keys(env).some(key=>key.toUpperCase()==='PATHEXT'),false);
  assert.equal(env.TMP,'C:\\Users\\owner\\AppData\\Local\\Temp');
  assert.equal(env.SYSTEMROOT,'C:\\Windows');
  assert.equal(env.APPROVED_PROXY,'http://owner-proxy.example:8080');
});

test('native supervisor accepts only pinned IPv4 loopback health ports',()=>{
  assert.equal(parseNativeHealthPort('health:\n  listen_addr: 127.0.0.1:47832\n'),47832);
  assert.equal(parseNativeHealthPort('listen_addr: "127.0.0.1:47834"'),47834);
  for(const s of ['listen_addr: 0.0.0.0:47832','listen_addr: 127.0.0.1:80',
    'listen_addr: 127.0.0.1:99999','listen_addr: example.com:47832',
    'listen_addr: 127.0.0.1:47832extra','not-a-port'])assert.equal(parseNativeHealthPort(s),null,s);
});

test('native supervisor accepts only actual positive Control Plane Poll time',()=>{
  const stamp='2026-11-21T13:15:42.904338049Z';
  const payload={component:'control-plane',status:'degraded',
    details:{last_success:stamp}};
  assert.equal(parseNativeLastPoll(payload),Date.parse(stamp));
  for(const x of [null,{}, {component:'other',details:{last_success:stamp}},
    {component:'control-plane',details:{}},
    {component:'control-plane',details:{last_success:'yesterday'}},
    {component:'control-plane',details:{last_success:9}}])
    assert.equal(parseNativeLastPoll(x),null);
});

test('native VPN route recovery accepts three minutes, but never a younger or weak shared stall',()=>{
  const base={now,startedAt:now-180_000,ownLast:now-180_000,
    peers:[{profile:'emad-mmz',last:now-180_000},
      {profile:'saeid-mmz',last:now-180_000}],
    marker:null,previous:null};
  assert.equal(chooseNativeRecovery(base),true);
  assert.equal(chooseNativeRecovery({...base,startedAt:now-179_999}),false);
  assert.equal(chooseNativeRecovery({...base,ownLast:now-179_999}),false);
  assert.equal(chooseNativeRecovery({...base,
    peers:[{profile:'emad-mmz',last:now-179_999},
      {profile:'saeid-mmz',last:now-180_000}]}),false);
  assert.equal(chooseNativeRecovery({...base,previous:now-899_999}),false);
  assert.equal(chooseNativeRecovery({...base,
    marker:{profile:'emad-mmz',at:now-119_999}}),false);
  assert.equal(chooseNativeRecovery({...base,
    peers:[{profile:'emad-mmz',last:now-10_000},
      {profile:'saeid-mmz',last:now-10_000}]}),true);
});

test('native shared outage elects only a single recovery candidate',()=>{
  assert.equal(chooseNativeRecovery(baseline()),true);
  // Losing connectivity or a marker from a failed restart never triggers a cascade.
  assert.equal(chooseNativeRecovery({...baseline(),
    marker:{profile:'emad-mmz',at:now-180_000}}),false);
  assert.equal(chooseNativeRecovery({
    ...baseline(),startedAt:now-1_500_000,ownLast:now-1_000_000,
    peers:[{profile:'emad-mmz',last:now-1_000_000},
      {profile:'saeid-mmz',last:now-1_000_000}],
    marker:{profile:'emad-mmz',at:now-960_000}}),false);
  // A *new* later incident may be retried after a true new successful Poll.
  const later=now+1_200_000;
  assert.equal(chooseNativeRecovery({
    now:later,startedAt,ownLast:now+700_000,
    peers:[{profile:'emad-mmz',last:now+700_000},{profile:'saeid-mmz',last:now+700_000}],
    marker:{profile:'emad-mmz',at:now},previous:now-960_000}),true);
});

test('native shared recovery advances only after last selected owner Poll succeeds',()=>{
  const marker={profile:'emad-mmz',at:now-180_000};
  const stage={
    ...baseline(),marker,
    peers:[fresh('emad-mmz'),stale('saeid-mmz')]
  };
  assert.equal(chooseNativeRecovery(stage),true);
  assert.equal(chooseNativeRecovery({...stage,
    peers:[{profile:'emad-mmz',last:marker.at-10},stale('saeid-mmz')]}),false);
  assert.equal(chooseNativeRecovery({...stage,
    marker:{profile:'saeid-mmz',at:now-180_000}}),false);
  assert.equal(chooseNativeRecovery({...stage,
    marker:{profile:'emad-mmz',at:now-20_000}}),false);
});

test('native watchdog denies restarts on weak observations and cooldown',()=>{
  const original=baseline();
  for(const variant of [
    {...original,ownLast:now-100_000}, // not stale
    {...original,startedAt:now-100_000}, // startup grace
    {...original,ownLast:null},
    {...original,ownLast:now+1000},
    {...original,previous:now-30_000},
    {...original,peers:[fresh('emad-mmz'),stale('saeid-mmz')]}, // one fresh w/o marker
    {...original,peers:[stale('emad-mmz'),{profile:'saeid-mmz',last:now-150_000}]},
    {...original,peers:[stale('emad-mmz'),{profile:'saeid-mmz',last:null}]},
    {...original,peers:[stale('emad-mmz'),stale('emad-mmz')]},
    {...original,marker:{profile:'emad-mmz',at:now+10_000}}
  ])assert.equal(chooseNativeRecovery(variant),false,JSON.stringify(variant));
  assert.equal(chooseNativeRecovery({...original,
    peers:[fresh('emad-mmz'),fresh('saeid-mmz')]}),true);
  assert.equal(chooseNativeRecovery({...original,peers:[]}),true);
});

test('native package wires owner-pinned watchdog without side-channel secrets',()=>{
  const root=path.resolve(import.meta.dirname,'..');
  const builder=fs.readFileSync(path.join(root,'tools/build-native-linux-package.sh'),'utf8');
  const src=fs.readFileSync(path.join(root,'src/native-tunnel-supervisor-linux.mjs'),'utf8');
  assert.match(builder,/native-tunnel-supervisor-linux\.mjs/);
  assert.match(builder,/ExecStart=\/usr\/lib\/chatgpt-remote-commander\/tunnel\/native-tunnel-launch\.sh %i/);
  assert.match(builder,/LoadCredential=api-key:/);
  assert.match(builder,/Restart=on-failure/);
  assert.match(builder,/exec \/usr\/lib\/chatgpt-remote-commander\/runtime\/node/);
  assert.doesNotMatch(builder,/export CONTROL_PLANE_API_KEY/);
  assert.match(src,/nativeTunnelChildEnvironment\(apiKey,process\.env,profileText\)/);
  assert.match(src,/profileTextFromFile\(file\)/);
  assert.match(src,/tunnel-child-environment\.mjs/);
  assert.match(builder,/install -m 0644 \"\$APP\/src\/tunnel-child-environment\.mjs\"/);
  assert.match(builder,/install -m 0644 \"\$APP\/src\/platform\.mjs\"/);
  assert.match(builder,/UnsetEnvironment=NODE_OPTIONS NODE_PATH NODE_EXTRA_CA_CERTS/);
  assert.equal((builder.match(/UnsetEnvironment=/g)||[]).length,2);
  assert.equal((builder.match(/Environment=PATH=\/usr\/bin:\/bin:\/usr\/sbin:\/sbin/g)||[]).length,2);
  assert.match(src,/nativeTunnelChildEnvironment\(apiKey,process\.env,profileText\)/);
  assert.match(src,/if\(!observation\)return false/);
  assert.match(src,/verifiedNetwork\(parseNativeControlPlaneOrigin\(config\),config\)/);
  assert.match(src,/nativeTunnelChildEnvironment\(null,process\.env,profileText\)/);
  assert.match(src,/child\.kill\('SIGTERM'\)/);
  assert.match(src,/return stopping\?0:75/);
});


test('native recovery validates the enrolled HTTPS Control Plane origin',()=>{
  assert.equal(parseNativeControlPlaneOrigin('control_plane:\n  base_url: https://api.openai.com\n'),
    'https://api.openai.com');
  for(const input of [
    'control_plane:\n  base_url: http://api.openai.com',
    'control_plane:\n  base_url: https://localhost',
    'control_plane:\n  base_url: https://127.0.0.1',
    'control_plane:\n  base_url: https://user:pass@api.openai.com',
    'control_plane:\n  base_url: https://api.openai.com/?token=secret',
    'control_plane:\n  base_url: javascript:alert(1)',
    'bad'
  ])assert.equal(parseNativeControlPlaneOrigin(input),null,input);
});

test('cold start with no successful Poll requires repeated recent real failures',()=>{
  const payload={component:'control-plane',status:'degraded',
    details:{last_success:'0001-01-01T00:00:00Z',consecutive_failures:3,
      last_attempt:new Date(now-1000).toISOString()}};
  assert.deepEqual(parseNativePollObservation(payload,now),{last:null,never:true});
  for(const d of [
    {...payload.details,consecutive_failures:1},
    {...payload.details,last_attempt:new Date(now-121000).toISOString()},
    {...payload.details,last_attempt:new Date(now+1000).toISOString()},
    {...payload.details,last_success:'malformed'}
  ])assert.equal(parseNativePollObservation({...payload,details:d},now),null);
  assert.equal(parseNativePollObservation({...payload,status:'ok'},now),null);
  assert.equal(parseNativePollObservation(null,now),null);
  const c={...baseline(),profile:'mmz-linux',ownLast:null,ownNever:true,
    peers:[{profile:'emad-mmz',last:null,never:true},{profile:'saeid-mmz',last:null,never:true}]};
  assert.equal(chooseNativeRecovery(c),true);
  assert.equal(chooseNativeRecovery({...c,ownNever:false}),false);
  assert.equal(chooseNativeRecovery({...c,startedAt:now-179999}),false);
  assert.equal(chooseNativeRecovery({...c,peers:[{profile:'emad-mmz',last:null}]}),false);
  assert.equal(chooseNativeRecovery({...c,peers:[{profile:'mmz-linux',last:null,never:true}]}),false);
});

test('failed elected recovery can retry same owner after cooldown without cascading',()=>{
  const at=now-960000;
  const c={...baseline(),profile:'mmz-linux',ownLast:null,ownNever:true,
    marker:{profile:'mmz-linux',at},previous:at,
    peers:[{profile:'emad-mmz',last:null,never:true},{profile:'saeid-mmz',last:null,never:true}]};
  assert.equal(chooseNativeRecovery(c),true);
  assert.equal(chooseNativeRecovery({...c,marker:{profile:'emad-mmz',at}}),false);
  assert.equal(chooseNativeRecovery({...c,previous:null}),false);
  assert.equal(chooseNativeRecovery({...c,marker:{profile:'mmz-linux',at:now-899999},previous:now-899999}),false);
  assert.equal(chooseNativeRecovery({...c,peers:[{profile:'emad-mmz',last:null}]}),false);
  assert.equal(chooseNativeRecovery({...c,ownLast:now-1000,ownNever:false}),false);
});

test('degraded local HTTP 503 supplies bounded failed Poll evidence, other statuses do not',async()=>{
  let status=503;
  const server=http.createServer((req,res)=>{
    res.writeHead(status,{'Content-Type':'application/json'});
    res.end(JSON.stringify({component:'control-plane',status:'degraded',
      details:{last_success:null,consecutive_failures:2,last_attempt:new Date().toISOString()}}));
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  try{
    const port=server.address().port;
    assert.deepEqual(await nativePollObservation(port),{last:null,never:true});
    status=401;
    assert.equal(await nativePollObservation(port),null);
  }finally{await new Promise(resolve=>server.close(resolve));}
});

test('a proven new outage after restart does not inherit failed-recovery cooldown',()=>{
  const previous=now-300000;
  const b={...baseline(),profile:'mmz-linux',startedAt:now-290000,ownLast:now-190000,previous,marker:{profile:'mmz-linux',at:previous}};
  for(const peers of [b.peers,[fresh('emad-mmz'),stale('saeid-mmz')],[fresh('emad-mmz'),fresh('saeid-mmz')]])
    assert.equal(chooseNativeRecovery({...b,peers}),true);
  for(const variant of [{ownLast:previous-1},{ownLast:null,ownNever:true},{ownLast:now-179999},{profile:'other-owner'},{peers:[{profile:'emad-mmz',last:null}]}])
    assert.equal(chooseNativeRecovery({...b,...variant}),false);
});

test('native recovery full check: WAN proof, fresh Poll recheck, shared lock and same-owner retry', {skip:process.platform!=='linux'},async(t)=>{
  const home=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-recovery-test-'));
  const originalHome=process.env.HOME;
  const injectedEnv={
    GITHUB_TOKEN:'synthetic-github-token',
    AWS_SECRET_ACCESS_KEY:'synthetic-cloud-secret',
    SSH_AUTH_SOCK:'/run/user/1000/ssh-agent',
    NODE_OPTIONS:'--require=/tmp/synthetic-inject.cjs',
    LD_PRELOAD:'/tmp/synthetic-inject.so',
    OPENAI_API_KEY:'synthetic-openai-key',
    CONTROL_PLANE_API_KEY:'synthetic-control-key',
    HTTPS_PROXY:'http://explicit-proxy.example:8080',
    HTTP_PROXY:'http://ambient-proxy.example:8080'
  };
  const originalEnv=Object.fromEntries(Object.keys(injectedEnv).map(name=>[name,process.env[name]]));
  const profiles=['owner-a','owner-b','owner-c'];
  const servers=[];
  const health=new Map(profiles.map(id=>[id,'cold']));
  const ports=new Map();
  const configDir=path.join(home,'.config','tunnel-client');
  const stateDir=path.join(home,'.local','state','chatgpt-remote-commander','native-tunnel-watchdog');
  const stateFile=path.join(stateDir,'state.json');
  const guard=path.join(stateDir,'guard.lock');
  const state=()=>JSON.parse(fs.readFileSync(stateFile,'utf8'));
  const staleState=()=>{
    const old=Date.now()-960000;
    fs.writeFileSync(stateFile,JSON.stringify({schema:1,marker:{profile:'owner-a',at:old},restarts:{'owner-a':old}}),{mode:0o600});
  };
  let mode='deny',calls=0,release,entered,newIncidentStamp;
  try{
    process.env.HOME=home;
    Object.assign(process.env,injectedEnv);
    assert.equal(os.homedir(),home);
    fs.mkdirSync(configDir,{recursive:true,mode:0o700});
    for(const id of profiles){
      const server=http.createServer(async(req,res)=>{
        if(req.url!=='/health/control-plane'){res.writeHead(404);res.end();return;}
        const kind=health.get(id);
        if(kind==='fresh-now')await new Promise(resolve=>setTimeout(resolve,20));
        const healthy=kind==='fresh'||kind==='fresh-now';
        const stamp=kind==='new-incident'?newIncidentStamp:healthy?new Date(Date.now()-(kind==='fresh'?1000:0)).toISOString():kind==='stale'?new Date(Date.now()-420000).toISOString():'0001-01-01T00:00:00Z';
        const details={last_success:stamp,last_attempt:new Date(Date.now()-1000).toISOString(),
          consecutive_failures:healthy?0:kind==='weak'?1:3};
        res.writeHead(healthy?200:503,{'Content-Type':'application/json'});
        res.end(JSON.stringify({component:'control-plane',status:healthy?'ok':'degraded',details}));
      });
      servers.push(server);
      await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
      const port=server.address().port;
      ports.set(id,port);
      fs.writeFileSync(path.join(configDir,id+'.yaml'),
        'control_plane:\n  base_url: https://example.invalid\n  api_key: env:CONTROL_PLANE_API_KEY\n'+
        'mcp:\n  http_proxy: env:HTTPS_PROXY\n  # env:GITHUB_TOKEN is only a comment\n'+
        'health:\n  listen_addr: 127.0.0.1:'+port+'\n',{mode:0o600});
    }
    t.mock.method(childProcess,'execFile',(exe,args,options,callback)=>{
      calls++;
      // The TLS probe is mocked at the process boundary; no external request.
      assert.equal(exe,'/usr/bin/curl');
      assert.equal(args.at(-1),'https://example.invalid/v1/models');
      assert.ok(args.includes('--tlsv1.2'));
      assert.ok(!args.some(a=>/authorization|bearer|api.key/i.test(a)));
      assert.ok(options.env&&typeof options.env==='object');
      for(const name of ['GITHUB_TOKEN','AWS_SECRET_ACCESS_KEY','SSH_AUTH_SOCK',
        'NODE_OPTIONS','LD_PRELOAD','OPENAI_API_KEY','CONTROL_PLANE_API_KEY','HTTP_PROXY'])
        assert.equal(Object.hasOwn(options.env,name),false,name+' must not reach the network probe');
      assert.equal(options.env.HTTPS_PROXY,'http://explicit-proxy.example:8080');
      assert.equal(options.env.PATH,'/usr/bin:/bin:/usr/sbin:/sbin');
      if(mode==='hold'){
        release=()=>callback(null,'401 0','');
        entered();
      }else if(mode==='recover'){
        health.set('owner-a','fresh');
        callback(null,'401 0','');
      }else callback(null,mode==='deny'?'403 0':'401 0','');
    });
    syncBuiltinESMExports();
    const check=id=>nativeRecoveryCheck({profile:id,ownPort:ports.get(id),startedAt:Date.now()-600000});
    health.set('owner-b','weak');
    assert.equal(await check('owner-a'),false);
    assert.equal(calls,0,'incomplete peer proof must not reach WAN probe');
    assert.equal(fs.existsSync(guard),false);
    health.set('owner-b','cold');
    assert.equal(await check('owner-a'),false);
    assert.equal(calls,1);
    assert.equal(fs.readdirSync(stateDir).includes(path.basename(stateFile)),false,'unverified WAN cannot reserve restart');
    mode='recover';
    assert.equal(await check('owner-a'),false);
    assert.equal(calls,2);
    assert.equal(fs.readdirSync(stateDir).includes(path.basename(stateFile)),false,'fresh Poll cancels planned recycle');
    health.set('owner-a','cold');
    mode='hold';
    const enteredProbe=new Promise(resolve=>{entered=resolve;});
    const elected=check('owner-a');
    await Promise.race([enteredProbe,elected.then(()=>{throw Error('EXPECTED_WAN_PROBE_MISSING');})]);
    try{
      assert.equal(fs.existsSync(guard),true);
      assert.equal(await check('owner-b'),false);
      assert.equal(calls,3,'second owner cannot acquire shared guard');
    }finally{release();}
    assert.equal(await elected,true);
    assert.equal(fs.existsSync(guard),false);
    const first=state();
    assert.equal(first.marker.profile,'owner-a');
    assert.equal(first.restarts['owner-a'],first.marker.at);
    assert.equal(Object.keys(first.restarts).length,1);
    mode='allow';
    assert.equal(await check('owner-b'),false,'no cascade');
    assert.equal(await check('owner-a'),false,'cooldown enforced');
    assert.equal(calls,3);
    staleState();
    assert.equal(await check('owner-b'),false,'elapsed cooldown cannot transfer failed election');
    assert.equal(calls,3);
    assert.equal(await check('owner-a'),true,'same elected owner can retry after cooldown');
    assert.equal(state().marker.profile,'owner-a');
    assert.equal(calls,4);
    // Previous owner successfully polled after its election: stage may advance.
    staleState();
    health.set('owner-a','fresh');
    assert.equal(await check('owner-b'),true);
    assert.equal(state().marker.profile,'owner-b');
    assert.equal(calls,5);
    assert.equal(fs.existsSync(guard),false);
    // Two healthy peers finish their actual polls during the asynchronous read.
    // Their success timestamps are later than check entry, not future data.
    fs.unlinkSync(stateFile);
    health.set('owner-a','stale');
    health.set('owner-b','fresh-now');
    health.set('owner-c','fresh-now');
    // Keep own stale timestamp fixed across both own reads: use cold evidence
    // instead, which also matches the first-start outage scenario.
    health.set('owner-a','cold');
    assert.equal(await check('owner-a'),true,'fresh peer polls during sampling must not be rejected');
    assert.equal(state().marker.profile,'owner-a');
    assert.equal(calls,6);
    // Repeat outage within the cooldown, but a real successful Poll occurred
    // after the prior recovery. The full recovery check may re-elect owner-a.
    const prior=Date.now()-300000;
    newIncidentStamp=new Date(Date.now()-190000).toISOString();
    // Pin the fixture inode and write exactly through its file descriptor.
    const stateBytes=Buffer.from(JSON.stringify({schema:1,marker:{profile:'owner-a',at:prior},restarts:{'owner-a':prior}}));
    const stateHandle=fs.openSync(stateFile,fs.constants.O_RDWR|(fs.constants.O_NOFOLLOW??0));
    try{
      const held=fs.fstatSync(stateHandle);
      assert.equal(held.isFile(),true);
      assert.ok(held.size<=4096);
      fs.ftruncateSync(stateHandle,0);
      assert.equal(fs.writeSync(stateHandle,stateBytes,0,stateBytes.length,0),stateBytes.length);
      fs.fsyncSync(stateHandle);
    }finally{fs.closeSync(stateHandle);}
    health.set('owner-a','new-incident');
    health.set('owner-b','cold');
    health.set('owner-c','cold');
    assert.equal(await check('owner-b'),false,'new incident cannot transfer election');
    assert.equal(calls,6);
    assert.equal(await check('owner-a'),true,'post-restart successful Poll proves a separate outage');
    assert.equal(state().marker.profile,'owner-a');
    assert.equal(calls,7);
    // Verify permissions on the final state snapshot without reopening a
    // previously checked path before a later write.
    const finalStateStat=fs.lstatSync(stateFile);
    assert.equal(finalStateStat.isFile(),true);
    assert.equal(finalStateStat.mode&0o777,0o600);
  }finally{
    t.mock.restoreAll();
    syncBuiltinESMExports();
    if(originalHome===undefined)delete process.env.HOME;else process.env.HOME=originalHome;
    for(const [name,value] of Object.entries(originalEnv)){
      if(value===undefined)delete process.env[name];else process.env[name]=value;
    }
    for(const server of servers)await new Promise(resolve=>server.close(resolve));
    fs.rmSync(home,{recursive:true,force:true});
  }
});
