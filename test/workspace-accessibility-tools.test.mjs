import test from 'node:test';
import assert from 'node:assert/strict';
import {
 createWorkspaceAccessibilityTools,workspaceAccessibilityDefinitions
} from '../src/workspace-accessibility-tools.mjs';

const OWNER={processId:10369,handle:'4205340062'};
const make=()=>{
 const calls=[];
 let title='IEEE Xplore: Advanced Search — Mozilla Firefox';
 let focused=true;
 let activeLease=0;
 let now=1000;
 const gui=async(name,args)=>{
  calls.push({name,args});
  if(name==='gui_status')return {ok:true,available:true,screens:[{index:0},{index:1}]};
  if(name==='gui_session_begin')return {ok:true,lease:'lease-'+(++activeLease),mode:args.mode};
  if(name==='gui_list_windows')return {ok:true,windows:[{...OWNER,title,wmClass:'firefox_firefox',focused}]};
  if(name==='gui_session_end')return {ok:true};
  throw Error('COORDINATE_METHOD_FORBIDDEN_'+name);
 };
 const transport=async r=>{
  calls.push({name:'atspi',args:r});
  assert.equal(r.pid,10369);
  assert.equal(r.windowTitle,title);
  if(r.command==='snapshot')return {ok:true,nodesVisited:22,truncated:false,controls:[
   {path:[0,2],role:'entry',name:'Search query',editable:true,action:null},
   {path:[0,4],role:'button',name:'Search',editable:false,action:'click'}
  ]};
  if(r.command==='type')return {ok:true,effect:'DISPATCHED'};
  if(r.command==='invoke')return {ok:true,effect:'DISPATCHED'};
  throw Error('UNKNOWN_ATSPI_OP');
 };
 const sessions=new Map(),api=createWorkspaceAccessibilityTools({gui,transport,sessions,now:()=>now});
 return {api,calls,sessions,setFocused:x=>focused=x,setTitle:x=>title=x,advance:x=>now+=x};
};

test('AT-SPI semantic route offers only independent non-coordinate tools',()=>{
 const names=workspaceAccessibilityDefinitions.map(x=>x.name);
 assert.deepEqual(names,[
  'workspace_accessibility_open','workspace_accessibility_snapshot',
  'workspace_accessibility_type','workspace_accessibility_invoke','workspace_accessibility_end'
 ]);
 for(const item of workspaceAccessibilityDefinitions){
  assert.equal(item.inputSchema.additionalProperties,false);
  assert.equal(item.name.includes('click'),false);
  assert.equal(item.name.includes('mouse'),false);
 }
});

test('owner observes controls but cannot mutate with observe-only lease',async()=>{
 const m=make();
 const l=await m.api.execute('workspace_accessibility_open',{...OWNER,mode:'observe'});
 assert.equal(l.semanticOnly,true);
 const snap=await m.api.execute('workspace_accessibility_snapshot',{...OWNER,lease:l.lease});
 assert.equal(snap.controls.length,2);
 assert.equal(snap.valuesRead,false);
 await assert.rejects(m.api.execute('workspace_accessibility_type',{
  ...OWNER,lease:l.lease,elementId:snap.controls[0].elementId,text:'TEST'
 }),/WORKSPACE_ACCESSIBILITY_TAKEOVER_REQUIRED/);
 assert.equal((await m.api.execute('workspace_accessibility_end',{lease:l.lease})).ok,true);
 assert.equal(m.calls.filter(x=>x.name==='atspi').length,1);
});

test('one-shot authorized semantic text + click with exact PID/HWND, no pointer',async()=>{
 const m=make();
 const l=await m.api.execute('workspace_accessibility_open',{
  ...OWNER,mode:'takeover',explicitUserAuthorization:'Owner accepts AT-SPI on existing Firefox only'
 });
 const controls=(await m.api.execute('workspace_accessibility_snapshot',{...OWNER,lease:l.lease})).controls;
 const typed=await m.api.execute('workspace_accessibility_type',{...OWNER,lease:l.lease,
  elementId:controls[0].elementId,text:'RC011_QUERY_QA'});
 assert.equal(typed.ok,true);
 await assert.rejects(m.api.execute('workspace_accessibility_type',{...OWNER,lease:l.lease,
  elementId:controls[0].elementId,text:'DUPLICATE'}),/ELEMENT_STALE_OR_UNBOUND/);
 const fresh=(await m.api.execute('workspace_accessibility_snapshot',{...OWNER,lease:l.lease})).controls;
 const clicked=await m.api.execute('workspace_accessibility_invoke',{...OWNER,lease:l.lease,
  elementId:fresh[1].elementId});
 assert.equal(clicked.effect,'DISPATCHED');
 assert.equal(m.calls.some(c=>c.name.includes('mouse')||c.name.includes('gui_type_text')),false);
 await m.api.execute('workspace_accessibility_end',{lease:l.lease});
 assert.equal(m.sessions.size,0);
});

test('focused owner window required at action time',async()=>{
 const m=make();const l=await m.api.execute('workspace_accessibility_open',{...OWNER,mode:'takeover',
  explicitUserAuthorization:'Current owner permits P12 semantic controls'});
 const f=(await m.api.execute('workspace_accessibility_snapshot',{...OWNER,lease:l.lease})).controls[0];
 m.setFocused(false);
 await assert.rejects(m.api.execute('workspace_accessibility_type',{...OWNER,
  lease:l.lease,elementId:f.elementId,text:'NEVER'}),/FOCUS_NOT_CONFIRMED/);
 assert.equal(m.calls.filter(c=>c.name==='atspi'&&c.args.command==='type').length,0);
 await m.api.execute('workspace_accessibility_end',{lease:l.lease});
});

test('window title change refuses new actions',async()=>{
 const m=make();const l=await m.api.execute('workspace_accessibility_open',{...OWNER,mode:'takeover',
  explicitUserAuthorization:'Current owner permits P12 semantic controls'});
 const item=(await m.api.execute('workspace_accessibility_snapshot',{...OWNER,lease:l.lease})).controls[1];
 m.setTitle('Different page — Mozilla Firefox');
 await assert.rejects(m.api.execute('workspace_accessibility_invoke',{...OWNER,
  lease:l.lease,elementId:item.elementId}),/OWNER_BROWSER_CHANGED/);
 assert.equal(m.calls.filter(c=>c.name==='atspi'&&c.args.command==='invoke').length,0);
 await m.api.execute('workspace_accessibility_end',{lease:l.lease});
});

test('expired element and wrong PID refuse without native mutation',async()=>{
 const m=make();const l=await m.api.execute('workspace_accessibility_open',{...OWNER,mode:'takeover',
  explicitUserAuthorization:'Current owner permits P12 semantic controls'});
 const item=(await m.api.execute('workspace_accessibility_snapshot',{...OWNER,lease:l.lease})).controls[1];
 await assert.rejects(m.api.execute('workspace_accessibility_invoke',{...OWNER,
  processId:4321,lease:l.lease,elementId:item.elementId}),/LEASE_UNBOUND/);
 m.advance(20001);
 await assert.rejects(m.api.execute('workspace_accessibility_invoke',{...OWNER,
  lease:l.lease,elementId:item.elementId}),/ELEMENT_STALE_OR_UNBOUND/);
 assert.equal(m.calls.filter(c=>c.name==='atspi'&&c.args.command==='invoke').length,0);
 await m.api.execute('workspace_accessibility_end',{lease:l.lease});
});

test('authorization and capability assumptions enforced before lease',async()=>{
 const m=make();
 await assert.rejects(m.api.execute('workspace_accessibility_open',{...OWNER,mode:'takeover'}),
 /AUTHORIZATION_REQUIRED/);
 await assert.rejects(m.api.execute('workspace_accessibility_open',{
  processId:0,handle:'invalid',mode:'observe'}),/IDENTITY_INVALID/);
 assert.equal(m.calls.filter(c=>c.name==='gui_session_begin').length,0);
});

import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
test('native AT-SPI helper checks real UID, denies cross-user and missing process before GUI tree access',{skip:process.platform!=='linux'},()=>{
 const helper=fileURLToPath(new URL('../tools/owner-atspi-semantic.py',import.meta.url));
 const program=[
  "import ast,os,sys,types",
  "from unittest.mock import patch",
  "src=open(sys.argv[1],encoding='utf8').read()",
  "module=ast.parse(src)",
  "fn=next(n for n in module.body if isinstance(n,ast.FunctionDef) and n.name=='assert_owner_pid')",
  "scope={'os':os,'fail':lambda code: (_ for _ in ()).throw(ValueError(code))}",
  "exec(compile(ast.Module(body=[fn],type_ignores=[]),sys.argv[1],'exec'),scope)",
  "assert scope['assert_owner_pid'](os.getpid()) is None",
  "with patch.object(os,'fstat',return_value=types.SimpleNamespace(st_uid=os.geteuid()+1)):",
  "    try:scope['assert_owner_pid'](os.getpid())",
  "    except ValueError as e:assert str(e)=='OWNER_UID_MISMATCH'",
  "    else:raise AssertionError('CROSS_USER_NOT_REFUSED')",
  "try:scope['assert_owner_pid'](2147483647)",
  "except ValueError as e:assert str(e)=='OWNER_PID_UNAVAILABLE'",
  "else:raise AssertionError('MISSING_PROCESS_NOT_REFUSED')",
  "print('AT_SPI_OWNER_UID_VALIDATION_PASS')"
 ].join('\n');
 const result=spawnSync('/usr/bin/python3',['-c',program,helper],{encoding:'utf8',timeout:5000});
 assert.equal(result.status,0,result.stderr||result.stdout);
 assert.match(result.stdout,/AT_SPI_OWNER_UID_VALIDATION_PASS/);
});


test('existing Brave owner GUI is accepted semantically without CDP or credentials',async()=>{
 let observed=0;
 const gui=async(name,args)=>{
  if(name==='gui_status')return {ok:true,available:true};
  if(name==='gui_session_begin')return {ok:true,lease:'brave-owner-lease',mode:args.mode};
  if(name==='gui_list_windows')return {ok:true,windows:[{processId:7711,handle:'5599',wmClass:'brave-browser',title:'Project — Brave Browser',focused:true}]};
  if(name==='gui_session_end')return {ok:true};
  throw Error('UNEXPECTED_'+name);
 };
 const transport=async x=>{
  observed++;
  assert.equal(x.command,'snapshot');assert.equal(x.pid,7711);
  return {ok:true,controls:[{path:[0,1],role:'push button',name:'New chat',editable:false,action:'click'}],nodesVisited:5,truncated:false};
 };
 const ctl=createWorkspaceAccessibilityTools({gui,transport});
 const a=await ctl.execute('workspace_accessibility_open',{processId:7711,handle:'5599',mode:'observe'});
 const b=await ctl.execute('workspace_accessibility_snapshot',{processId:7711,handle:'5599',lease:a.lease});
 assert.equal(b.controls.length,1);assert.equal(observed,1);
 assert.equal(b.valuesRead,false);assert.equal(b.semanticOnly,true);
 await ctl.execute('workspace_accessibility_end',{lease:a.lease});
});
test('unrecognized same-session app cannot impersonate browser semantic route',async()=>{
 const gui=async(name,args)=>{
  if(name==='gui_status')return {ok:true,available:true};
  if(name==='gui_session_begin')return {ok:true,lease:'unrelated-lease',mode:args.mode};
  if(name==='gui_list_windows')return {ok:true,windows:[{processId:7711,handle:'5599',wmClass:'random-app',title:'Project — Browser',focused:true}]};
  if(name==='gui_session_end')return {ok:true};
 };
 const ctl=createWorkspaceAccessibilityTools({gui,transport:async()=>{throw Error('MUST_NOT_REACH_TRANSPORT')}});
 await assert.rejects(ctl.execute('workspace_accessibility_open',{processId:7711,handle:'5599',mode:'observe'}),/OWNER_BROWSER_UNVERIFIED/);
});

function controlledLease(){
 const sessions=new Map(),calls=[];
 let now=1000, failSnapshot=false, expireOnList=false, pauseAction=null;
 const gui=async(name,args)=>{
  if(name==='gui_status')return {ok:true,available:true};
  if(name==='gui_session_begin')return {ok:true,lease:'controlled-lease',mode:args.mode};
  if(name==='gui_list_windows'){
   if(expireOnList)now+=46000;
   return {ok:true,windows:[{...OWNER,title:'Synthetic owner window',wmClass:'firefox_firefox',focused:true}]};
  }
  if(name==='gui_session_end')return {ok:true};
  throw Error('unexpected GUI');
 };
 const transport=async r=>{
  calls.push(r.command);
  if(r.command==='snapshot'){
   if(failSnapshot)throw Error('synthetic refresh failure');
   return {ok:true,controls:[{path:[0,1],role:'entry',name:'Search query',editable:true},
    {path:[0,2],role:'button',name:'Search',action:'click'}]};
  }
  if(pauseAction)await pauseAction;
  return {ok:true,effect:'DISPATCHED'};
 };
 const api=createWorkspaceAccessibilityTools({gui,transport,sessions,now:()=>now});
 const open=()=>api.execute('workspace_accessibility_open',{...OWNER,mode:'takeover',explicitUserAuthorization:'Synthetic scoped test only'});
 const snap=lease=>api.execute('workspace_accessibility_snapshot',{...OWNER,lease});
 const invoke=(lease,elementId)=>api.execute('workspace_accessibility_invoke',{...OWNER,lease,elementId});
 return {api,calls,open,snap,invoke,failRefresh:()=>failSnapshot=true,expireDuringList:()=>expireOnList=true,
  reverseClock:()=>now=999,hold:promise=>pauseAction=promise};
}

test('failed AT-SPI refresh invalidates all prior action tokens',async()=>{
 const m=controlledLease(),{lease}=await m.open();
 const s=await m.snap(lease);m.failRefresh();
 await assert.rejects(m.snap(lease),/synthetic refresh failure/);
 await assert.rejects(m.invoke(lease,s.controls[1].elementId),/ELEMENT_STALE_OR_UNBOUND/);
 assert.equal(m.calls.filter(x=>x==='invoke').length,0);
});
test('AT-SPI lease expiry during awaited GUI verification prevents dispatch',async()=>{
 const m=controlledLease(),{lease}=await m.open();
 const s=await m.snap(lease);m.expireDuringList();
 await assert.rejects(m.invoke(lease,s.controls[1].elementId),/LEASE_UNBOUND/);
 assert.equal(m.calls.filter(x=>x==='invoke').length,0);
});
test('AT-SPI lease cannot survive clock rollback',async()=>{
 const m=controlledLease(),{lease}=await m.open();
 const s=await m.snap(lease);m.reverseClock();
 await assert.rejects(m.invoke(lease,s.controls[1].elementId),/LEASE_UNBOUND/);
 assert.equal(m.calls.filter(x=>x==='invoke').length,0);
});
test('AT-SPI effect consumes snapshot and serializes overlapping calls',async()=>{
 const m=controlledLease(),{lease}=await m.open();
 const s=await m.snap(lease);
 let release;const wait=new Promise(resolve=>release=resolve);m.hold(wait);
 const first=m.invoke(lease,s.controls[1].elementId);
 try{
  await assert.rejects(m.snap(lease),/LEASE_BUSY/);
 }finally{release();await first;}
 await assert.rejects(m.invoke(lease,s.controls[0].elementId),/ELEMENT_STALE_OR_UNBOUND/);
 assert.equal(m.calls.filter(x=>x==='invoke').length,1);
});

function crossLeaseFixture(){
 const sessions=new Map(),calls=[];let clock=1000,serial=0,pause=null,release=null,entered=null,endOk=true;
 const gui=async(name,args)=>{
  calls.push(name);
  if(name==='gui_status')return {ok:true,available:true};
  if(name==='gui_session_begin')return {ok:true,lease:'cross-lease-'+(++serial),mode:args.mode};
  if(name==='gui_list_windows')return {ok:true,windows:[{...OWNER,title:'Synthetic owner window',wmClass:'firefox',focused:true}]};
  if(name==='gui_session_end')return {ok:endOk};
  throw Error('unexpected GUI');
 };
 const transport=async request=>{
  calls.push(request.command);
  if(request.command==='snapshot')return {ok:true,controls:[{path:[0,1],role:'button',name:'Search',action:'click'}]};
  if(request.command==='invoke'){
   entered();await pause;return {ok:true,effect:'DISPATCHED'};
  }
  throw Error('unexpected transport');
 };
 const adapter=()=>createWorkspaceAccessibilityTools({gui,transport,sessions,now:()=>clock});
 const open=api=>api.execute('workspace_accessibility_open',{...OWNER,mode:'takeover',explicitUserAuthorization:'Synthetic scoped test only'});
 const snap=(api,lease)=>api.execute('workspace_accessibility_snapshot',{...OWNER,lease});
 const hold=()=>{pause=new Promise(r=>release=r);return new Promise(r=>entered=r);};
 return {adapter,open,snap,calls,hold,release:()=>release(),expire:()=>clock+=46000,setEndOk:x=>endOk=x};
}
test('AT-SPI end and replacement lease refuse while shared-target effect is in flight',async()=>{
 const m=crossLeaseFixture(),a=m.adapter(),b=m.adapter();
 const {lease}=await m.open(a),{controls}=await m.snap(a,lease);
 const entered=m.hold();
 const effect=a.execute('workspace_accessibility_invoke',{...OWNER,lease,elementId:controls[0].elementId});
 await entered;
 try{
  await assert.rejects(b.execute('workspace_accessibility_end',{lease}),/LEASE_BUSY/);
  await assert.rejects(m.open(b),/LEASE_BUSY/);
  assert.equal(m.calls.filter(x=>x==='gui_session_begin').length,1);
  assert.equal(m.calls.filter(x=>x==='gui_session_end').length,0);
 }finally{m.release();await assert.rejects(effect,/LEASE_CLOSING/);}
 await assert.rejects(m.snap(b,lease),/LEASE_CLOSING/);
 await assert.rejects(m.open(b),/LEASE_CLOSING/);
 assert.equal((await b.execute('workspace_accessibility_end',{lease})).ok,true);
 const next=await m.open(b);
 assert.notEqual(next.lease,lease);
});
test('AT-SPI expired in-flight lease still fences replacement across request adapters',async()=>{
 const m=crossLeaseFixture(),a=m.adapter(),b=m.adapter();
 const {lease}=await m.open(a),{controls}=await m.snap(a,lease);
 const entered=m.hold();
 const effect=a.execute('workspace_accessibility_invoke',{...OWNER,lease,elementId:controls[0].elementId});
 await entered;
 try{
  m.expire();
  await assert.rejects(m.open(b),/LEASE_BUSY/);
  await assert.rejects(b.execute('workspace_accessibility_end',{lease}),/LEASE_BUSY/);
  assert.equal(m.calls.filter(x=>x==='gui_session_begin').length,1);
  assert.equal(m.calls.filter(x=>x==='gui_session_end').length,0);
 }finally{m.release();await assert.rejects(effect,/LEASE_CLOSING/);}
 await assert.rejects(m.open(b),/LEASE_CLOSING/);
 assert.equal((await b.execute('workspace_accessibility_end',{lease})).ok,true);
 const next=await m.open(b);
 assert.notEqual(next.lease,lease);
});

test('AT-SPI unconfirmed native end keeps closing state and requires explicit cleanup',async()=>{
 const m=crossLeaseFixture(),a=m.adapter(),b=m.adapter();
 const {lease}=await m.open(a);await m.snap(a,lease);
 m.setEndOk(false);
 await assert.rejects(a.execute('workspace_accessibility_end',{lease}),/LEASE_END_UNCONFIRMED/);
 await assert.rejects(m.snap(b,lease),/LEASE_CLOSING/);
 await assert.rejects(m.open(b),/LEASE_CLOSING/);
 assert.equal(m.calls.filter(x=>x==='gui_session_begin').length,1);
 m.setEndOk(true);
 assert.equal((await b.execute('workspace_accessibility_end',{lease})).ok,true);
 assert.notEqual((await m.open(b)).lease,lease);
});

test('failed AT-SPI admission retains a known lease until confirmed native cleanup',async()=>{
 for(const badEnd of ['negative','throw']){
  const sessions=new Map(),calls=[];let serial=0,validWindow=false,cleanupOk=false;
  const gui=async(name,args)=>{
   calls.push(name);
   if(name==='gui_status')return {ok:true,available:true};
   if(name==='gui_session_begin')return {ok:true,lease:'failed-admission-'+(++serial),mode:args.mode};
   if(name==='gui_list_windows')return {ok:true,windows:validWindow?[{...OWNER,title:'Synthetic owner window',wmClass:'firefox',focused:true}]:[]};
   if(name==='gui_session_end'){
    if(!cleanupOk&&badEnd==='throw')throw Error('synthetic end transport lost');
    return {ok:cleanupOk};
   }
   throw Error('unexpected GUI');
  };
  const make=()=>createWorkspaceAccessibilityTools({gui,sessions,now:()=>1000,
   transport:async()=>{throw Error('UNEXPECTED_NATIVE_EFFECT')}});
  const open=api=>api.execute('workspace_accessibility_open',{...OWNER,mode:'observe'});
  await assert.rejects(open(make()),/LEASE_END_UNCONFIRMED/);
  validWindow=true;
  await assert.rejects(open(make()),/LEASE_END_UNCONFIRMED/);
  assert.equal(serial,1);
  cleanupOk=true;
  await assert.rejects(open(make()),/LEASE_CLEANUP_CONFIRMED_RETRY_OPEN/);
  assert.equal(serial,1);
  assert.equal((await open(make())).lease,'failed-admission-2');
  assert.equal(serial,2);
 }
});

test('negative native begin acknowledgement cannot admit an AT-SPI lease',async()=>{
 const sessions=new Map();let ends=0,lists=0;
 const ctl=createWorkspaceAccessibilityTools({sessions,now:()=>1000,
  gui:async(name,args)=>{
   if(name==='gui_status')return {ok:true,available:true};
   if(name==='gui_session_begin')return {ok:false,lease:'negative-begin',mode:args.mode};
   if(name==='gui_list_windows'){lists++;return {ok:true,windows:[{...OWNER,title:'Synthetic owner window',wmClass:'firefox',focused:true}]};}
   if(name==='gui_session_end'){ends++;return {ok:true};}
  },transport:async()=>{throw Error('UNEXPECTED_NATIVE_EFFECT')}});
 await assert.rejects(ctl.execute('workspace_accessibility_open',{...OWNER,mode:'observe'}),/LEASE_NOT_GRANTED/);
 assert.equal(ends,1);assert.equal(lists,0);assert.equal(sessions.size,0);
});

// RC_MMZ_ATSPI_BROWSER_NAME_FENCE: semantic transport must not admit
// foreign apps solely because their class includes a browser brand substring.
test('AT-SPI browser identity requires an exact recognized name, not substring bait',async()=>{
 const denied=['not-firefox-helper','my-chromium-wrapper','opera-helper',
  'firefox-malicious','super-brave-browser','Microsoft Edge Helper',
  'Chrome Remote Support','not-vivaldi','untrusted google-chrome'];
 const accepted=['firefox_firefox','brave-browser','google-chrome-stable',
  'chromium-browser','msedge','microsoft-edge','vivaldi','opera','Mozilla Firefox'];
 for(const [allowed,names] of [[false,denied],[true,accepted]]){
  for(const name of names){
   let beginCount=0,endCount=0;
   const gui=async(method,args)=>{
    if(method==='gui_status')return {ok:true,available:true};
    if(method==='gui_session_begin'){beginCount++;return {ok:true,lease:'browser-fence-lease',mode:args.mode};}
    if(method==='gui_list_windows')return {ok:true,windows:[{...OWNER,
     wmClass:name,title:'Synthetic owner window',focused:true}]};
    if(method==='gui_session_end'){endCount++;return {ok:true};}
    throw Error('UNEXPECTED_'+method);
   };
   const ctl=createWorkspaceAccessibilityTools({gui,
    transport:async()=>{throw Error('UNEXPECTED_NATIVE_ACTION')}});
   const input={...OWNER,mode:'observe'};
   if(allowed){
    const l=await ctl.execute('workspace_accessibility_open',input);
    assert.equal(l.ok,true,name);
    assert.equal((await ctl.execute('workspace_accessibility_end',{lease:l.lease})).ok,true);
   }else{
    await assert.rejects(ctl.execute('workspace_accessibility_open',input),
     /OWNER_BROWSER_UNVERIFIED/,name);
   }
   assert.equal(beginCount,1,name);assert.equal(endCount,1,name);
  }
 }
});

// RC_MMZ_ATSPI_EXPIRED_NATIVE_LEASE_RETAIN: local TTL is not evidence that
// the underlying native lease was successfully ended. Retain cleanup-only state.
test('expired AT-SPI lease retains native end obligation across shared request adapters',async()=>{
 for(const failure of ['negative','throw']){
  const sessions=new Map(),calls=[];let now=1000,serial=0,endAllowed=false;
  const gui=async(method,args)=>{
   calls.push(method);
   if(method==='gui_status')return {ok:true,available:true};
   if(method==='gui_session_begin')return {ok:true,mode:args.mode,lease:'expiring-'+(++serial)};
   if(method==='gui_list_windows')return {ok:true,windows:[
    {...OWNER,wmClass:'firefox_firefox',title:'Synthetic owner window',focused:true}]};
   if(method==='gui_session_end'){
    if(!endAllowed&&failure==='throw')throw Error('synthetic native end transport lost');
    return {ok:endAllowed};
   }
   throw Error('UNEXPECTED_'+method);
  };
  const make=()=>createWorkspaceAccessibilityTools({
   gui,sessions,now:()=>now,transport:async()=>{throw Error('UNEXPECTED_NATIVE_EFFECT')}
  });
  const open=()=>make().execute('workspace_accessibility_open',{...OWNER,mode:'observe'});
  const first=(await open()).lease;
  now+=46000; // local TTL 45 s, native grant requested for 50 s
  await assert.rejects(open(),/LEASE_CLOSING/);
  assert.equal(serial,1,'must not allocate a second native lease');
  assert.equal(sessions.has(first),true,'retain native lease until confirmed end');
  await assert.rejects(make().execute('workspace_accessibility_snapshot',
   {...OWNER,lease:first}),/LEASE_UNBOUND/);
  assert.equal(calls.filter(x=>x==='gui_session_end').length,0);
  await assert.rejects(make().execute('workspace_accessibility_end',{lease:first}),
   /LEASE_END_UNCONFIRMED|synthetic native end transport lost/);
  assert.equal(sessions.has(first),true);
  await assert.rejects(open(),/LEASE_CLOSING/);
  assert.equal(serial,1);
  endAllowed=true;
  assert.equal((await make().execute('workspace_accessibility_end',{lease:first})).ok,true);
  assert.equal(sessions.has(first),false);
  assert.equal((await open()).lease,'expiring-2');
  assert.equal(serial,2);
 }
});
test('clock rollback revokes expired AT-SPI token without dropping cleanup proof',async()=>{
 const sessions=new Map();let now=1000,serial=0,ended=0;
 const gui=async(method,args)=>{
  if(method==='gui_status')return {ok:true,available:true};
  if(method==='gui_session_begin')return {ok:true,lease:'clock-'+(++serial),mode:args.mode};
  if(method==='gui_list_windows')return {ok:true,windows:[
   {...OWNER,wmClass:'firefox',title:'Synthetic owner window',focused:true}]};
  if(method==='gui_session_end'){ended++;return {ok:true};}
  throw Error('UNEXPECTED_'+method);
 };
 const make=()=>createWorkspaceAccessibilityTools({
  gui,sessions,now:()=>now,transport:async()=>{throw Error('UNEXPECTED_NATIVE_EFFECT')}
 });
 const open=()=>make().execute('workspace_accessibility_open',{...OWNER,mode:'observe'});
 const first=(await open()).lease;
 now=999;
 await assert.rejects(open(),/LEASE_CLOSING/);
 assert.equal(serial,1);assert.equal(sessions.has(first),true);
 assert.equal((await make().execute('workspace_accessibility_end',{lease:first})).ok,true);
 assert.equal(ended,1);
 assert.equal((await open()).lease,'clock-2');
});

// RC_MMZ_ATSPI_LATE_ACK_FENCE: native ack after expiry is not a verified
// current-owner effect. Never return success or automatically replay it.
test('late AT-SPI effect acknowledgement after local lease expiry is not VERIFIED',async()=>{
 const sessions=new Map(),calls=[];let now=1000,release,entered;
 const gate=new Promise(r=>release=r),enteredPromise=new Promise(r=>entered=r);
 const gui=async(method,args)=>{
  calls.push(method);
  if(method==='gui_status')return {ok:true,available:true};
  if(method==='gui_session_begin')return {ok:true,lease:'late-ack-lease',mode:args.mode};
  if(method==='gui_list_windows')return {ok:true,windows:[
   {...OWNER,title:'Synthetic owner window',wmClass:'firefox',focused:true}]};
  if(method==='gui_session_end')return {ok:true};
  throw Error('UNEXPECTED_'+method);
 };
 let dispatches=0;
 const transport=async input=>{
  if(input.command==='snapshot')return {ok:true,controls:[
   {path:[0],name:'Search',role:'button',action:'click'}]};
  if(input.command!=='invoke')throw Error('UNEXPECTED_NATIVE_ACTION');
  dispatches++;entered();await gate;return {ok:true,effect:'DISPATCHED'};
 };
 const make=()=>createWorkspaceAccessibilityTools({gui,transport,sessions,now:()=>now});
 const first=await make().execute('workspace_accessibility_open',{
  ...OWNER,mode:'takeover',explicitUserAuthorization:'Synthetic owner-only permission'});
 const snap=await make().execute('workspace_accessibility_snapshot',{...OWNER,lease:first.lease});
 const call=make().execute('workspace_accessibility_invoke',{
  ...OWNER,lease:first.lease,elementId:snap.controls[0].elementId});
 await enteredPromise;now+=46000;release();
 await assert.rejects(call,/LEASE_UNBOUND|LEASE_CLOSING/);
 assert.equal(dispatches,1);
 await assert.rejects(make().execute('workspace_accessibility_open',{...OWNER,mode:'observe'}),/LEASE_CLOSING/);
 assert.equal(sessions.has(first.lease),true);
 assert.equal((await make().execute('workspace_accessibility_end',{lease:first.lease})).ok,true);
});

// RC_MMZ_ATSPI_NATIVE_ACK_FENCE: native status is authoritative even when
// the response also includes plausible stale window rows or control records.
test('negative native window-list acknowledgement refuses admission and revalidation',async()=>{
 for(const when of ['admission','revalidation']){
  const sessions=new Map();let enumerations=0,ends=0,effects=0;
  const gui=async(method,args)=>{
   if(method==='gui_status')return {ok:true,available:true};
   if(method==='gui_session_begin')return {ok:true,lease:'negative-enum-'+when,mode:args.mode};
   if(method==='gui_list_windows'){
    enumerations++;
    return {ok:when==='revalidation'&&enumerations===1,
     windows:[{...OWNER,wmClass:'firefox_firefox',title:'Synthetic owner window',focused:true}]};
   }
   if(method==='gui_session_end'){ends++;return {ok:true};}
   throw Error('UNEXPECTED_'+method);
  };
  const make=()=>createWorkspaceAccessibilityTools({gui,sessions,now:()=>1000,
   transport:async()=>{effects++;return {ok:true,controls:[]}}});
  const open=()=>make().execute('workspace_accessibility_open',{...OWNER,mode:'observe'});
  if(when==='admission'){
   await assert.rejects(open(),/OWNER_BROWSER_UNVERIFIED/);
  }else{
   const lease=(await open()).lease;
   await assert.rejects(make().execute('workspace_accessibility_snapshot',
    {...OWNER,lease}),/OWNER_BROWSER_CHANGED/);
   assert.equal((await make().execute('workspace_accessibility_end',{lease})).ok,true);
  }
  assert.equal(ends,1,when);
  assert.equal(effects,0,when);
  assert.equal(sessions.size,0,when);
 }
});
test('negative native snapshot acknowledgement cannot create semantic action tokens',async()=>{
 const sessions=new Map();let snapshots=0;
 const gui=async(method,args)=>{
  if(method==='gui_status')return {ok:true,available:true};
  if(method==='gui_session_begin')return {ok:true,lease:'negative-snapshot-ack',mode:args.mode};
  if(method==='gui_list_windows')return {ok:true,windows:[
   {...OWNER,wmClass:'firefox_firefox',title:'Synthetic owner window',focused:true}]};
  if(method==='gui_session_end')return {ok:true};
  throw Error('UNEXPECTED_'+method);
 };
 const make=()=>createWorkspaceAccessibilityTools({gui,sessions,now:()=>1000,
  transport:async request=>{
   assert.equal(request.command,'snapshot');
   snapshots++;
   return {ok:false,controls:[{path:[0],role:'button',name:'Search',action:'click'}]};
  }});
 const first=(await make().execute('workspace_accessibility_open',{...OWNER,mode:'observe'})).lease;
 await assert.rejects(make().execute('workspace_accessibility_snapshot',
  {...OWNER,lease:first}),/NATIVE_NOT_CONFIRMED/);
 assert.equal(snapshots,1);
 assert.equal(sessions.get(first).elements.size,0);
 assert.equal((await make().execute('workspace_accessibility_end',{lease:first})).ok,true);
});

// RC_MMZ_ATSPI_OPEN_MODE_AND_CLASS_FENCE: the direct transport adapter must
// reject invalid native modes or non-string grants even without MCP JSON schema.
test('owner native lease open rejects unrecognized modes and non-string consent before begin',async()=>{
 const sessions=new Map();let begins=0,ends=0;
 const gui=async(method,args)=>{
  if(method==='gui_status')return {ok:true,available:true};
  if(method==='gui_session_begin'){begins++;return {ok:true,lease:'mode-fence-'+begins,mode:args.mode};}
  if(method==='gui_list_windows')return {ok:true,windows:[
   {...OWNER,wmClass:'firefox_firefox',title:'Synthetic owner window',focused:true}]};
  if(method==='gui_session_end'){ends++;return {ok:true};}
  throw Error('UNEXPECTED_'+method);
 };
 const make=()=>createWorkspaceAccessibilityTools({gui,sessions});
 for(const mode of ['unrestricted','OBSERVE','',null]){
  await assert.rejects(make().execute('workspace_accessibility_open',{...OWNER,mode}),/MODE_INVALID/);
 }
 for(const bad of [Array(8).fill('a'),{length:20},'x'.repeat(129)]){
  await assert.rejects(make().execute('workspace_accessibility_open',{
   ...OWNER,mode:'takeover',explicitUserAuthorization:bad}),/AUTHORIZATION_REQUIRED/);
 }
 assert.equal(begins,0);
 const s=await make().execute('workspace_accessibility_open',{...OWNER,mode:'observe'});
 assert.equal(s.ok,true);
 assert.equal((await make().execute('workspace_accessibility_end',{lease:s.lease})).ok,true);
 assert.equal(begins,1);assert.equal(ends,1);assert.equal(sessions.size,0);
});
test('explicit nonbrowser WM class cannot be overridden by browser-looking appName',async()=>{
 for(const specimen of [
  {wmClass:'not-firefox-helper',appName:'firefox',allowed:false},
  {wmClass:'random-shell',appName:'chrome',allowed:false},
  {wmClass:'firefox_firefox',appName:'firefox',allowed:true},
  {wmClass:undefined,appName:'firefox',allowed:true}
 ]){
  const sessions=new Map();let begins=0,ends=0,effects=0;
  const gui=async(method,args)=>{
   if(method==='gui_status')return {ok:true,available:true};
   if(method==='gui_session_begin'){begins++;return {ok:true,lease:'class-fence-'+begins,mode:args.mode};}
   if(method==='gui_list_windows')return {ok:true,windows:[{
    ...OWNER,wmClass:specimen.wmClass,appName:specimen.appName,
    title:'Synthetic owner window',focused:true}]};
   if(method==='gui_session_end'){ends++;return {ok:true};}
   throw Error('UNEXPECTED_'+method);
  };
  const make=()=>createWorkspaceAccessibilityTools({gui,sessions,
   transport:async()=>{effects++;throw Error('MUST_NOT_DISPATCH')}});
  if(specimen.allowed){
   const s=await make().execute('workspace_accessibility_open',{...OWNER,mode:'observe'});
   assert.equal(s.ok,true);
   assert.equal((await make().execute('workspace_accessibility_end',{lease:s.lease})).ok,true);
  }else{
   await assert.rejects(make().execute('workspace_accessibility_open',{...OWNER,mode:'observe'}),/OWNER_BROWSER_UNVERIFIED/);
  }
  assert.equal(begins,1);assert.equal(ends,1);assert.equal(effects,0);assert.equal(sessions.size,0);
 }
});
