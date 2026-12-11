import test from 'node:test';
import assert from 'node:assert/strict';
import {resolveLinuxGuiBackend} from '../src/gui-linux-session-route.mjs';

const base={Desktop:'KDE',Type:'x11',Active:'yes',Remote:'no',Class:'user',
  Seat:'seat0',Display:':0',LockedHint:'no'};
function route(env,rows=[{id:'4',uid:1000,props:base}]){
  return resolveLinuxGuiBackend({env,uid:1000,run:(_file,args)=>{
    if(args[0]==='list-sessions')return rows.map(x=>x.id+' '+x.uid+' owner').join('\n');
    return Object.entries(rows.find(x=>x.id===args[1]).props).map(([k,v])=>k+'='+v).join('\n');
  }});
}
test('legacy KDE force flag cannot override actual local X11 seat',()=>{
  assert.deepEqual(route({RC_FORCE_KDE_PORTAL:'1'}),{backend:'kde-x11-readonly',sessionId:'4',display:':0'});
});
test('verified Wayland still selects Portal',()=>{
  assert.equal(route({XDG_SESSION_TYPE:'wayland'},[{id:'4',uid:1000,props:{...base,Type:'wayland',Display:''}}]).backend,'kde-wayland');
});
test('wrong session type, private display, explicit other session and Wayland socket on X11 refuse KDE route',()=>{
  for(const env of [{XDG_SESSION_TYPE:'wayland'},{DISPLAY:':1970'},{XDG_SESSION_ID:'8'},{WAYLAND_DISPLAY:'wayland-0'}])
    assert.equal(route({...env,RC_FORCE_KDE_PORTAL:'1'}).backend,'blocked');
});
test('locked, remote, greeter, inactive and ambiguous seats do not select a KDE input route',()=>{
  for(const props of [{LockedHint:'yes'},{Remote:'yes'},{Class:'greeter'},{Active:'no'},{Seat:''}])
    assert.equal(route({RC_FORCE_KDE_PORTAL:'1'},[{id:'4',uid:1000,props:{...base,...props}}]).backend,'blocked');
  assert.equal(route({RC_FORCE_KDE_PORTAL:'1'},[{id:'4',uid:1000,props:base},{id:'5',uid:1000,props:base}]).backend,'blocked');
});
test('another UID and unavailable logind cannot prove KDE; ordinary GNOME route remains compatible',()=>{
  assert.equal(route({RC_FORCE_KDE_PORTAL:'1'},[{id:'4',uid:1001,props:base}]).backend,'blocked');
  assert.equal(resolveLinuxGuiBackend({env:{RC_FORCE_KDE_PORTAL:'1'},uid:1000,run:()=>{throw Error()}}).backend,'blocked');
  assert.equal(route({XDG_CURRENT_DESKTOP:'GNOME'},[{id:'4',uid:1000,props:{...base,Desktop:'GNOME',Type:'wayland'}}]).backend,'gnome');
});

test('GUI route rebinds after boot only for unleased status and cannot reuse a stale desktop binding',async()=>{
  const {createLinuxGuiRouteClient}=await import('../src/gui-linux-session-route.mjs');
  const calls=[]; let current={backend:'blocked'};
  const x={backend:'kde-x11-readonly',sessionId:'4',display:':0'};
  const y={backend:'kde-wayland',sessionId:'5',display:''};
  const client=createLinuxGuiRouteClient({resolve:()=>current,createClient:route=>({
    invoke:async request=>{calls.push([route.backend,request.action]);return {ok:true,available:true,backend:route.backend};},
    close:()=>calls.push([route.backend,'close'])
  })});
  assert.equal((await client.invoke({action:'status'},{allowRebind:true})).available,false);
  current=x;
  assert.equal((await client.invoke({action:'status'},{allowRebind:true})).backend,x.backend);
  assert.equal((await client.invoke({action:'screenshot'})).backend,x.backend);
  current=y;
  await assert.rejects(client.invoke({action:'screenshot'}),/GUI_NATIVE_SESSION_REBIND_REQUIRED/);
  current=x;
  await assert.rejects(client.invoke({action:'screenshot'}),/GUI_NATIVE_SESSION_REBIND_REQUIRED/);
  current=y;
  assert.equal((await client.invoke({action:'status'},{allowRebind:true})).backend,y.backend);
  assert.equal((await client.invoke({action:'screenshot'})).backend,y.backend);
  assert.deepEqual(calls,[[x.backend,'status'],[x.backend,'screenshot'],[x.backend,'close'],[y.backend,'status'],[y.backend,'screenshot']]);
});

test('native route changes during a read invalidate that result and block the old lease',async()=>{
  const {createLinuxGuiRouteClient}=await import('../src/gui-linux-session-route.mjs');
  const x={backend:'kde-x11-readonly',sessionId:'4',display:':0'};
  let current=x; let closed=0;
  const client=createLinuxGuiRouteClient({resolve:()=>current,createClient:()=>({invoke:async r=>{
    if(r.action==='screenshot')current={backend:'blocked'};
    return {ok:true,available:true};
  },close:()=>closed++})});
  await client.invoke({action:'status'},{allowRebind:true});
  await assert.rejects(client.invoke({action:'screenshot'}),/GUI_NATIVE_SESSION_REBIND_REQUIRED/);
  current=x;
  await assert.rejects(client.invoke({action:'screenshot'}),/GUI_NATIVE_SESSION_REBIND_REQUIRED/);
  assert.equal(closed,1);
});

test('controller admits a new verified desktop after boot, refuses stale leases and rebinds after release',async()=>{
  const {createLinuxGuiRouteClient}=await import('../src/gui-linux-session-route.mjs');
  const {createGuiController}=await import('../src/gui-tools-windows.mjs');
  let seat={backend:'blocked'};
  const x={backend:'kde-x11-readonly',sessionId:'4',display:':0'};
  const y={backend:'kde-wayland',sessionId:'5',display:''};
  const calls=[];
  const routeClient=createLinuxGuiRouteClient({resolve:()=>seat,createClient:route=>({
    invoke:async request=>{
      calls.push({route:route.backend,action:request.action,portal:request.kdePortalRuntime===true});
      if(request.action==='status')return {ok:true,available:true,backend:route.backend};
      if(request.action==='listWindows')return {ok:true,windows:[]};
      throw Error('unexpected helper action');
    },close:()=>{}
  })});
  const c=createGuiController({platform:'linux',linuxRouteClient:routeClient,isStopped:async()=>false,
    incidentStore:{pending:async()=>null},takeoverProvider:null});
  const ctx={config:{powerMode:{enabled:true,guiControl:{enabled:true,allowScreenshot:true,
    allowWindowEnumeration:true,kdePortalRuntime:true}}}};
  const run=(n,p={})=>c.execute(ctx,n,p);
  assert.equal((await run('gui_status')).available,false);
  seat=x;
  const first=await run('gui_session_begin',{mode:'observe'});
  assert.equal((await run('gui_list_windows',{lease:first.lease})).ok,true);
  seat=y;
  assert.equal((await run('gui_status')).available,false);
  await assert.rejects(run('gui_list_windows',{lease:first.lease}),/GUI_NATIVE_SESSION_REBIND_REQUIRED/);
  seat=x;
  await assert.rejects(run('gui_list_windows',{lease:first.lease}),/GUI_NATIVE_SESSION_REBIND_REQUIRED/);
  await run('gui_session_end',{lease:first.lease});
  seat=y;
  const second=await run('gui_session_begin',{mode:'observe'});
  assert.notEqual(first.lease,second.lease);
  await run('gui_list_windows',{lease:second.lease});
  await run('gui_session_end',{lease:second.lease});
  assert.deepEqual(calls.map(c=>[c.route,c.action,c.portal]),[
    [x.backend,'status',false],[x.backend,'listWindows',false],
    [y.backend,'status',true],[y.backend,'listWindows',true]
  ]);
});
