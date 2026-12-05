import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createLinuxNativeOwnerSessionProvider} from '../src/native-owner-session-provider-linux.mjs';
import {createNativeOwnerAdministrationAuthorizer,compactNativeOwnerGrantPrompt} from '../src/native-owner-administration-authorizer.mjs';
import {createLinuxV101OwnerSecurityStack} from '../src/v101-linux-owner-security-bootstrap.mjs';

const LOGINCTL='/usr/bin/loginctl';
const ZENITY='/usr/bin/zenity';
const HASH='a'.repeat(64);
const BINDING='b'.repeat(64);
const route=()=>({
  hostId:'host-1',profileId:'profile-1',principalId:'owner-1',
  conversationId:'chat-1',operationId:'step-1',
  target:{kind:'workflow-root',id:'root-1'}
});
const env=()=>({
  PATH:'/usr/bin:/bin',HOME:'/home/owner',USER:'owner',LOGNAME:'owner',
  XDG_SESSION_ID:'4',XDG_SESSION_TYPE:'x11',XDG_CURRENT_DESKTOP:'KDE',
  DISPLAY:':0',DBUS_SESSION_BUS_ADDRESS:'unix:path=/run/user/1000/bus',
  XDG_RUNTIME_DIR:'/run/user/1000'
});
function logind(overrides={}){
  const values={
    Id:'4',User:'1000',Seat:'seat0',Active:'yes',Remote:'no',
    Type:'x11',Class:'user',Display:':0',Leader:'3519',State:'active',
    ...overrides
  };
  return Object.entries(values).map(([k,v])=>k+'='+v).join('\n')+'\n';
}
function providerOptions({
  execFileImpl=(file,args,options,callback)=>callback(null,logind(), ''),
  envValue=env(),uid=()=>1000,readFileImpl=()=>'/user.slice/user-1000.slice/user@1000.service/app.slice/commander.service',
  readlinkImpl=()=> 'user:[4026531837]',verifyExecutable=()=>{}
}={}){
  return {
    platform:'linux',execFileImpl,env:envValue,getuid:uid,readFileImpl,
    readlinkImpl,verifyExecutable,commandTimeoutMs:1000,dialogTimeoutMs:10000
  };
}
function ownerContext(overrides={}){
  return Object.freeze({
    source:'native-owner-attested',hostId:'host-1',profileId:'profile-1',
    principalId:'owner-1',conversationId:'chat-1',bindingId:BINDING,
    ownerSidHash:HASH,expiresAtMs:Date.now()+60_000,...overrides
  });
}
function workerContext(overrides={}){
  return Object.freeze({
    hostId:'host-1',profileId:'profile-1',principalId:'owner-1',
    conversationId:'chat-1',bindingId:BINDING,workerId:'cw_'+'c'.repeat(64),
    keyId:'d'.repeat(64),ownerSidHash:HASH,deviceProvider:'native-key-store',
    deviceIdHash:'e'.repeat(64),tunnelProvider:'openai-secure-mcp-tunnel',
    tunnelIdHash:'f'.repeat(64),capabilityPolicyDigest:'1'.repeat(64),
    ...overrides
  });
}
function adminRequest(context=workerContext(),overrides={}){
  return {
    kind:'worker-enrollment-grant',action:'ACTIVE',status:'ACTIVE',actor:'owner-1',
    workerContext:context,reason:'owner approved this worker',
    expiresAtMs:Date.now()+30_000,...overrides
  };
}

test('Linux provider hashes the current OS UID and resolves an active local logind seat',async()=>{
  const calls=[];
  const provider=createLinuxNativeOwnerSessionProvider(providerOptions({
    execFileImpl:(file,args,options,callback)=>{
      calls.push({file,args,options});
      callback(null,logind(),'');
    },
    verifyExecutable:file=>assert.ok([LOGINCTL,ZENITY].includes(file))
  }));
  const expected=createHash('sha256')
    .update('commander.os-owner.sid.v1\0linux\0uid=1000\0userns=user:[4026531837]')
    .digest('hex');
  assert.equal(await provider.resolveOwnerSidHash(),expected);
  const snapshot=await provider.getOwnerSessionSnapshot();
  assert.deepEqual(snapshot,{
    source:'native-linux-owner-session',ownerSidHash:expected,
    osSessionId:'linux-logind-4',seatId:'seat0',displayId:':0',
    sessionType:'x11',leaderPid:3519
  });
  assert.equal(calls.length,1);
  assert.equal(calls[0].file,LOGINCTL);
  assert.ok(calls[0].args.includes('show-session'));
  assert.equal(calls[0].options.timeout,1000);
});

test('Linux systemd owner service without XDG_SESSION_ID resolves only an active local logind auto seat',async()=>{
  const calls=[];
  const environment=env();delete environment.XDG_SESSION_ID;
  const provider=createLinuxNativeOwnerSessionProvider(providerOptions({
    envValue:environment,
    execFileImpl:(file,args,opts,callback)=>{
      calls.push({file,args});callback(null,logind(),'');
    }
  }));
  const snapshot=await provider.getOwnerSessionSnapshot();
  assert.equal(snapshot.osSessionId,'linux-logind-4');
  assert.equal(snapshot.seatId,'seat0');
  assert.equal(calls.length,1);
  assert.deepEqual(calls[0].args.slice(0,3),['show-session','auto','--no-pager']);
  assert.match(snapshot.ownerSidHash,/^[0-9a-f]{64}$/);
});

test('Wayland native owner binding fails closed without a protected independent approval channel',async t=>{
  for(const [name,mutate] of [
    ['direct native owner seat',e=>{
      e.XDG_SESSION_ID='4';e.XDG_SESSION_TYPE='wayland';e.WAYLAND_DISPLAY='wayland-0';
    }],
    ['same-UID nested compositor',e=>{
      e.XDG_SESSION_ID='4';e.XDG_SESSION_TYPE='wayland';e.WAYLAND_DISPLAY='wayland-7';
    }],
    ['systemd user manager fallback',e=>{
      delete e.XDG_SESSION_ID;delete e.XDG_SESSION_TYPE;delete e.WAYLAND_DISPLAY;
    }],
    ['systemd user manager explicit type',e=>{
      delete e.XDG_SESSION_ID;e.XDG_SESSION_TYPE='wayland';e.WAYLAND_DISPLAY='wayland-0';
    }]
  ]){
    await t.test(name,async()=>{
      const environment=env();mutate(environment);
      const calls=[];
      const provider=createLinuxNativeOwnerSessionProvider(providerOptions({
        envValue:environment,
        execFileImpl:(file,args,options,callback)=>{
          calls.push(file);
          if(file===LOGINCTL)return callback(null,logind({Type:'wayland',Display:''}),'');
          throw Error('no GUI approval or subprocess is allowed after Wayland logind');
        }
      }));
      await assert.rejects(provider.getOwnerSessionSnapshot(),
        error=>error?.code==='NATIVE_OWNER_WAYLAND_APPROVAL_CHANNEL_UNTRUSTED');
      const authorized=await provider.requestConsent({
        title:'No implicit consent',message:'A real protected channel is required',
        expectedOwnerSidHash:HASH,expectedOsSessionId:'linux-logind-4'
      });
      assert.equal(authorized,false);
      assert.deepEqual(calls,[LOGINCTL,LOGINCTL],'only trusted logind; no GUI confirmation');
    });
  }
});

test('Linux systemd logind auto fallback cannot select a foreign, remote or spoofed seat',async t=>{
  const invalid=[
    ['wrong-owner',{User:'1001'}],
    ['remote',{Remote:'yes'}],
    ['inactive',{Active:'no'}],
    ['greeter',{Class:'greeter'}],
    ['non-graphical',{Type:'tty'}],
    ['invalid-session-id',{Id:'evil'}],
    ['wrong-display',{Display:':7'}]
  ];
  for(const [label,overrides] of invalid){
    await t.test(label,async()=>{
      const environment=env();delete environment.XDG_SESSION_ID;
      const provider=createLinuxNativeOwnerSessionProvider(providerOptions({
        envValue:environment,
        execFileImpl:(file,args,options,callback)=>callback(null,logind(overrides),'')
      }));
      await assert.rejects(provider.getOwnerSessionSnapshot());
    });
  }
  for(const [label,mutate] of [
    ['missing-user-bus',e=>delete e.DBUS_SESSION_BUS_ADDRESS],
    ['foreign-user-bus',e=>e.DBUS_SESSION_BUS_ADDRESS='unix:path=/run/user/1001/bus'],
    ['wrong-runtime-directory',e=>e.XDG_RUNTIME_DIR='/run/user/1001'],    ['spoofed-session-id',e=>e.XDG_SESSION_ID='not-numeric']
  ]){
    await t.test(label,async()=>{
      const environment=env();delete environment.XDG_SESSION_ID;mutate(environment);
      let executed=0;
      const provider=createLinuxNativeOwnerSessionProvider(providerOptions({
        envValue:environment,
        execFileImpl:(file,args,options,callback)=>{executed++;callback(null,logind(),'');}
      }));
      await assert.rejects(provider.getOwnerSessionSnapshot());
      assert.equal(executed,0,'must deny before calling loginctl');
    });
  }
  await t.test('foreign cgroup user service cannot resolve another owner session',async()=>{
    const environment=env();delete environment.XDG_SESSION_ID;
    const provider=createLinuxNativeOwnerSessionProvider(providerOptions({
      envValue:environment,
      readFileImpl:()=>'/user.slice/user-1000.slice/session-4.scope'
    }));
    await assert.rejects(provider.getOwnerSessionSnapshot(),
      e=>e?.code==='NATIVE_OWNER_LOGIND_SESSION_REQUIRED');
  });
});

test('Linux provider rejects inactive, remote, foreign-user and mismatched-display sessions',async t=>{
  const cases=[
    ['inactive',{Active:'no'}],
    ['remote',{Remote:'yes'}],
    ['foreign user',{User:'1001'}],
    ['wrong display',{Display:':1'}],
    ['greeter session',{Class:'greeter'}],
    ['wrong session state',{State:'closing'}]
  ];
  for(const [name,overrides] of cases){
    await t.test(name,async()=>{
      const provider=createLinuxNativeOwnerSessionProvider(providerOptions({
        execFileImpl:(file,args,options,callback)=>callback(null,logind(overrides),'')
      }));
      await assert.rejects(provider.getOwnerSessionSnapshot());
    });
  }
});

test('Linux provider fails closed when the current process is outside its owner user slice or loginctl is untrusted',async()=>{
  const wrongCgroup=createLinuxNativeOwnerSessionProvider(providerOptions({
    readFileImpl:()=>'/system.slice/commander.service'
  }));
  await assert.rejects(wrongCgroup.getOwnerSessionSnapshot(),/NATIVE_OWNER_PROCESS_USER_SCOPE_MISMATCH/);
  const untrusted=createLinuxNativeOwnerSessionProvider(providerOptions({
    verifyExecutable:file=>{
      if(file===LOGINCTL)throw Object.assign(new Error('untrusted'),{code:'NATIVE_OWNER_EXECUTABLE_UNTRUSTED'});
    }
  }));
  await assert.rejects(untrusted.getOwnerSessionSnapshot(),
    error=>error?.code==='NATIVE_OWNER_EXECUTABLE_UNTRUSTED');
});

test('X11 owner binding and consent deny synthetic same-UID GUI approval without launching dialogs',async t=>{
  for(const [label,missingZenity] of [
    ['Zenity forged positive button',{missing:false}],
    ['KDialog forged typed challenge',{missing:true}]
  ]){
    await t.test(label,async()=>{
      const calls=[],checked=[];
      const provider=createLinuxNativeOwnerSessionProvider(providerOptions({
        verifyExecutable:file=>{
          checked.push(file);
          if(file===ZENITY&&missingZenity.missing)
            throw Object.assign(new Error('missing'),{code:'NATIVE_OWNER_EXECUTABLE_UNAVAILABLE'});
        },
        execFileImpl:(file,args,options,callback)=>{
          calls.push(file);
          if(file===LOGINCTL)return callback(null,logind(),'');
          // A malicious X11 client can synthesize this apparent approval.
          throw Error('untrusted GUI executable must not be started');
        }
      }));
      const snapshot=await provider.getOwnerSessionSnapshot();
      assert.equal(snapshot.sessionType,'x11');
      assert.equal(await provider.observedNativeSession(route()),snapshot.osSessionId,
        'read-only X11 session observation should remain available');
      assert.equal(await provider.requestConsent({
        title:'Untrusted X11 approval',message:'Untrusted dialog may be forged',
        expectedOwnerSidHash:snapshot.ownerSidHash,
        expectedOsSessionId:snapshot.osSessionId
      }),false);
      assert.equal(await provider.authorizeBinding({
        sessionHandle:'chat-1',tokenSha256:'9'.repeat(64),route:route(),
        osSessionId:snapshot.osSessionId,ownerSidHash:snapshot.ownerSidHash,
        bindingId:BINDING
      }),false);
      assert.equal(await provider.authorizeRevocation({
        sessionHandle:'chat-1',route:route(),
        osSessionId:snapshot.osSessionId,ownerSidHash:snapshot.ownerSidHash,
        bindingId:BINDING,adminProof:'authenticated-owner'
      }),false);
      assert.equal(calls.filter(f=>f!==LOGINCTL).length,0,
        'no GTK/KDE UI or untrusted executable may run to acquire owner consent');
      assert.ok(checked.every(f=>f===LOGINCTL));
    });
  }
});

test('X11 GUI denial and seat mutation never authorize owner binding',async t=>{
  await t.test('explicit deny',async()=>{
    const provider=createLinuxNativeOwnerSessionProvider(providerOptions({
      execFileImpl:(file,args,options,callback)=>{
        if(file===LOGINCTL)return callback(null,logind(),'');
        callback(Object.assign(new Error('denied'),{code:1}),'','');
      }
    }));
    const snapshot=await provider.getOwnerSessionSnapshot();
    assert.equal(await provider.authorizeBinding({
      sessionHandle:'chat-1',tokenSha256:'9'.repeat(64),route:route(),
      osSessionId:snapshot.osSessionId,ownerSidHash:snapshot.ownerSidHash,bindingId:BINDING
    }),false);
  });
  await t.test('seat leader changes before consent and no X11 dialog launches',async()=>{
    let loginCalls=0,dialogCalls=0;
    const provider=createLinuxNativeOwnerSessionProvider(providerOptions({
      execFileImpl:(file,args,options,callback)=>{
        if(file===LOGINCTL){
          loginCalls++;
          return callback(null,logind(loginCalls>=2?{Leader:'3520'}:{}),'');
        }
        dialogCalls++;
        callback(null,'','');
      }
    }));
    const snapshot=await provider.getOwnerSessionSnapshot();
    assert.equal(await provider.requestConsent({
      title:'Test owner approval',message:'Approve exact test action?',
      expectedOwnerSidHash:snapshot.ownerSidHash,
      expectedOsSessionId:snapshot.osSessionId
    }),false);
    assert.equal(dialogCalls,0);
    assert.equal(loginCalls,2);
  });
});

test('native administration authorizer binds grant approval to the live owner epoch and exact worker tuple',async t=>{
  let owner=ownerContext();
  let prompt=null;
  const provider={
    getOwnerSessionSnapshot:async()=>({
      ownerSidHash:owner.ownerSidHash,osSessionId:'linux-logind-4',
      seatId:'seat0',displayId:':0',sessionType:'x11',leaderPid:3519
    }),
    requestConsent:async request=>{prompt=request;return true;}
  };
  const bindings={resolveNativeOwnerContext:async()=>owner};
  const authorize=createNativeOwnerAdministrationAuthorizer({
    ownerSessionProvider:provider,nativeSessionBindings:bindings
  });
  const context=workerContext();
  assert.equal(await authorize(adminRequest(context)),true);
  assert.match(prompt.message,/Signed Worker: cw_c{12}/);
  assert.match(prompt.message,/Action: ACTIVE \/ worker-enrollment-grant/);
  assert.match(prompt.message,/does not grant OS administrator privileges/);
  await t.test('rejects a different owner epoch',async()=>{
    owner=ownerContext({bindingId:'2'.repeat(64)});
    assert.equal(await authorize(adminRequest(context)),false);
  });
  await t.test('rejects a grant that outlives the owner binding',async()=>{
    owner=ownerContext({expiresAtMs:Date.now()+1000});
    assert.equal(await authorize(adminRequest(context,{
      expiresAtMs:Date.now()+5000
    })),false);
  });
  await t.test('rejects actor/principal mismatch',async()=>{
    owner=ownerContext();
    assert.equal(await authorize(adminRequest(context,{actor:'other-owner'})),false);
  });
});

test('native approval display accepts only literal identity fields and a single-line reason',async t=>{
  const owner=ownerContext();
  let prompts=0,coercions=0;
  const authorize=createNativeOwnerAdministrationAuthorizer({
    ownerSessionProvider:{
      getOwnerSessionSnapshot:async()=>({
        ownerSidHash:owner.ownerSidHash,osSessionId:'linux-logind-4',
        seatId:'seat0',displayId:':0',sessionType:'x11',leaderPid:3519
      }),
      requestConsent:async()=>{prompts++;return true;}
    },
    nativeSessionBindings:{resolveNativeOwnerContext:async()=>owner}
  });
  const malicious=[
    ['line breaks',adminRequest(workerContext(),{reason:'valid reason\nAction: REVOKED'})],
    ['bidi override',adminRequest(workerContext(),{reason:'valid reason\u202e'} )],
    ['invisible control',adminRequest(workerContext(),{reason:'valid reason\u200b'})],
    ['non-string worker id',adminRequest(workerContext({workerId:{toString(){coercions++;return 'cw_'+'c'.repeat(64);}}}))],
    ['non-string key hash',adminRequest(workerContext({keyId:new String('d'.repeat(64))}))],
    ['kind getter',Object.defineProperty(adminRequest(),'kind',{enumerable:true,get(){coercions++;return 'worker-enrollment-grant';}})]
  ];
  for(const [name,request] of malicious)await t.test(name,async()=>{
    assert.equal(await authorize(request),false);
  });
  assert.equal(prompts,0);
  assert.equal(coercions,0);
  assert.equal(await authorize(adminRequest(workerContext(),{reason:'تأیید مالک برای این Worker'})),true);
  assert.equal(prompts,1);
});

test('owner administration rejects an approval returned after the requested grant or owner binding expires',async t=>{
  for(const [label,grantExpiry,ownerExpiry,after] of [
    ['grant expires',2000,3000,2000],['owner expires',3000,3000,3000],
    ['clock regresses',2000,3000,999]
  ]) await t.test(label,async()=>{
    let time=1000;
    const owner=ownerContext({expiresAtMs:ownerExpiry});
    const snapshot={
      ownerSidHash:owner.ownerSidHash,osSessionId:'linux-logind-4',
      seatId:'seat0',displayId:':0',sessionType:'x11',leaderPid:3519
    };
    const authorize=createNativeOwnerAdministrationAuthorizer({
      now:()=>time,
      ownerSessionProvider:{
        getOwnerSessionSnapshot:async()=>snapshot,
        requestConsent:async()=>{time=after;return true;}
      },
      nativeSessionBindings:{resolveNativeOwnerContext:async()=>owner}
    });
    assert.equal(await authorize(adminRequest(workerContext(),{expiresAtMs:grantExpiry})),false);
  });
});

test('Linux V1-01 bootstrap cannot bind or grant through an X11 synthetic GUI approval',async()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'v101-linux-owner-stack-'));
  let prompts=0;
  const stack=createLinuxV101OwnerSecurityStack({
    directory:path.join(root,'grants'),
    attestPlatformSession:async proof=>{
      assert.equal(proof,'trusted-mtls-proof');
      return {source:'native-platform-session',sessionHandle:'chat-1',
        tokenSha256:'9'.repeat(64)};
    },
    resolveOwnerRoute:async session=>{
      assert.equal(session,'chat-1');
      return route();
    },
    ownerSessionOptions:providerOptions({
      execFileImpl:(file,args,options,callback)=>{
        if(file===LOGINCTL)return callback(null,logind(),'');
        prompts++;
        throw Error('untrusted X11 GUI must not be used for owner approval');
      }
    })
  });
  try{
    await assert.rejects(
      stack.nativeSessionBindings.bindTrusted('trusted-mtls-proof'),
      error=>error?.code==='V2_SESSION_OWNER_CONSENT_REQUIRED'
    );
    assert.equal(prompts,0,'no forged GUI click may create a PRIVATE owner binding');
  }finally{
    stack.close();
    fs.rmSync(root,{recursive:true,force:true});
  }
});

test('native owner consent approves one explicit policy with exact tools and targets, rejects broad mismatches',async()=>{
 let owner=ownerContext();
 const prompts=[];
 let approved=true;
 const provider={
  getOwnerSessionSnapshot:async()=>({
   ownerSidHash:owner.ownerSidHash,osSessionId:'linux-logind-4',
   seatId:'seat0',displayId:':0',sessionType:'x11',leaderPid:3519
  }),
  requestConsent:async request=>{prompts.push(request);return approved;}
 };
 const authorize=createNativeOwnerAdministrationAuthorizer({
  ownerSessionProvider:provider,
  nativeSessionBindings:{resolveNativeOwnerContext:async()=>owner}
 });
 const scopes=[
  {tool:'system_status',target:{kind:'host-shell',id:'core-direct'}},
  {tool:'run_shell',target:{kind:'host-shell',id:'core-direct'}}
 ];
 const req=()=>({
  kind:'worker-policy-grant',action:'ENABLED',status:'ENABLED',
  actor:'owner-1',workerContext:workerContext(),scopes,
  reason:'Owner explicitly approves scoped tools',expiresAtMs:Date.now()+20000
 });
 assert.equal(await authorize(req()),true);
 assert.equal(prompts.length,1);
 assert.match(prompts[0].message,/Exact allowed operations: 2/);
 assert.match(prompts[0].message,/Scope fingerprint: [a-f0-9]{16}/);
 assert.doesNotMatch(prompts[0].message,/host-shell\/core-direct: system_status, run_shell/);
 assert.match(prompts[0].message,/does not grant OS administrator privileges/);
 approved=false;
 assert.equal(await authorize(req()),false);
 owner=ownerContext({bindingId:'9'.repeat(64)});
 assert.equal(await authorize(req()),false);
 owner=ownerContext();
 assert.equal(await authorize({...req(),scopes:[...scopes,scopes[0]]}),false);
 assert.equal(await authorize({...req(),scopes:[{
  tool:'worker.register',target:{kind:'host-shell',id:'core-direct'}
 }]}),false);
 assert.equal(await authorize({...req(),expiresAtMs:owner.expiresAtMs+1}),false);
});

test('single native consent dialog keeps a broad 125-tool profile readable and bounded',async()=>{
 const owner=ownerContext();
 let shown='';
 const authorize=createNativeOwnerAdministrationAuthorizer({
  ownerSessionProvider:{
   getOwnerSessionSnapshot:async()=>({
    ownerSidHash:owner.ownerSidHash,osSessionId:'linux-logind-4',
    seatId:'seat0',displayId:':0',sessionType:'x11',leaderPid:3519
   }),
   requestConsent:async request=>{shown=request.message;return true;}
  },
  nativeSessionBindings:{resolveNativeOwnerContext:async()=>owner}
 });
 const scopes=Array.from({length:125},(_,i)=>({
  tool:'commander_tool_'+String(i).padStart(3,'0'),
  target:{kind:'host-shell',id:'core-direct'}
 }));
 assert.equal(await authorize({
  kind:'worker-policy-grant',action:'ENABLED',status:'ENABLED',
  actor:'owner-1',workerContext:workerContext(),
  scopes,reason:'Owner approves named tool capability profile',
  expiresAtMs:Date.now()+10000
 }),true);
 assert.ok(shown.length<550,shown.length);
 assert.match(shown,/Exact allowed operations: 125/);
 assert.doesNotMatch(shown,/commander_tool_124/);
});

test('native grant dialog remains compact for 125 owner-approved scopes while retaining exact authorization',()=>{
 const context=ownerContext();
 const scopes=Array.from({length:125},(_,i)=>({tool:`operation_${i}`,target:{kind:'workflow-root',id:'owner-configured-workflow-roots'}}));
 const request={kind:'worker-policy-grant',status:'ENABLED',scopes,route:null,tool:null,workerContext:workerContext(),expiresAtMs:Date.now()+300000};
 const text=compactNativeOwnerGrantPrompt(request,context,{seatId:'seat0'});
 assert.ok(text.length<550,'native approval must fit a compact screen');
 assert.match(text,/Exact allowed operations: 125/);
 assert.match(text,/Scope fingerprint: [a-f0-9]{16}/);
 assert.doesNotMatch(text,/operation_124/);
 assert.doesNotMatch(text,/a{64}|b{64}|c{64}/);
 assert.match(text,/Deny if you did not request/);
});

test('long owner-pair identifiers cannot cause an X11 approval dialog to launch',async()=>{
  const seen=[];
  const provider=createLinuxNativeOwnerSessionProvider(providerOptions({
    execFileImpl:(file,args,options,callback)=>{
      if(file===LOGINCTL)return callback(null,logind(),'');
      seen.push(file);
      throw Error('X11 consent dialog must never launch');
    }
  }));
  const snap=await provider.getOwnerSessionSnapshot();
  const scope='pair-'+'1'.repeat(32);
  const r={...route(),hostId:'h'.repeat(105),profileId:'p'.repeat(80),
    principalId:'o'.repeat(105),conversationId:scope};
  const binding='b'.repeat(64);
  assert.equal(await provider.authorizeBinding({
    sessionHandle:scope,tokenSha256:'9'.repeat(64),route:r,
    osSessionId:snap.osSessionId,ownerSidHash:snap.ownerSidHash,bindingId:binding
  }),false);
  assert.equal(await provider.authorizeRevocation({
    sessionHandle:scope,route:r,osSessionId:snap.osSessionId,
    ownerSidHash:snap.ownerSidHash,bindingId:binding,adminProof:'authenticated-owner'
  }),false);
  assert.deepEqual(seen,[],'no password, grant summary, or bearer displayed in GUI');
});
