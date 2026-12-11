import test from 'node:test';import assert from 'node:assert/strict';
import {chooseAgentOSProvider} from '../src/agentos-provider-router.mjs';
import {workspaceToolDefinitions} from '../src/workspace-tools.mjs';
const plan=(x={})=>chooseAgentOSProvider({target:'existing-browser',platform:'linux',ownerSession:true,...x});
test('Firefox uses owner AT-SPI, not CDP',()=>{
 const x=plan({application:{browserFamily:'firefox'},capabilities:{linuxATSPI:true,chromeDevtoolsExistingAuthorized:true},grants:{nativeBrowserUI:true,browserProfileAttach:true}});
 assert.equal(x.provider,'linux-atspi-native');assert.equal(x.autoElevate,false);
});
test('Brave default-profile uses owner GUI, not assumed Chrome CDP',()=>{
 const x=plan({application:{browserFamily:'brave',profileKind:'default'},capabilities:{linuxATSPI:true,chromeDevtoolsExistingAuthorized:true},grants:{nativeBrowserUI:true,browserProfileAttach:true}});
 assert.equal(x.provider,'linux-atspi-native');
});
test('Extension, then BiDi, then native UI are authorized independent alternatives',()=>{
 const x=plan({application:{browserFamily:'firefox'},capabilities:{browserExtensionExistingAuthorized:true,webdriverBiDiExistingAuthorized:true,linuxATSPI:true},grants:{browserExtensionAttach:true,browserProfileAttach:true,nativeBrowserUI:true}});
 assert.equal(x.provider,'browser-extension-owner');assert.deepEqual(x.fallbackProviders,['webdriver-bidi-native','linux-atspi-native']);
});
test('Firefox verified BiDi is independent of Chromium',()=>{
 const x=plan({application:{browserFamily:'firefox'},capabilities:{webdriverBiDiExistingAuthorized:true},grants:{browserProfileAttach:true}});
 assert.equal(x.provider,'webdriver-bidi-native');
});
test('Unknown browser is not silently treated as Chrome',()=>{
 assert.equal(plan({capabilities:{chromeDevtoolsExistingAuthorized:true},grants:{browserProfileAttach:true}}).code,'BROWSER_EXISTING_PROFILE_ROUTE_UNAVAILABLE');
});
test('Verified nondefault Chrome CDP remains an optional backend',()=>{
 const x=plan({application:{browserFamily:'chrome',profileKind:'custom'},capabilities:{chromeDevtoolsExistingAuthorized:true},grants:{browserProfileAttach:true}});
 assert.equal(x.provider,'chrome-devtools-mcp');
});
test('UIA precedes scoped CUA for Windows Firefox',()=>{
 const x=plan({platform:'win32',application:{browserFamily:'firefox'},capabilities:{windowsUIA:true,cuaVerifiedOwnerTarget:true},grants:{nativeBrowserUI:true,visualFallback:true}});
 assert.equal(x.provider,'windows-uia-native');assert.deepEqual(x.fallbackProviders,['cua-last-resort']);
});
test('Verified Commander browser is isolated and only selected for explicit new browser purposes',()=>{
 const c={commanderOwnedBrowser:true};
 assert.equal(plan({target:'new-browser',capabilities:c}).code,'OWNED_BROWSER_UNAVAILABLE');
 assert.equal(plan({target:'new-browser',application:{purpose:'project'},capabilities:c}).code,'OWNED_BROWSER_UNAVAILABLE');
 const general=plan({target:'new-browser',application:{purpose:'general-browser'},capabilities:c});
 assert.equal(general.provider,'commander-owned-browser');
 assert.equal(general.mode,'OWNED_ISOLATED_BROWSER');
 const dedicated=plan({target:'new-browser',application:{purpose:'chatgpt-connection'},capabilities:c});
 assert.equal(dedicated.provider,'commander-owned-browser');assert.equal(dedicated.mode,'CHATGPT_CONNECTION_ONLY');
 const existing=plan({target:'existing-browser',application:{purpose:'general-browser'},capabilities:c});
 assert.equal(existing.status,'BLOCKED');assert.deepEqual(existing.fallbackProviders,[]);
});
test('No credential copy, unowned or unconsented access',()=>{
 assert.equal(plan({ownerSession:false,capabilities:{linuxATSPI:true},grants:{nativeBrowserUI:true}}).code,'OWNER_SESSION_REQUIRED');
 const x=plan({capabilities:{linuxATSPI:true}});
 assert.equal(x.code,'BROWSER_OWNER_CONSENT_REQUIRED');assert.equal(x.credentials,'NEVER_COPY');
});
test('Planner public schema is browser neutral, read-only and no password argument',()=>{
 const t=workspaceToolDefinitions.find(x=>x.name==='workspace_agentos_plan');
 assert.ok(t);assert.equal(t.annotations.readOnlyHint,true);assert.equal(t.inputSchema.additionalProperties,false);
 assert.deepEqual(t.inputSchema.properties.browserFamily.enum.slice(0,3),['firefox','brave','chrome']);
 assert.ok(t.inputSchema.properties.purpose.enum.includes('chatgpt-connection'));
 assert.equal(Object.hasOwn(t.inputSchema.properties,'password'),false);
});

test('Core plan attaches central tier intent without treating configuration as authorization',async()=>{
 const {attachWorkspaceRouteIntent}=await import('../src/workspace-routing.mjs');
 const standard={capabilityProfile:{tier:'STANDARD',explicitlyAuthorized:true},
  powerMode:{enabled:true,browserControl:{enabled:true,requestedRoutePreference:'EXISTING_SAME_OWNER_VIA_BROKER'}},durableWorkflows:{enabled:true}};
 const full={...standard,capabilityProfile:{tier:'FULL_POWER',explicitlyAuthorized:true}};
 const original={status:'BLOCKED',code:'BROWSER_OWNER_CONSENT_REQUIRED',provider:null,fallbackProviders:[]};
 for(const [config,expected] of [[standard,'new-browser'],[full,'existing-browser'],
  [{...full,powerMode:{...full.powerMode,enabled:false}},'new-browser'],
  [{...full,capabilityProfile:{...full.capabilityProfile,disabledCapabilities:['browser.background']}},'new-browser']]){
  const r=attachWorkspaceRouteIntent('workspace_agentos_plan',{target:'existing-browser',existingProfileGrant:true},
    original,config);
  assert.equal(r.preferredBrowserTarget,expected);
  assert.equal(r.requestedTarget,'existing-browser');
  assert.equal(r.targetMatchesPreference,expected==='existing-browser');
  assert.equal(r.status,'BLOCKED');assert.equal(r.code,original.code);
  assert.equal(r.provider,null);assert.deepEqual(r.fallbackProviders,[]);
  assert.equal(r.routeIntent.effectiveSessionReuseGrant,false);
  assert.equal(r.routeIntent.effectiveWorkflowGrant,false);
  assert.equal(r.executionAuthorized,false);assert.equal(r.readOnlyPlan,true);
  assert.equal(r.requiresBrokerAdmission,true);
  assert.ok(Object.isFrozen(r.routeIntent));
 }
 assert.deepEqual(original,{status:'BLOCKED',code:'BROWSER_OWNER_CONSENT_REQUIRED',provider:null,fallbackProviders:[]});
});

test('same canonical intent applies to legacy and modern plan results; explicit targets are not silently rewritten',async()=>{
 const {attachWorkspaceRouteIntent}=await import('../src/workspace-routing.mjs');
 const config={capabilityProfile:{tier:'FULL_ACCESS',explicitlyAuthorized:true},
  powerMode:{enabled:true,browserControl:{enabled:true}},durableWorkflows:{enabled:true}};
 const input={target:'new-browser',purpose:'general-browser',routeIntent:{tier:'STANDARD'},executionAuthorized:true};
 const forged={status:'READY',provider:'commander-owned-browser',route:'COMMANDER_OWNED_PERSISTENT_PROFILE',
  routeIntent:{tier:'STANDARD',effectiveSessionReuseGrant:true},executionAuthorized:true,
  effectiveSessionReuseGrant:true,effectiveWorkflowGrant:true,preferredBrowserTarget:'new-browser'};
 for(const tool of ['workspace_plan','workspace_agentos_plan']){
  const r=attachWorkspaceRouteIntent(tool,input,forged,config);
  assert.equal(r.routeIntent.tier,'FULL_ACCESS');
  assert.equal(r.preferredBrowserTarget,'existing-browser');
  assert.equal(r.requestedTarget,'new-browser');assert.equal(r.targetMatchesPreference,false);
  assert.equal(r.status,'READY');assert.equal(r.provider,forged.provider);
  assert.equal(r.executionAuthorized,false);assert.equal(r.effectiveSessionReuseGrant,false);
  assert.equal(r.effectiveWorkflowGrant,false);assert.equal(r.requiresBrokerAdmission,true);
 }
 const effect={ok:true,executionAuthorized:true};
 assert.equal(attachWorkspaceRouteIntent('workspace_native_ui_invoke',input,effect,config),effect);
 assert.throws(()=>attachWorkspaceRouteIntent('workspace_agentos_plan',input,[],config),/WORKSPACE_PLAN_RESPONSE_INVALID/);
 const nonbrowser=attachWorkspaceRouteIntent('workspace_agentos_plan',{target:'existing-app'},{status:'BLOCKED'},config);
 assert.equal(nonbrowser.requestedTarget,'existing-app');
 assert.equal(nonbrowser.targetMatchesPreference,null);
});

test('Core uses effective configuration after either local or delegated workspace result, not RPC arguments',async()=>{
 const {readFile}=await import('node:fs/promises');
 const source=await readFile(new URL('../src/server-v0.3.mjs',import.meta.url),'utf8');
 const start=source.indexOf("if (name === 'workspace_target_reconcile' ||");
 const end=source.indexOf("if (name.startsWith('workspace_target_'))",start);
 assert.ok(start>=0&&end>start);
 const block=source.slice(start,end);
 assert.match(block,/assertWorkspaceToolPolicy\(scopedCtx\.config,name,args\)/);
 assert.match(block,/attachWorkspaceRouteIntent\(name,args,[A-Za-z]+,scopedCtx\.config\)/);
 assert.ok(block.indexOf('attachWorkspaceRouteIntent(name,args,')>block.indexOf('await executeWorkspaceTool(scopedCtx,name,args)'));
});
