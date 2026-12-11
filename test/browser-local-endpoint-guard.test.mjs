import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {pinCdpLoopbackEndpoint,validateWebDriverSessionId} from '../src/browser-local-endpoint-guard.mjs';

const uuid='6b539824-7489-4a9c-9c02-4ec4dc1373ea';
const cdpPath='/devtools/browser/'+uuid;

test('CDP debugger endpoint stays on its owned loopback port',()=>{
  const good='ws://127.0.0.1:9222'+cdpPath;
  assert.equal(pinCdpLoopbackEndpoint(good,9222),good);
  assert.equal(pinCdpLoopbackEndpoint('ws://localhost:9222'+cdpPath,9222),good);
  assert.equal(pinCdpLoopbackEndpoint('ws://[::1]:9222'+cdpPath,9222),good);
  for(const value of [
    'wss://127.0.0.1:9222'+cdpPath,
    'ws://evil.example:9222'+cdpPath,
    'ws://127.0.0.1:9223'+cdpPath,
    'ws://admin:secret@127.0.0.1:9222'+cdpPath,
    'ws://127.0.0.1:9222/json/version',
    'ws://127.0.0.1:9222'+cdpPath+'/../../json/version',
    'ws://127.0.0.1:9222'+cdpPath+'?redirect=evil',
    'ws://127.0.0.1:9222'+cdpPath+'#fragment',
    'ws://127.0.0.1:9222/devtools/browser/%2e%2e'
  ]){
    assert.throws(()=>pinCdpLoopbackEndpoint(value,9222),{message:'BROWSER_CDP_ENDPOINT_UNTRUSTED'},value);
  }
  for(const port of [0,65536,9222.5,NaN,'9222',null]){
    assert.throws(()=>pinCdpLoopbackEndpoint(good,port),
      {message:'BROWSER_CDP_ENDPOINT_UNTRUSTED'});
  }
});

test('WebDriver session ID is one opaque HTTP path segment',()=>{
  for(const id of [uuid,'fake-owned-session','abC123_foo']){
    assert.equal(validateWebDriverSessionId(id),id);
  }
  for(const id of [null,{},'', '../json/version','..','a/b','a?b','a#b',
    'a%2fb','a.b','a b','a\nb','x'.repeat(129)]){
    assert.throws(()=>validateWebDriverSessionId(id),
      {message:'BROWSER_WEBDRIVER_SESSION_UNTRUSTED'});
  }
});

test('browser worker callsites use the endpoint guards before opening sockets',()=>{
  const cdp=fs.readFileSync(new URL('../tools/browser-control.mjs',import.meta.url),'utf8');
  const firefox=fs.readFileSync(new URL('../tools/browser-control-firefox.mjs',import.meta.url),'utf8');
  assert.match(cdp,/new Cdp\(pinCdpLoopbackEndpoint\(version\.webSocketDebuggerUrl,port\)\)/);
  assert.match(firefox,/browser\.sessionId=validateWebDriverSessionId\(created\.sessionId\)/);
});
