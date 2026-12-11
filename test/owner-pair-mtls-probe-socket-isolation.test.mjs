import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

test('mTLS probe uses independent TLS sockets for authenticated and anonymous clients',()=>{
  const source=readFileSync(new URL('../tools/probe-owner-pair-mtls.mjs',import.meta.url),'utf8');
  const start=source.indexOf('function probe(authenticated){');
  const end=source.indexOf('const good=await probe(true),denied=await probe(false);',start);
  assert.ok(start>=0&&end>start,'identity probe must have both positive and negative checks');
  const requests=source.slice(start,end);
  assert.match(requests,/https\.request\(\{/);
  assert.match(requests,/\bagent:\s*false\s*,/,'each identity needs a separate HTTPS agent/socket');
  assert.match(requests,/authenticated\?\{cert:certs\['client\.crt'\],key:certs\['client\.key'\]\}:\{\}/);
  assert.match(source,/minVersion:'TLSv1\.3',requestCert:true,rejectUnauthorized:true/);
  assert.match(source,/denied\.status===200/,'unauthenticated accept remains fatal');
  assert.match(source,/activeTunnelChanged:false,operationalOwnerGrantTested:false/);
});
