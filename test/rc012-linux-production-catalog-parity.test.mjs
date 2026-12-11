import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createV012OwnerProductionOperationRoute}
  from '../src/production-operation-route.mjs';

// Static wiring check only: production owner consent and signed Worker identity
// are verified separately by the OS-native acceptance suite.
const source=readFileSync(new URL(
  '../src/rc012-owner-native-scoped-canary-bootstrap-linux.mjs',
  import.meta.url
),'utf8');

test('Linux production checks exact installed Core catalog before trusted routing',()=>{
  const filter='  const productionCatalog=production?coreToolCatalog.filter(item=>';
  const guard='  if(production&&productionCatalog.length!==coreToolCatalog.length)';
  const failure="fail('RC012_PRODUCTION_OWNER_CATALOG_INVALID');";
  const route='  const plan=production?createV012OwnerProductionOperationRoute({';
  for(const entry of [filter,guard,failure,route])
    assert.equal(source.split(entry).length,2,'exactly one '+entry);
  const a=source.indexOf(filter),b=source.indexOf(guard);
  const c=source.indexOf(failure,b),d=source.indexOf(route);
  assert.ok(a>=0&&a<b&&b<c&&c<d,
    'catalog-integrity check precedes production route authorization');
});

test('Linux NO_GRANT canary never derives the production Core scopes',()=>{
  assert.match(source,
    /const productionCatalog=production\?coreToolCatalog\.filter\(item=>/);
  assert.match(source,
    /const policyScopes=production\?Object\.freeze\(/);
  assert.match(source,
    /if\(production&&\(!policyScopes\?\.length\|\|policyScopes\.length>128\)\)/);
});

test('shared production route refuses malformed and duplicate tool entries',()=>{
  for(const catalog of [
    [{name:'bad/tool'}],
    [{name:'system_status'},{name:'system_status'}],
    [{name:'x'.repeat(81)}]
  ]){
    assert.throws(()=>createV012OwnerProductionOperationRoute({
      catalog,isMutation:()=>false
    }),{code:'RC012_PRODUCTION_ROUTE_CATALOG_INVALID'});
  }
});
