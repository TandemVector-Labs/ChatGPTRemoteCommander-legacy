import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const helper=path.join(root,'tools','owner-atspi-semantic.py');
const python=[
  "import ast,json,pathlib,re,sys",
  "source=pathlib.Path(sys.argv[1]).read_text(encoding='utf-8')",
  "module=ast.parse(source)",
  "assigns=[n for n in ast.walk(module) if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='BROWSER_APP' for t in n.targets)]",
  "assert len(assigns)==1, 'EXPECTED_ONE_NATIVE_BROWSER_CLASSIFIER'",
  "pattern=ast.literal_eval(assigns[0].value.args[0])",
  "browser=re.compile(pattern,re.I)",
  "good=['firefox','Firefox ESR','firefox-nightly','Firefox Developer Edition','Mozilla Firefox','brave browser','brave-browser.desktop','google-chrome','Google Chrome','chrome','chromium','chromium-browser','msedge','Microsoft Edge','vivaldi','opera','google-chrome-stable']",
  "bad=['firefox Evil Company','firefox_any_foreign_binary','chrome impersonator','brave browser malicious','opera-helper']",
  "print(json.dumps({'legitimate':sum(bool(browser.fullmatch(x)) for x in good),'spoofDenied':sum(not browser.fullmatch(x) for x in bad)}))"
].join('\n');

// Static name classification is not a native owner-session or executable-identity witness.
test('Linux native AT-SPI app-name matching rejects arbitrary browser-like suffixes', {
  skip:process.platform!=='linux'
},()=>{
  const result=spawnSync('/usr/bin/python3',['-c',python,helper],{
    encoding:'utf8',timeout:5000,windowsHide:true
  });
  assert.equal(result.error,undefined,result.error?.message);
  assert.equal(result.status,0,result.stderr);
  assert.deepEqual(JSON.parse(result.stdout),{
    legitimate:17,spoofDenied:5
  });
});
