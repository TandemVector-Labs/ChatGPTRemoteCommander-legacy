'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const ui=path.resolve(__dirname,'..','RemoteCommanderDashboard');
const core=fs.readFileSync(path.join(ui,'Program.cs'),'utf8');
const presentation=fs.readFileSync(path.join(ui,'DashboardChrome.cs'),'utf8');

test('UI-only module has no shell, backend network or arbitrary file authority',()=>{
 assert.doesNotMatch(presentation,/Process\.Start|HttpClient|Registry\.SetValue|File\.Write|ProcessStartInfo|ExecutionPolicy|Core\.Mutate/);
 assert.match(core,/new\(\) \{ Timeout = TimeSpan\.FromSeconds\(1\.5\) \}/);
 assert.match(core,/http\.GetAsync\(\$"http:\/\/127\.0\.0\.1:/);
});
test('routing UI remains version pinned to main baseline and does not invent identity',()=>{
 assert.match(core,/ROUTER \+ BACKEND IDENTITY VERIFIED/);
 assert.match(core,/ProfileHealthEvidence\.Matches/);
 assert.match(core,/\/router\/status/);
 assert.doesNotMatch(core,/● ONLINE/);
 assert.match(core,/stateFile\.GetString/);
 assert.match(core,/generation/);
 assert.match(presentation,/READ ONLY/);
 assert.match(presentation,/Live operations", "UNVERIFIED"/);
});
test('UI features include accessible local profile search and DPI-safe resizing',()=>{
 assert.match(presentation,/AccessibleName = "Filter verified local routing profiles"/);
 assert.match(presentation,/SizeChanged/);
 assert.match(presentation,/ApplyFilter/);
 assert.ok(presentation.includes('AccessibleName = metricTitles[index] + ": "'));
 assert.ok(presentation.includes('AccessibleDescription = captions[index].Text'));
 assert.ok(presentation.includes('metricTitles.Add(title)'));
 assert.match(core,/AutoScaleMode = AutoScaleMode\.Dpi;/);
});
test('Windows appearance follows read-only per-user system preference',()=>{
 assert.match(core,/Registry\.CurrentUser\.OpenSubKey/);
 assert.match(core,/AppsUseLightTheme/);
 assert.match(core,/appearanceTimer\.Tick/);
 assert.match(core,/appearanceTimer\.Stop/);
 assert.doesNotMatch(core,/Registry\.SetValue|CreateSubKey/);
});
test('existing Core management tools and Browser entry remain gated',()=>{
 for(const helper of ['profile-enrollment-windows.ps1','profile-manager-windows.ps1','operations-monitor-windows.ps1','admin-runtime-windows.ps1'])
  assert.match(core,new RegExp('ToolInstalled\\("'+helper.replaceAll('.','\\.')+'"' ));
 assert.match(core,/File\.Exists\(tool\)/);
 assert.match(core,/LaunchBrowser\(\)/);
 assert.doesNotMatch(presentation,/CommandExecution|Credentials/);
});

test('R262 Control Center executable version must match Core release metadata',()=>{
 const project=fs.readFileSync(path.join(ui,'RemoteCommanderDashboard.csproj'),'utf8');
 const pack=JSON.parse(fs.readFileSync(path.resolve(__dirname,'..','..','package.json'),'utf8'));
 const values=['Version','FileVersion','AssemblyVersion'].map(key=>{
  const matches=[...project.matchAll(new RegExp('<'+key+'>([^<]+)</'+key+'>','g'))];
  assert.equal(matches.length,1,key+' must occur exactly once');
  return matches[0][1];
 });
 const parsed=/^(\d+)\.(\d+)\.(\d+)(?:-(?:dev|rc)\.(\d+))?$/.exec(pack.version);
 assert.ok(parsed,'Core version must be supported numeric or dev/rc SemVer');
 const [,major,minor,patch,preNumber]=parsed;
 const fileVersion=[major,minor,patch,preNumber??'0'].join('.');
 assert.deepEqual(values,[pack.version,fileVersion,fileVersion]);
 assert.match(project,/<UseWindowsForms>true<\/UseWindowsForms>/);
});

test('Dashboard machine process identities are fixed to supported trusted locations',()=>{
 assert.ok(core.includes(String.raw`private const string TrustedPowerShell = @"C:\Program Files\PowerShell\7\pwsh.exe";`));
 assert.ok(core.includes(String.raw`private const string TrustedExplorer = @"C:\Windows\explorer.exe";`));
 assert.match(core,/string\.Equals\(programFiles, TrustedProgramFiles, StringComparison\.OrdinalIgnoreCase\)/);
 assert.match(core,/string\.Equals\(windows, TrustedWindowsRoot, StringComparison\.OrdinalIgnoreCase\)/);
 assert.match(core,/new ProcessStartInfo\(TrustedPowerShell\) \{ UseShellExecute = false \}/);
 assert.match(core,/new ProcessStartInfo\(TrustedExplorer\) \{ UseShellExecute = false \}/);
 assert.doesNotMatch(core,/ProcessStartInfo\(Path\.Combine\(windows/);
});


test('Notion credential importer is pinned to the installed owner-local app even in Debug builds',()=>{
  const notion=fs.readFileSync(path.join(ui,'NotionSetupForm.cs'),'utf8');
  assert.doesNotMatch(notion,/REMOTE_COMMANDER_NOTION_CLI_ROOT/);
  assert.doesNotMatch(notion,/Environment\.GetEnvironmentVariable\(/);
  assert.match(notion,/Environment\.GetFolderPath\(Environment\.SpecialFolder\.LocalApplicationData\)/);
  const guard=fs.readFileSync(path.join(ui,'NotionImporterGate.cs'),'utf8');
  assert.match(notion,/NotionImporterGate\.Select\(\s*Environment\.GetFolderPath\(Environment\.SpecialFolder\.LocalApplicationData\)\)/);
  assert.doesNotMatch(guard,/Environment\.GetEnvironmentVariable\(|REMOTE_COMMANDER_NOTION_CLI_ROOT/);
  assert.match(guard,/Path\.IsPathFullyQualified\(localAppData\)/);
  assert.match(guard,/\{\s*"ChatGPTRemoteCommander",\s*"app",\s*"tools"\s*\}/);
  assert.match(guard,/Path\.Combine\(directory\.FullName,\s*"notion-pat-import\.mjs"\)/);
  assert.match(guard,/if \(!IsOrdinary\(directory\)\) return null;/);
  assert.match(guard,/directory\.Exists && !directory\.Attributes\.HasFlag\(FileAttributes\.ReparsePoint\)/);
  assert.match(guard,/importer\.Exists && importer\.Length > 0 &&\s*!importer\.Attributes\.HasFlag\(FileAttributes\.ReparsePoint\)/);
});
test('profile inventory rejects junctioned Core instance roots before reading records',()=>{
 const inventory=fs.readFileSync(path.join(ui,'IsolatedProfileInventory.cs'),'utf8');
 assert.match(inventory,/new DirectoryInfo\(stateRoot\)/);
 assert.match(inventory,/new DirectoryInfo\(root\)/);
 assert.match(inventory,/state\.Attributes\.HasFlag\(FileAttributes\.ReparsePoint\)/);
 assert.match(inventory,/instances\.Attributes\.HasFlag\(FileAttributes\.ReparsePoint\)/);
 assert.ok(inventory.indexOf('instances.Attributes.HasFlag(FileAttributes.ReparsePoint)') <
   inventory.indexOf('Directory.EnumerateDirectories(root)'));
});


test('browser executable gate validates deployed current version junction without accepting an external path',()=>{
 const guard=fs.readFileSync(path.join(ui,'BrowserExecutableGate.cs'),'utf8');
 assert.match(core,/BrowserExecutableGate\.Select\(local\)/);
 assert.match(guard,/current\.ResolveLinkTarget\(true\)/);
 assert.match(guard,/activePath\.StartsWith\(rootPrefix, StringComparison\.OrdinalIgnoreCase\)/);
 assert.match(guard,/binary\.Attributes\.HasFlag\(FileAttributes\.ReparsePoint\)/);
 assert.ok(guard.indexOf('activePath.StartsWith(rootPrefix') < guard.indexOf('return binary.FullName'));
});


test('routing metadata is confined to verified Core directories and small ordinary JSON files',()=>{
 const helper=fs.readFileSync(path.join(ui,'DashboardRoutingFiles.cs'),'utf8');
 assert.match(core,/DashboardRoutingFiles\.VerifiedRoutingDirectory\(stateRoot\)/);
 assert.match(core,/DashboardRoutingFiles\.ReadJson\(routing, statePath\)/);
 assert.match(core,/DashboardRoutingFiles\.ReadJson\(routing, runtimePath\)/);
 assert.match(helper,/info\.Attributes\.HasFlag\(FileAttributes\.ReparsePoint\)/);
 assert.match(helper,/Path\.GetDirectoryName\(Path\.GetFullPath\(file\)\)/);
 assert.match(helper,/MaxMetadataBytes = 256 \* 1024/);
});
