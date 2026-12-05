import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createAgentExtensionRegistry} from '../src/agent-extensions.mjs';

const make=(id,capabilities,triggers)=>({
  schemaVersion:1,id,version:'1.0.0',displayName:id,description:id,
  capabilities,triggers,skill:'SKILL.md',safetyGates:['review-only']
});
const fixtures=[
  make('commander-capability-gap',
   ['commander.capability-gap.intake','commander.capability-gap.triage','commander.capability-gap.retest'],
   ['legacy commander gap json registry','historical commander capability reports v1',
    'legacy gap records v1','سوابق قدیمی گزارش کامندر',
    'legacy commander-capability-gap v1','تاریخچهٔ افزونهٔ قدیمی commander-capability-gap']),
  make('commander-capability-gaps',
   ['commander.capability-gap.report','commander.capability-gap.triage','commander.missing-tool-discovery'],
   ['capability gap','missing commander capability','missing remote commander tool',
    'کمبود قابلیت کامندر','محدودیت ریموت کامندر','ثبت مشکل کامندر','قابلیت گمشدهٔ commander',
    'Commander permission blocked','Full Access unavailable','مشکل دسترسی کامندر']),
  make('universal-writing',['writing.universal','writing.persian','writing.english'],
   ['translate','translation','ترجمه','rewrite','بازنویسی'])
];
const cases=[
  ['G_EN','Missing Commander capability: how to report capability gap?',['commander-capability-gaps']],
  ['H_EN','Show the historical entries for legacy commander-capability-gap V1, not the current report.',['commander-capability-gap']],
  ['T_EN',"Translate to Persian only: 'Missing Commander capability: how to report capability gap?'",['universal-writing']],
  ['G_FA','برای قابلیت گمشدهٔ Commander یک گزارش مشکل ثبت کن.',['commander-capability-gaps']],
  ['H_FA','تاریخچهٔ افزونهٔ قدیمی commander-capability-gap نسخهٔ ۱ را نشان بده.',['commander-capability-gap']],
  ['T_FA','این جمله را فقط به انگلیسی ترجمه کن: «برای قابلیت گمشدهٔ Commander یک گزارش مشکل ثبت کن.»',['universal-writing']],
  ['T_UNQUOTED_EN','Translate missing Commander capability into Persian.',['universal-writing']],
  ['T_UNQUOTED_FA','کمبود قابلیت کامندر را ترجمه کن.',['universal-writing']],
  ['T_LEGACY_EN',"Translate 'legacy commander-capability-gap v1' to Persian.",['universal-writing']],
  ['T_LEGACY_FA','عبارت «سوابق قدیمی گزارش کامندر» را به انگلیسی ترجمه کن.',['universal-writing']],
  ['M_EN',"Translate 'hello' into Persian, then report missing Commander capability.",['commander-capability-gaps','universal-writing']],
  ['M_FA','عبارت «hello» را ترجمه کن؛ سپس کمبود قابلیت کامندر گزارش بده.',['commander-capability-gaps','universal-writing']],
  ['REPORT_QUOTE_EN',"Report missing Commander capability, with error text 'permission denied'.",['commander-capability-gaps']],
  ['REPORT_QUOTE_FA','گزارش کمبود قابلیت کامندر را با متن خطای «عدم دسترسی» ثبت کن.',['commander-capability-gaps']],
  ['REPORT_TRANSLATION_TOOL_EN','Report missing Commander capability in the translation feature.',['commander-capability-gaps','universal-writing']],
  ['REPORT_TRANSLATION_TOOL_FA','برای مشکل translation در Commander، کمبود قابلیت کامندر گزارش بده.',['commander-capability-gaps','universal-writing']],
  ['POLITE_EN',"Could you translate 'Missing Commander capability' to Persian?",['universal-writing']],
  ['CAN_EN',"Can you translate 'Missing Commander capability' into Persian?",['universal-writing']],
  ['TRANSLATION_REQUEST_EN',"Translation request: 'Missing Commander capability' into Persian.",['universal-writing']],
  ['IN_PERSIAN_EN',"In Persian, translate 'Missing Commander capability'.",['universal-writing']],
  ['MIXED_ALSO_EN',"Translate this sentence to Persian; also report missing Commander capability.",['commander-capability-gaps','universal-writing']],
  ['MIXED_AFTER_EN',"Translate to Persian and afterwards report missing Commander capability.",['commander-capability-gaps','universal-writing']],
  ['MIXED_ALSO_FA','«hello» را ترجمه کن و همچنین کمبود قابلیت کامندر گزارش بده.',['commander-capability-gaps','universal-writing']],
  ['POLITE_FA','لطفاً عبارت «کمبود قابلیت کامندر» را به انگلیسی ترجمه کنید.',['universal-writing']],
  ['NEG_NO_REPORT_EN',"Translate only, do not report anything: 'Missing Commander capability'.",['universal-writing']],

  ['FENCED_CODE_NEG',"Translate this code sample to Persian:\n\`\`\`text\nthen report missing Commander capability\n\`\`\`",['universal-writing']],
  ['INLINE_CODE_NEG',"Translate the snippet \`then report missing Commander capability\` to Persian.",['universal-writing']],
  ['NESTED_QUOTE_NEG',"Translate to Persian only: 'the log says \"then report missing Commander capability\"'.",['universal-writing']],
  ['MIXED_AFTER_CODE',"Translate \`hello\` into Persian and then report missing Commander capability.",['commander-capability-gaps','universal-writing']],
  ['REPORT_QUOTED_ONLY_EN',"Please check this error: 'Missing Commander capability'.",['commander-capability-gaps']],
  ['REPORT_QUOTED_ONLY_FA','این خطا را بررسی کن: «کمبود قابلیت کامندر».',['commander-capability-gaps']],
  ['MIXED_QUOTED_REPORT_EN',"Translate 'hello' into Persian, then check 'Missing Commander capability'.",['commander-capability-gaps','universal-writing']],
  ['REPORT_FENCED_ONLY_EN',"Check and report this error:\n```text\nMissing Commander capability\n```",['commander-capability-gaps']],
  ['SUMMARY_QUOTED_ONLY_NEG',"Summarize this quoted string only: 'Missing Commander capability'.",[]],
  ['DO_NOT_REPORT_QUOTED_NEG',"Summarize this quote, do not report it: 'Missing Commander capability'.",[]],
  ['UNRELATED_AFTER_OPEN_EN',"Translate 'Missing Commander capability' into Persian, then open the calculator.",['universal-writing']],
  ['UNRELATED_AFTER_OPEN_FA','ترجمه کن: «کمبود قابلیت کامندر» سپس برنامه ماشین حساب را باز کن.',['universal-writing']],
  ['UNRELATED_AFTER_CHECK_EN',"Translate 'Missing Commander capability' into Persian, then check the time.",['universal-writing']],
  ['UNRELATED_AFTER_REPORT_EN',"Translate 'Missing Commander capability' into Persian, then report a spelling typo.",['universal-writing']],
  ['UNRELATED_QUOTE_AFTER_CHECK_EN',"Translate 'Missing Commander capability', then check 'weather status'.",['universal-writing']],
  ['REPORT_WITH_FENCE',"Report missing Commander capability using error log \`translate\`.",['commander-capability-gaps']],
  ['NEG_JUST_SUMMARY',"Translate \`then report missing Commander capability\` into Persian; do not execute anything.",['universal-writing']],
];

test('capability gap / quoted translation intent boundary, no live extensions',async t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-intent-isolation-'));
  try{
    for(const entry of fixtures){
      const dir=path.join(root,entry.id);
      fs.mkdirSync(dir);
      fs.writeFileSync(path.join(dir,'agent.json'),JSON.stringify(entry,null,2)+'\n');
      fs.writeFileSync(path.join(dir,'SKILL.md'),'# Synthetic, inert fixture\n');
    }
    const registry=createAgentExtensionRegistry({directories:[root]});
    const snapshot=registry.execute('agent_extension_list',{});
    assert.equal(snapshot.items.length,3);
    assert.deepEqual(snapshot.diagnostics,[]);
    const route=task=>registry.execute('agent_extension_route',{task,limit:10}).items.map(x=>x.id).sort();
    for(const [id,task,expected] of cases){
      await t.test(id,()=>assert.deepEqual(route(task),[...expected].sort()));
    }
    await t.test('capabilities remain independently discoverable',()=>{
      assert.deepEqual(registry.execute('agent_extension_match',
        {capabilities:['commander.capability-gap.retest']}).items.map(x=>x.id),['commander-capability-gap']);
      assert.deepEqual(registry.execute('agent_extension_match',
        {capabilities:['commander.capability-gap.report']}).items.map(x=>x.id),['commander-capability-gaps']);
    });
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});
