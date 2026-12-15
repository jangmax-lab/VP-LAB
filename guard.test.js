'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {rules,audit,compare}=require('./core');
const {aggregate,summarize}=require('./summary');
const demo=require('./demo.json'),review=require('./review.json');
const asset={id:'private_name',engine:'PostgreSQL'};
const check=(id,attrs)=>audit([{...asset,...attrs}]).find(r=>r.id===id)?.level;
test('each policy triggers with evidence and returns unknown with missing inputs',()=>{
  assert.equal(new Set(rules.map(r=>r.id)).size,21);
  for(const r of rules){
    const engine=r.scope[0],values={...asset,engine,appAdmin:true,audit:false,tlsRequired:false,failedLogins:20,overduePatches:1,
      backupIsolated:false,hostLogging:false,adminMfa:false,backupHours:25,backupLimitHours:24,restoreDays:91,
      lagSeconds:61,lagLimitSeconds:60,diskPct:90,connectionsPct:85,lockSeconds:60,fsync:false,autovacuum:false,flushAtCommit:2,fraPct:90};
    const input=Object.fromEntries(['engine','id',...r.keys].map(k=>[k,values[k]]));
    assert.equal(check(r.id,input),r.severity,r.id);
    for(const k of r.keys)assert.equal(check(r.id,{...input,[k]:null}),4,r.id);
  }
});
test('synthetic baseline and review',()=>{
  const a=audit(demo),b=audit(review);
  assert.equal(a.length,73);
  assert.deepEqual([0,1,2,3,4].map(i=>a.filter(r=>r.level===i).length),[2,6,5,59,1]);
  assert.equal(compare(a,b).filter(r=>r.change==='해결').length,10);
  assert.equal(compare(b,a).filter(r=>r.change==='신규').length,10);
  assert.deepEqual(compare(a,a),[]);
});
test('unknown, missing assets and changed engines never count as fixes',()=>{
  for(const next of [[asset],[],[{...asset,engine:'Oracle'}]]){
    const diff=compare(audit([{...asset,appAdmin:true}]),next.length?audit(next):[]);
    assert.ok(diff.length&&diff.every(r=>r.change==='비교 불가'));
  }
});
test('input rejects secrets, duplicate aliases, invalid types and impossible percentages',()=>{
  for(const doc of [[],[asset,asset],[{...asset,password:'x'}],[{...asset,id:'<b>'}],[{...asset,diskPct:101}],[{...asset,failedLogins:1.2}],[{...asset,fsync:'false'}],[{...asset,fraPct:80}],Array(101).fill(asset)])
    assert.throws(()=>audit(doc));
});
test('explicit false and zero are data',()=>{
  assert.equal(check('SEC-01',{appAdmin:false}),3);
  assert.equal(check('DB-03',{lagSeconds:0,lagLimitSeconds:0}),3);
  assert.equal(check('DB-01',{backupHours:24,backupLimitHours:24}),3);
  assert.equal(check('COR-01',{appAdmin:false,audit:false}),3);
  assert.equal(check('OPS-01',{diskPct:89.99}),3);
  assert.equal(check('SEC-03',{failedLogins:19}),3);
  assert.equal(check('PG-01',{engine:'Oracle'}),undefined);
});
test('only aggregate policy counts cross the model boundary',async()=>{
  const rows=audit([{...asset,failedLogins:24321}]);
  assert.doesNotMatch(JSON.stringify(aggregate(rows)),/private_name|24321|PostgreSQL/);
  for(const provider of ['ollama','openai','claude']){
    process.env.OPENAI_API_KEY=process.env.ANTHROPIC_API_KEY='mock';
    const text=await summarize(rows,provider,'test-model',async(url,args)=>{
      assert.doesNotMatch(args.body,/private_name|24321|PostgreSQL/);
      assert.equal(args.redirect,'error');
      return {ok:true,json:async()=>({message:{content:'ok'},content:[{type:'text',text:'ok'}],output:[{content:[{type:'output_text',text:'ok'}]}]})};
    });
    assert.equal(text,'ok');
  }
});
test('model errors do not change the report',async()=>{
  await assert.rejects(summarize(audit(demo),'ollama','demo',async()=>({ok:false,status:503})),/503/);
});
