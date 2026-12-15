'use strict';
const el=id=>document.getElementById(id);
let data,old,mode,tabName,filter,visible;
const conditions={
 'SEC-01':'서비스 계정에 상시 관리 권한이 있음','SEC-02':'원격 접속 경로에서 TLS가 필수가 아님',
 'SEC-03':'최근 15분 로그인 실패 ≥ 20건','SEC-04':'관리 작업 감사 기록이 비활성화됨',
 'SEC-05':'기한이 지난 보안 패치가 1건 이상','SYS-01':'운영 계정과 백업 관리 권한이 분리되지 않음',
 'SYS-02':'호스트 보안 로그 수집이 중단됨','SYS-03':'관리자 접근에 MFA가 적용되지 않음',
 'DB-01':'백업 경과 시간 > 허용 시간','DB-02':'마지막 복원 시험 후 90일 초과','DB-03':'복제 지연 시간 > 허용 지연 시간',
 'OPS-01':'볼륨 사용률 ≥ 90%','OPS-02':'연결 사용률 ≥ 85%','OPS-03':'최장 잠금 대기 ≥ 60초',
 'PG-01':'fsync = off','PG-02':'autovacuum = off','MY-01':'innodb_flush_log_at_trx_commit 값이 1과 다름',
 'ORA-01':'FRA 사용량 ÷ 할당량 ≥ 90%','COR-01':'SEC-01과 SEC-04가 같은 자산에서 동시에 발생',
 'COR-02':'DB-01과 DB-03이 같은 자산에서 동시에 발생','COR-03':'SYS-01과 DB-02가 같은 자산에서 동시에 발생'
};
const tabs={all:'보안 및 운영 현황',sec:'접근 및 서버 보안',ops:'DB 운영 현황',diff:'조치 전후 비교'};
const count=(list,i)=>list.filter(r=>r.level===i).length;
const badge=r=>'<span class="badge l'+r.level+'"><i></i>'+r.status+'</span>';
const label=r=>r.level<3?r.title:({
  'SEC-01':'서비스 계정 권한','SEC-02':'원격 접속 암호화','SEC-03':'로그인 실패 추이','SEC-04':'관리 작업 감사','SEC-05':'보안 패치 기한',
  'SYS-01':'백업 저장소 권한 분리','SYS-02':'호스트 보안 로그 수집','SYS-03':'관리자 다중 인증','DB-01':'백업 주기','DB-02':'복구 훈련 주기','DB-03':'복제 지연',
  'OPS-01':'볼륨 사용률','OPS-02':'연결 사용률','OPS-03':'잠금 대기','PG-01':'WAL 내구성','PG-02':'자동 정리','MY-01':'커밋 로그 정책','ORA-01':'FRA 사용률',
  'COR-01':'관리 권한과 감사 정책','COR-02':'백업 및 복제 지연','COR-03':'백업 권한과 복구 훈련'
})[r.id];
function loadData(current,previous,source){
  data=audit(current);old=previous?audit(previous):null;mode=source;
  el('mode').textContent=source;
  el('message').textContent='';
  el('asset').replaceChildren(new Option('모든 자산',''),...current.map(a=>new Option(a.id,a.id)));
  document.querySelector('[data-tab=diff]').disabled=!old;
  selectTab(previous&&source==='LOCAL'?'diff':'all');
}
function selectTab(t){
  tabName=t;filter=t==='diff'?'변경 전체':'위험 전체';el('query').value='';
  document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b.dataset.tab===t));
  el('title').textContent=tabs[t];render();
}
function render(){
  const diff=tabName==='diff',asset=el('asset').value;
  const set=data.filter(r=>(!asset||asset===r.asset)&&(tabName==='sec'?groups.slice(0,2).includes(r.group):tabName==='ops'?groups.slice(2).includes(r.group):true));
  const risks=set.filter(r=>r.level<3),done=set.length-count(set,4),pct=Math.round(done/set.length*100);
  const names=[...new Set(set.map(r=>r.asset))], totals=names.map(n=>risks.filter(r=>r.asset===n).length);
  const max=Math.max(...totals,1);
  const rank=names.map((name,i)=>({name,n:totals[i]})).sort((a,b)=>b.n-a.n).slice(0,4);
  el('overview').innerHTML=`
  <div class="card"><div class="stathead"><strong>점검 완료율</strong><small>자산 ${names.length}개</small></div>
  <div class="pairs"><div class="ring" style="background:conic-gradient(#129c86 ${pct}%,#e4ebeF 0)"><b>${pct}%</b></div>
  <div><b>${done} / ${set.length}건</b><br><small>양호 ${count(set,3)}건<br>미확인 ${count(set,4)}건</small></div></div></div>
  <div class="card"><div class="stathead"><strong>위험 항목</strong><small>복합 규칙 포함</small></div>
  <div class="num">${risks.length}<em>건</em></div>
  <div class="bar">${[0,1,2].map(i=>count(set,i)?'<div class="l'+i+'" style="flex:'+count(set,i)+'"></div>':'').join('')}</div>
  <div class="legend">${[0,1,2].map(i=>'<span class="l'+i+'"><i></i>'+levels[i]+'<b>'+count(set,i)+'</b></span>').join('')}</div></div>
  <div class="card"><div class="stathead"><strong>자산별 위험 항목</strong><small>상위 ${rank.length}개 · 건</small></div>
  ${rank.map(a=>'<div class="assetbar"><span>'+a.name+'</span><div><b style="width:'+a.n/max*100+'%"></b></div><b>'+a.n+'</b></div>').join('')}</div>`;
  const changes=old?compare(old,data).filter(r=>!asset||r.asset===asset):[];
  const summary=diff?'해결 '+changes.filter(c=>c.change==='해결').length+'건 · 신규 '+changes.filter(c=>c.change==='신규').length+'건 · 비교 불가 '+changes.filter(c=>c.change==='비교 불가').length+'건':
    '복합 위험 '+risks.filter(r=>r.id.startsWith('COR')).length+'건 · 누락된 근거는 양호 판정에서 제외합니다.';
  el('strip').innerHTML='<span><b>'+(mode==='LOCAL'?'내 파일':mode==='DEMO'?'가상 데이터':'가상 데이터 · 조치 후')+'</b> &nbsp; '+summary+'</span>'+
    (mode==='DEMO'?'<button id="next">조치 후 결과 비교 →</button>':old?'<button id="next">'+(diff?'현재 현황 보기':'전후 비교 보기')+' →</button>':'');
  if(el('next'))el('next').onclick=()=>{if(mode==='DEMO')loadData(review,demo,'REVIEW');selectTab(diff?'all':'diff')};
  const source=diff?changes:set;
  const filters=diff?['변경 전체','해결','신규','비교 불가']:['위험 전체',...levels,'모두'];
  const matches=(r,f)=>diff?(f==='변경 전체'||r.change===f):(f==='위험 전체'?r.level<3:f==='모두'||r.status===f);
  el('filters').innerHTML=filters.map(f=>'<button class="'+(filter===f?'on':'')+'" data-filter="'+f+'">'+f+' '+source.filter(r=>matches(r,f)).length+'</button>').join('');
  const q=el('query').value.trim().toLowerCase();
  visible=source.filter(r=>matches(r,filter)&&[r.title,label(r),r.group,r.asset,r.engine,r.id,r.evidence].join(' ').toLowerCase().includes(q));
  el('listTitle').textContent=diff?'변경 내역':'점검 결과';
  el('rows').innerHTML='<div class="row head"><span>'+(diff?'구분':'판정')+'</span><span>점검 항목</span><span>자산 / DBMS</span></div>'+
    (visible.length?visible.map((r,i)=>`<button class="row" data-row="${i}">${diff?'<span>'+r.change+'</span>':badge(r)}
      <span>${diff?r.title:label(r)}<small>${r.id} &nbsp; · &nbsp; ${diff?r.previous+' → '+r.current:r.group}</small></span>
      <span class="asset">${r.asset}<small>${r.engine}</small></span><span>›</span></button>`).join(''):'<div class="empty">조건에 맞는 항목이 없습니다.</div>');
  selectRow(0);
}
const evidence=s=>'<code>'+s.split('  ·  ').join('<br>')+'</code>';
function selectRow(i){

  const r=visible[i];
  document.querySelectorAll('[data-row]').forEach((b,j)=>b.classList.toggle('selected',i===j));
  el('detail').innerHTML=r?`<div class="stathead"><h2>판정 근거</h2>${r.change?'<b>'+r.change+'</b>':badge(r)}</div>
    <h3>${r.change?r.title:label(r)}</h3><small>${r.id} &nbsp; / &nbsp; ${r.asset} · ${r.engine}</small>
    ${r.change?'<h4>이전 · '+r.previous+'</h4>'+evidence(r.before)+'<h4>현재 · '+r.current+'</h4>'+evidence(r.after):'<h4>수집된 값</h4>'+evidence(r.evidence)}
    <h4>검토 및 검증</h4><p>${r.change==='비교 불가'?'두 파일의 자산 별칭, DB 종류와 수집 범위를 대조하세요.':r.advice}</p>
    <h4>위험 판정 조건</h4><p>${conditions[r.id]}</p>`:'<h2>판정 근거</h2><p>필터를 변경해 항목을 선택하세요.</p>';
}
function save(name,content){
  const link=document.createElement('a');
  link.href=URL.createObjectURL(new Blob([content],{type:'application/json'}));link.download=name;link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),5000);
}
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>{
  if(b.dataset.tab==='diff'&&mode==='DEMO')loadData(review,demo,'REVIEW');
  selectTab(b.dataset.tab);
});
el('filters').onclick=e=>{if(e.target.dataset.filter){filter=e.target.dataset.filter;render()}};
el('rows').onclick=e=>{const b=e.target.closest('[data-row]');if(b){selectRow(+b.dataset.row);if(innerWidth<=800)el('detail').scrollIntoView()}};
el('asset').onchange=render;el('query').oninput=render;
el('reset').onclick=()=>loadData(demo,review,'DEMO');
el('report').onclick=()=>{
  save('VP-LAB-report.json',JSON.stringify({source:mode,version:'0.1.0',exportedAt:new Date().toISOString(),
    results:data.map(r=>({...r,title:label(r),condition:conditions[r.id]})),changes:old&&mode!=='DEMO'?compare(old,data):null},null,2));
  el('message').textContent='전체 자산의 보고서를 생성했습니다. 공유 전 별칭과 근거 값을 확인하세요.';
};
el('sample').onclick=()=>save('demo.json',JSON.stringify(demo,null,2));
el('import').onclick=()=>{el('error').textContent='';el('prior').value=el('now').value='';el('upload').showModal()};
async function readDoc(file){
  if(!file||file.size>524288)throw Error('512 KiB 이하의 JSON 파일을 선택하세요.');
  let doc;try{doc=JSON.parse(await file.text())}catch{throw Error('JSON 문법을 확인하세요.')}
  return validate(doc);
}
el('analyze').onclick=async()=>{
  try{
    const current=await readDoc(el('now').files[0]),prior=el('prior').files[0];
    loadData(current,prior?await readDoc(prior):null,'LOCAL');
    el('now').value=el('prior').value='';el('upload').close();
  }catch(e){el('error').textContent=e.message}
};
loadData(demo,review,'DEMO');
