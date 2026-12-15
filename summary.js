'use strict';
// Only built-in policy titles and counts cross this boundary. No raw snapshot.
function aggregate(rows) {
  const counts = new Map();
  for(const row of rows) {
    if(row.level===3) continue;
    const label=row.status+' / '+row.id+' / '+row.title;
    counts.set(label,(counts.get(label)||0)+1);
  }
  return Object.fromEntries(counts);
}
async function summarize(rows, provider, model, send=fetch) {
  if(!model||!/^[a-z0-9_.:/-]{1,120}$/i.test(model)) throw Error('모델 이름을 지정하세요.');
  const prompt='다음은 정책 규칙별 건수입니다. 중복 위험과 미확인을 구분해 한국어로 점검 우선순위와 검증 계획을 5줄 이내로 요약하세요. 침해나 CVE를 단정하지 말고 명령어를 작성하지 마세요. '+JSON.stringify(aggregate(rows));
  const messages=[{role:'user',content:prompt}];
  const headers={'Content-Type':'application/json'};
  let url,body,read;
  if(provider==='ollama'){
    url='http://127.0.0.1:11434/api/chat';
    body={model,messages,stream:false};
    read=x=>x.message?.content;
  }else if(provider==='openai'){
    if(!process.env.OPENAI_API_KEY) throw Error('OPENAI_API_KEY가 필요합니다.');
    headers.Authorization='Bearer '+process.env.OPENAI_API_KEY;
    url='https://api.openai.com/v1/responses';
    body={model,input:prompt,store:false,max_output_tokens:1200};
    read=x=>x.output?.flatMap(m=>m.content||[]).filter(c=>c.type==='output_text').map(c=>c.text).join('\n');
  }else if(provider==='claude'){
    if(!process.env.ANTHROPIC_API_KEY) throw Error('ANTHROPIC_API_KEY가 필요합니다.');
    headers['x-api-key']=process.env.ANTHROPIC_API_KEY;
    headers['anthropic-version']='2023-06-01';
    url='https://api.anthropic.com/v1/messages';
    body={model,messages,max_tokens:800};
    read=x=>x.content?.filter(c=>c.type==='text').map(c=>c.text).join('\n');
  }else throw Error('지원하지 않는 모델 공급자입니다.');
  const res=await send(url,{method:'POST',headers,body:JSON.stringify(body),redirect:'error',signal:AbortSignal.timeout(60000)});
  if(!res.ok)throw Error('AI 응답 실패 HTTP '+res.status);
  const s=read(await res.json());
  if(typeof s!=='string'||!s.trim()) throw Error('AI 요약이 비어 있습니다.');
  return s.replace(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/g,'').slice(0,4000);
}
module.exports={aggregate,summarize};
