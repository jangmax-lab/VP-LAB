'use strict';
const fs=require('node:fs');
const {audit,compare}=require('./core');
const {summarize,aggregate}=require('./summary');
function load(file){
  if(fs.statSync(file).size>524288) throw Error('파일 크기 제한은 512 KiB입니다.');
  let doc;
  try{doc=JSON.parse(fs.readFileSync(file,'utf8').replace(/^\uFEFF/,''))}catch{throw Error('JSON을 읽을 수 없습니다.')}
  return audit(doc);
}
async function run([cmd,file,opt,model,...rest]){
  if(!file||rest.length)throw Error('사용법은 README.md를 확인하세요.');
  const rows=load(file);
  if(cmd==='summary'&&opt&&model) return console.log(await summarize(rows,opt,model));
  let output;
  if(cmd==='audit'&&!opt)output=rows;
  else if(cmd==='compare'&&opt&&!model)output=compare(rows,load(opt));
  else if(cmd==='payload'&&!opt) output=aggregate(rows);
  else if(cmd==='check'&&!opt){
    output=aggregate(rows);
    process.exitCode=rows.some(r=>r.level<2)?2:rows.some(r=>r.level===4)?3:0;
  }else throw Error('지원하지 않는 인수입니다.');
  console.log(JSON.stringify(output,null,2));
}
run(process.argv.slice(2)).catch(e=>{console.error(e.code||e.message);process.exitCode=1});
