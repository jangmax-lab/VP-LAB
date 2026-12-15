'use strict';
const fs=require('node:fs');
const read=path=>fs.readFileSync(path,'utf8');
const html=read('template.html').replace('/*CSS*/',()=>read('style.css'))
.replace('/*JS*/',()=>[read('core.js'),"const demo="+read('demo.json')+";const review="+read('review.json')+";",read('ui.js')].join('\n'));
fs.writeFileSync('index.html',html);
