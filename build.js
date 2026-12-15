'use strict';
const fs=require('node:fs');
const read=path=>fs.readFileSync(path,'utf8');
const icon='data:image/svg+xml;base64,'+fs.readFileSync('vp-lab.svg').toString('base64');
const html=read('template.html').replaceAll('{{VP_ICON}}',icon).replace('/*CSS*/',()=>read('style.css'))
.replace('/*JS*/',()=>[read('core.js'),"const demo="+read('demo.json')+";const review="+read('review.json')+";",read('ui.js')].join('\n'));
fs.writeFileSync('index.html',html);
