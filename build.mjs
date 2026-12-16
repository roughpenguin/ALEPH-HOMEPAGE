import {build} from 'esbuild';
import {mkdirSync,copyFileSync} from 'node:fs';
mkdirSync('dist/server',{recursive:true});
await build({entryPoints:['browser.mjs'],bundle:true,format:'esm',outfile:'dist/browser.js'});
copyFileSync('dist/browser.js','dist/browser.txt');
await build({entryPoints:['worker.mjs'],bundle:true,format:'esm',platform:'neutral',mainFields:['module','main'],conditions:['workerd','browser'],loader:{'.html':'text','.txt':'text'},external:['node:*'],outfile:'dist/server/index.js'});
