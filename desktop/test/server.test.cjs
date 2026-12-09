'use strict';
const assert = require('node:assert/strict');
const { test } = require('node:test');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { safeConfig, createServer } = require('../server.cjs');

test('valida backend local y HTTPS remoto; rechaza otros destinos inseguros', () => {
  assert.equal(safeConfig('http://127.0.0.1:8000'), 'http://127.0.0.1:8000');
  assert.equal(safeConfig('https://soc.example.org'), 'https://soc.example.org');
  for(const bad of ['http://192.168.1.20:8000','file:///etc/passwd','https://user:pass@example.org','https://example.org/api','http://evil.com']) {
    assert.throws(() => safeConfig(bad));
  }
});

test('sirve frontend y proxy sin abrir archivos arbitrarios ni aceptar orígenes ajenos', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cs-desktop-'));
  fs.mkdirSync(path.join(dir, 'assets'));
  fs.writeFileSync(path.join(dir,'index.html'),'<h1>CyberShield</h1>');
  fs.writeFileSync(path.join(dir,'assets','index-abc.js'),'console.log(1);');
  const backend = http.createServer((req,res)=>{res.setHeader('Content-Type','application/json');res.end(JSON.stringify({path:req.url,method:req.method}));});
  await new Promise(resolve=>backend.listen(0,'127.0.0.1',resolve));
  const endpoint='http://127.0.0.1:'+backend.address().port;
  const site=createServer({rendererDir:dir,getBackendUrl:()=>endpoint,port:0});
  const origin=await site.listen();
  try {
    let r=await fetch(origin+'/');assert.equal(r.status,200);assert.match(await r.text(),/CyberShield/);
    r=await fetch(origin+'/assets/index-abc.js');assert.equal(r.status,200);
    r=await fetch(origin+'/../../etc/passwd');assert.equal(r.status,404);
    r=await fetch(origin+'/health');assert.equal(r.status,200);assert.equal((await r.json()).path,'/health');
    r=await fetch(origin+'/intelligence/code-review/zip?test=1');assert.equal((await r.json()).path,'/intelligence/code-review/zip?test=1');
    r=await fetch(origin+'/events',{method:'POST',headers:{Origin:'https://malicioso.example'},body:'{}'});assert.equal(r.status,403);
    r=await fetch(origin+'/unknown');assert.equal(r.status,404);
  } finally {
    await site.close();await new Promise(resolve=>backend.close(resolve));fs.rmSync(dir,{force:true,recursive:true});
  }
});
