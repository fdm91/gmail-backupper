/* Exercise the actual polling script with a deterministic DOM/fetch/timer harness. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

(async () => {
  const listeners = {}, windowListeners = {}, timers = new Map();
  let sequence = 0, calls = 0, value = '8', responseType = 'basic';
  const current = {dataset:{live:'metrics'},innerHTML:'0',replaceChildren(...nodes){this.innerHTML=nodes.join('');}};
  const page = {dataset:{livePage:'dashboard/a/'+'a'.repeat(32)},querySelectorAll:()=>[current]};
  const status = {textContent:'',dataset:{lang:'it',expired:'Sessione scaduta',updated:'Ultimo aggiornamento:',unavailable:'Aggiornamento non disponibile',active:'Aggiornamento automatico attivo'}};
  const document = {hidden:false,querySelector:s=>s==='[data-live-page]'?page:status,importNode:x=>x,
    addEventListener:(name,fn)=>listeners[name]=fn};
  const window = {location:{href:'https://backup.example.net/a/'+'a'.repeat(32)+'/'},addEventListener:(name,fn)=>windowListeners[name]=fn};
  const ctx = {document,window,AbortController,Date,
    setTimeout:(fn,delay)=>{const id=++sequence;timers.set(id,{fn,delay});return id;},clearTimeout:id=>timers.delete(id),
    DOMParser:class {parseFromString(){return {querySelector:()=>({dataset:page.dataset,querySelectorAll:()=>[{dataset:current.dataset,innerHTML:value,childNodes:[value]}]})};}},
    fetch:async (url,options)=>{calls++;assert.equal(url,window.location.href);assert.equal(options.headers['X-GB-Live'],'1');assert.equal(options.credentials,'same-origin');assert.equal(options.redirect,'manual');return {type:responseType,status:200,ok:true,text:async()=>'<html></html>'};}
  };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../static/live.js'),'utf8'),ctx);
  async function tick(){const entry=[...timers].find(([,v])=>v.delay===4000);assert.ok(entry);timers.delete(entry[0]);await entry[1].fn();}
  await tick();assert.equal(current.innerHTML,'8');assert.equal(calls,1);assert.match(status.textContent,/Ultimo aggiornamento/);
  value='19';await tick();assert.equal(current.innerHTML,'19');assert.equal(calls,2);
  document.hidden=true;listeners.visibilitychange();assert.equal(timers.size,0);
  document.hidden=false;value='23';listeners.visibilitychange();await new Promise(r=>setImmediate(r));assert.equal(current.innerHTML,'23');
  responseType='opaqueredirect';await tick();assert.match(status.textContent,/Sessione scaduta/);assert.equal(timers.size,0);
  windowListeners.pageshow({persisted:true});assert.equal(timers.size,1);
  listeners.submit();assert.equal(timers.size,0);
  console.log('PASS polling refresh, account-scoped URL, hidden tab, session expiry and submit stop');
})().catch(err=>{console.error(err);process.exitCode=1;});
