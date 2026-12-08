/* Deterministic DOM harness for the exact exclusion editor script. */
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');
(async()=>{
  const makeLink=dataset=>({dataset,events:{},addEventListener(n,f){this.events[n]=f;}});
  const editLink=makeLink({ruleIndex:'127',editRule:JSON.stringify({field:'subject',operator:'regex',pattern:'<synthetic>',case_sensitive:true})});
  const removeLink=makeLink({ruleIndex:'127',removeRule:'<synthetic>'});
  const cancel=makeLink({});
  const editFields=Object.fromEntries(['index','field','operator','pattern','case_sensitive'].map(k=>[k,{}]));
  const removeFields={index:{}};
  const dialog=(fields,dataset={})=>({open:false,dataset,showModal(){assert.equal(this.open,false);this.open=true;},close(){this.open=false;},
    querySelector(){return {elements:{namedItem:n=>fields[n]}};},querySelectorAll(){return [cancel];}});
  const edit=dialog(editFields),remove=dialog(removeFields),result=dialog({},{match:'Matches',noMatch:'No match',error:'Unable to test'});
  const previewButton={disabled:false,focused:0,focus(){this.focused++;}};
  const addButton={disabled:true};
  const draft={field:'subject',operator:'contains',pattern:'<synthetic>',sample:'Sample <synthetic>',case_sensitive:'1',token:'synthetic'};
  const draftControls=Object.values(draft).map(value=>({value,disabled:false}));
  const form={action:'https://example.test/a/synthetic/exclusions',elements:[...draftControls,previewButton,addButton],
    events:{},addEventListener(n,f){this.events[n]=f;},setAttribute(n,v){this[n]=v;},removeAttribute(n){delete this[n];}};
  const message={},removePattern={};
  const byId={'exclusion-edit-dialog':edit,'exclusion-remove-dialog':remove,'exclusion-preview-result':result,
    'exclusion-add-form':form,'exclusion-preview-button':previewButton,'exclusion-preview-message':message,'exclusion-remove-pattern':removePattern};
  const document={getElementById:id=>byId[id],querySelectorAll:s=>s==='[data-edit-rule]'?[editLink]:[removeLink]};
  let outcome='match',fail=false,calls=0;
  const ctx={document,AbortController,URLSearchParams,FormData:class {constructor(f){assert.equal(f,form);return Object.entries(draft);}},
    setTimeout:()=>1,clearTimeout:()=>{},fetch:async(url,opts)=>{
      calls++;assert.equal(url,form.action);assert.equal(opts.method,'POST');assert.equal(opts.headers.Accept,'application/json');
      assert.equal(opts.credentials,'same-origin');assert.equal(opts.redirect,'error');
      assert.equal(opts.body.get('action'),'preview');assert.equal(opts.body.get('sample'),draft.sample);
      assert.equal(opts.body.get('pattern'),draft.pattern);assert.equal(opts.body.get('token'),draft.token);
      assert.ok(draftControls.every(c=>c.disabled));if(fail)throw Error('synthetic');
      return {ok:true,headers:{get:()=> 'application/json'},json:async()=>({outcome})};
    }};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../static/exclusions.js'),'utf8'),ctx);
  const event=(submitter)=>({submitter,prevented:false,preventDefault(){this.prevented=true;}});
  let e=event();editLink.events.click(e);assert.ok(e.prevented&&edit.open);
  assert.equal(editFields.index.value,'127');assert.equal(editFields.pattern.value,'<synthetic>');assert.equal(editFields.case_sensitive.checked,true);
  editFields.pattern.value='unsaved';edit.close();editLink.events.click(event());assert.equal(editFields.pattern.value,'<synthetic>');edit.close();
  removeLink.events.click(event());assert.ok(remove.open);assert.equal(removeFields.index.value,'127');assert.equal(removePattern.textContent,'<synthetic>');remove.close();
  for(const [next,expected] of [['match','Matches'],['no-match','No match'],['error','Unable to test'],['unexpected','Unable to test']]){
    outcome=next;e=event(previewButton);await form.events.submit(e);
    assert.ok(e.prevented&&result.open);assert.equal(message.textContent,expected);
    assert.ok(draftControls.every((c,i)=>!c.disabled&&c.value===Object.values(draft)[i]));
    assert.equal(addButton.disabled,true);assert.equal(previewButton.disabled,false);result.close();
  }
  fail=true;await form.events.submit(event(previewButton));assert.equal(message.textContent,'Unable to test');result.close();
  e=event(addButton);await form.events.submit(e);assert.equal(e.prevented,false);assert.equal(calls,5);
  console.log('PASS exclusion modal edit/remove, preserved preview draft, outcomes and failure handling');
})().catch(err=>{console.error(err);process.exitCode=1;});
