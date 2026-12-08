/* Native, account-local rule dialogs and read-only preview. No HTML injection. */
(() => {
  const edit = document.getElementById('exclusion-edit-dialog');
  const remove = document.getElementById('exclusion-remove-dialog');
  const result = document.getElementById('exclusion-preview-result');
  const form = document.getElementById('exclusion-add-form');
  const previewButton = document.getElementById('exclusion-preview-button');
  if (!edit || !remove || !result || !form || !previewButton ||
      typeof edit.showModal !== 'function') return;
  const open = dialog => {
    if (dialog.open) dialog.close();
    dialog.showModal();
  };
  for (const dialog of [edit, remove, result]) {
    if (dialog.open) open(dialog);
    dialog.querySelectorAll('[data-close-dialog]').forEach(link => {
      link.addEventListener('click', event => { event.preventDefault(); dialog.close(); });
    });
  }
  document.querySelectorAll('[data-edit-rule]').forEach(link => {
    link.addEventListener('click', event => {
      const rule = JSON.parse(link.dataset.editRule);
      const fields = edit.querySelector('form').elements;
      fields.namedItem('index').value = link.dataset.ruleIndex;
      for (const name of ['field','operator','pattern']) fields.namedItem(name).value = rule[name];
      fields.namedItem('case_sensitive').checked = rule.case_sensitive;
      event.preventDefault();
      open(edit);
    });
  });
  document.querySelectorAll('[data-remove-rule]').forEach(link => {
    link.addEventListener('click', event => {
      remove.querySelector('form').elements.namedItem('index').value = link.dataset.ruleIndex;
      document.getElementById('exclusion-remove-pattern').textContent = link.dataset.removeRule;
      event.preventDefault();
      open(remove);
    });
  });
  if (typeof fetch !== 'function' || typeof AbortController !== 'function') return;
  form.addEventListener('submit', async event => {
    if (event.submitter !== previewButton) return;
    event.preventDefault();
    const data = new URLSearchParams(new FormData(form));
    data.set('action','preview');
    const controls = Array.from(form.elements).filter(element => !element.disabled);
    for (const control of controls) control.disabled = true;
    form.setAttribute('aria-busy','true');
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    let outcome = 'error';
    try {
      const response = await fetch(form.action,{method:'POST',body:data,
        headers:{Accept:'application/json'},credentials:'same-origin',
        redirect:'error',cache:'no-store',signal:controller.signal});
      if (response.ok && response.headers.get('content-type').includes('application/json')) {
        const payload = await response.json();
        if (['match','no-match','error'].includes(payload.outcome)) outcome=payload.outcome;
      }
    } catch (_) {
      // The localised error dialog is also used for timeout, auth or network failure.
    } finally {
      clearTimeout(timer);
      for (const control of controls) control.disabled = false;
      form.removeAttribute('aria-busy');
    }
    const message = outcome==='match' ? result.dataset.match :
      outcome==='no-match' ? result.dataset.noMatch : result.dataset.error;
    document.getElementById('exclusion-preview-message').textContent=message;
    result.dataset.outcome=outcome;
    previewButton.focus();
    open(result);
  });
})();
