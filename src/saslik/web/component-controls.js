// Component-specific settings belong to the workspace selected when opened.
(() => {
  const configurableComponents = new Set(['gretom', 'lored']);
  const dialog = document.createElement('dialog');
  dialog.className = 'component-control';
  dialog.id = 'component-control';
  dialog.setAttribute('aria-labelledby', 'component-control-title');
  dialog.innerHTML = SaslikI18n.template`<form><header><div><small id="component-control-workspace"></small><h2 id="component-control-title"></h2></div><button type="button" data-close aria-label="Close">×</button></header><div data-fields></div><p data-message role="status"></p><footer><small data-note></small><button type="submit">Save settings</button></footer></form>`;
  document.body.append(dialog);
  const form = dialog.querySelector('form');
  const fields = dialog.querySelector('[data-fields]');
  const message = dialog.querySelector('[data-message]');
  const save = dialog.querySelector('[type=submit]');
  let context = null;
  let requestId = 0;
  let busy = false;
  dialog.querySelector('[data-close]').onclick = () => dialog.close();
  dialog.addEventListener('close', () => { requestId++; context = null; });

  const formatBytes = value => {
    if (!value) return '0 B';
    const units = ['B', 'KiB', 'MiB', 'GiB'];
    const rank = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1);
    return `${(value / 1024 ** rank).toFixed(rank ? 1 : 0)} ${units[rank]}`;
  };

  async function loadLored(selected, request) {
    fields.replaceChildren();
    message.textContent = SaslikI18n.t("Loading database status…");
    const response = await fetch(`/api/workspace/lored?workspace=${encodeURIComponent(selected.workspace)}`, {cache: 'no-store'});
    const data = await response.json();
    if (request !== requestId) return;
    if (!response.ok) throw new Error(data.error || SaslikI18n.t("Cannot load Lored status."));
    const status = document.createElement('section');
    status.className = 'lored-collection-status';
    const created = data.available && data.created_at ? new Date(data.created_at).toLocaleString(SaslikI18n.get().language) : SaslikI18n.t("database has not been created yet");
    status.innerHTML = SaslikI18n.template`<dl><div><dt>Resulting lore-pack</dt><dd>${created}</dd></div><div><dt>Size / outputs</dt><dd>${formatBytes(data.size)} · ${Number(data.generated_files || 0)} files</dd></div><div><dt>Collection cache</dt><dd>${Number(data.collection_cache_files || 0)} files</dd></div><div><dt>IPinfo cache</dt><dd>${Number(data.ipinfo_cache_files || 0)} files</dd></div></dl><div class="lored-collection-actions"><button type="button" data-lored-clear>Clear cache</button><button type="button" class="primary" data-lored-refresh>Update data</button></div>`;
    fields.append(status);
    const clear = status.querySelector('[data-lored-clear]');
    const refreshButton = status.querySelector('[data-lored-refresh]');
    clear.onclick = async () => {
      if (!confirm(SaslikI18n.t("Remove the resulting lore-pack and both Lored caches?\n\nThe IPinfo token will be preserved."))) return;
      clear.disabled = refreshButton.disabled = true;
      message.textContent = SaslikI18n.t("Clearing derived data…");
      try {
        const result = await post('/api/workspace/lored', {workspace: selected.workspace, operation: 'clear'});
        const value = await result.json();
        if (!result.ok) throw new Error(value.error || SaslikI18n.t("Cannot clear cache."));
        if (request === requestId) await loadLored(selected, request);
      } catch (error) {
        if (request === requestId) { message.textContent = error.message; clear.disabled = refreshButton.disabled = false; }
      }
    };
    refreshButton.onclick = async () => {
      clear.disabled = refreshButton.disabled = true;
      message.textContent = SaslikI18n.t("Starting update…");
      try {
        const result = await post('/api/workspace/lored', {workspace: selected.workspace, operation: 'refresh'});
        const value = await result.json();
        if (!result.ok) throw new Error(value.error || SaslikI18n.t("Cannot start update."));
        dialog.close();
        $('log-source').value = 'operation';
        lastRevision = -1;
        $('log-state').className = 'running';
        showTab('logs');
        toast(SaslikI18n.t("Lored: database update is running in the background"));
        await refresh();
      } catch (error) {
        if (request === requestId) { message.textContent = error.message; clear.disabled = refreshButton.disabled = false; }
      }
    };
    message.textContent = '';
    dialog.querySelector('[data-note]').textContent = SaslikI18n.t("Cleanup does not remove the IPinfo token. Updating creates a new pack and restarts only Lored.");
  }

  async function openPanel(component, label) {
    if (busy || !settingsWorkspace) return;
    const request = ++requestId;
    context = {workspace: settingsWorkspace, component};
    const selected = context;
    fields.replaceChildren();
    message.textContent = '';
    save.hidden = true;
    save.disabled = true;
    dialog.querySelector('[data-note]').textContent = '';
    dialog.querySelector('#component-control-title').textContent = label;
    dialog.querySelector('#component-control-workspace').textContent = `Workspace: ${selected.workspace}`;
    dialog.showModal();
    if (component === 'lored') {
      try { await loadLored(selected, request); }
      catch (error) { if (request === requestId) message.textContent = error.message; }
      return;
    }
    if (component !== 'gretom') {
      message.textContent = SaslikI18n.t("This component has no settings of its own yet.");
      return;
    }
    message.textContent = SaslikI18n.t("Loading settings…");
    try {
      const response = await fetch(`/api/workspace/settings?workspace=${encodeURIComponent(selected.workspace)}`, {cache: 'no-store'});
      const data = await response.json();
      if (request !== requestId) return;
      if (!response.ok) throw new Error(data.error || SaslikI18n.t("Cannot load settings."));
      const settings = Object.entries(data.settings || {}).filter(([, definition]) => definition.component === component);
      if (!settings.length) throw new Error(SaslikI18n.t("Gretom settings are unavailable. Reload the Saslik backend."));
      for (const [key, definition] of settings) {
        const row = document.createElement('label');
        const title = document.createElement('span');
        title.textContent = definition.label;
        const input = document.createElement('input');
        input.name = key;
        input.type = typeof definition.value === 'boolean' ? 'checkbox' : definition.kind === 'integer' ? 'number' : 'text';
        if (input.type === 'checkbox') { input.checked = definition.value; row.className = 'control-toggle'; }
        else {
          input.value = definition.value;
          input.required = true;
          if (input.type === 'number') { input.min = definition.min; input.max = definition.max; input.step = 1; }
          else {
            input.maxLength = definition.kind === 'prefix' ? 48 : 15;
            input.pattern = definition.kind === 'prefix' ? '[A-Za-z0-9][A-Za-z0-9_\\-]{0,47}' : '[A-Za-z0-9][A-Za-z0-9_.:\\-]{0,14}';
            input.spellcheck = false;
          }
        }
        row.append(title, input);
        if (definition.description) { const hint = document.createElement('small'); hint.textContent = definition.description; row.append(hint); }
        fields.append(row);
      }
      message.textContent = '';
      dialog.querySelector('[data-note]').textContent = SaslikI18n.t("Saved values apply on the next Gretom start or update.");
      save.hidden = false;
      save.disabled = false;
    } catch (error) { if (request === requestId) message.textContent = error.message; }
  }

  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (!context || busy || save.disabled || !form.reportValidity()) return;
    const selected = context;
    const request = requestId;
    const settings = {};
    for (const input of fields.querySelectorAll('input')) {
      settings[input.name] = input.type === 'checkbox' ? input.checked : input.type === 'number' ? Number(input.value) : input.value;
    }
    busy = true;
    save.disabled = true;
    try {
      const response = await post('/api/workspace/settings', {workspace: selected.workspace, settings});
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || SaslikI18n.t("Cannot save settings."));
      if (request === requestId) message.textContent = SaslikI18n.t("Settings saved. They apply on the next Gretom start.");
    } catch (error) { if (request === requestId) message.textContent = error.message; }
    finally { busy = false; if (request === requestId) save.disabled = false; }
  });

  document.querySelectorAll('#component-table .component-row').forEach(row => {
    const component = row.dataset.component || (row.classList.contains('saslik-version-row') ? 'saslik' : 'pcap-storage');
    if (!configurableComponents.has(component)) return;
    const title = row.querySelector('strong');
    const label = title.childNodes[0].textContent.trim();
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'component-control-open';
    button.dataset.componentControl = component;
    button.textContent = '⚙';
    button.title = SaslikI18n.template`Settings ${label}`;
    button.setAttribute('aria-label', SaslikI18n.template`Settings ${label}`);
    button.onclick = () => openPanel(component, label);
    const actions = row.querySelector('.component-actions') || row.lastElementChild;
    actions.classList.add('component-actions');
    actions.append(button);
  });
})();
