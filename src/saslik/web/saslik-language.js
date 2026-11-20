/* Shared Saslik language contract v1. See LANGUAGE.md. No network dependency. */
(() => {
  'use strict';
  const languageNames = {en: 'English', cs: 'Čeština'};
  const supported = Object.keys(languageNames);
  const controlCatalog = {cs: {
    'Language': 'Jazyk', 'Language scope': 'Rozsah jazyka',
    'Shared Saslik language': 'Společný jazyk Šašlíku',
    'Only this application': 'Jen tato aplikace'
  }};
  const key = 'saslik.language.v1';
  function validatePreference(value) {
    const valid = value && value.version === 1 && supported.includes(value.language);
    if (!valid) throw new Error('Invalid language preference');
    return {version: 1, language: value.language};
  }
  function interpolate(source, parameters = {}) {
    return source.replace(/\{(p\d+)\}/g, (match, name) =>
      Object.hasOwn(parameters, name) ? String(parameters[name]) : match);
  }
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {validatePreference, interpolate, supported};
    return;
  }
  const app = document.currentScript?.dataset.app || 'saslik';
  const localKey = `${key}.${app}`;
  const initial = {version: 1, language: 'en'};
  const catalogs = new Map();
  const read = name => {
    try {
      const value = localStorage.getItem(name);
      return value ? validatePreference(JSON.parse(value)) : null;
    } catch { return null; }
  };
  const cookieLanguage = () => {
    const value = document.cookie.split(';').map(part => part.trim())
      .find(part => part.startsWith('saslik_language='))?.slice('saslik_language='.length);
    return supported.includes(value) ? {version: 1, language: value} : null;
  };
  let own = read(localKey);
  let shared = (app === 'saslik' ? cookieLanguage() : null) || read(key) || initial;
  let current = (own || shared).language;
  function t(source, parameters = {}, namespace = app) {
    const translated = catalogs.get(namespace)?.[current]?.[source]
      ?? catalogs.get('saslik')?.[current]?.[source] ?? controlCatalog[current]?.[source];
    return interpolate(typeof translated === 'string' ? translated : source, parameters);
  }
  function template(strings, ...values) {
    const source = strings.reduce((text, part, index) =>
      text + part + (index < values.length ? `{p${index}}` : ''), '');
    return t(source, Object.fromEntries(values.map((value, index) => [`p${index}`, value])));
  }
  function register(namespace, translations) {
    catalogs.set(namespace, translations);
  }
  function persistCookie() {
    // Only the portal writes its effective language. Project overrides remain local.
    if (app !== 'saslik') return;
    const secure = location.protocol === 'https:' ? '; Secure' : '';
    document.cookie = `saslik_language=${current}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`;
  }
  function apply() {
    const previous = current;
    current = (own || shared).language;
    document.documentElement.lang = current;
    persistCookie();
    if (previous !== current) {
      document.dispatchEvent(new CustomEvent('saslik:languagechange', {
        detail: {version: 1, language: current, scope: own ? 'local' : 'shared', app}
      }));
    }
  }
  function save(language, scope = own ? 'local' : 'shared') {
    const preference = validatePreference({version: 1, language});
    if (!['local', 'shared'].includes(scope)) throw new Error('Invalid language scope');
    if (scope === 'local') own = preference;
    else { shared = preference; own = null; }
    let persisted = true;
    try {
      if (own) localStorage.setItem(localKey, JSON.stringify(own));
      else {
        localStorage.removeItem(localKey);
        localStorage.setItem(key, JSON.stringify(shared));
      }
    } catch { persisted = false; }
    apply();
    return persisted;
  }
  function inherit() {
    own = null;
    try { localStorage.removeItem(localKey); } catch { /* Current tab still works. */ }
    shared = read(key) || shared;
    apply();
  }
  function translatePage(root = document) {
    // Translate explicit source annotations only, never arbitrary user data.
    for (const element of root.querySelectorAll('[data-i18n-text]')) {
      const sources = JSON.parse(element.dataset.i18nText);
      for (const node of element.childNodes) {
        if (node.nodeType !== Node.TEXT_NODE) continue;
        const source = sources.find(value => value === node.nodeValue ||
          [...catalogs.values()].some(languages => Object.values(languages).some(messages =>
            messages[value] === node.nodeValue)));
        if (source !== undefined) node.nodeValue = t(source);
      }
    }
    for (const element of root.querySelectorAll('[data-i18n-attrs]')) {
      for (const attribute of element.dataset.i18nAttrs.split(' ')) {
        element.setAttribute(attribute, t(element.getAttribute(attribute)));
      }
    }
  }

  function ui() {
    translatePage();
    const labels = {language: t('Language'), shared: t('Shared Saslik language'),
      local: t('Only this application')};
    const sheet = document.querySelector('link[data-saslik-theme]')?.sheet;
    if (sheet) {
      const index = sheet.insertRule(':root {}', sheet.cssRules.length);
      sheet.cssRules[index].style.setProperty('--saslik-show-label', JSON.stringify(t('Show')));
      sheet.cssRules[index].style.setProperty('--saslik-hide-label', JSON.stringify(t('Hide')));
    }
    const host = document.querySelector('#saslik-appearance') || document.body;
    const box = document.createElement('div');
    box.className = 'saslik-language-controls';
    const label = document.createElement('label');
    label.textContent = labels.language;
    const language = document.createElement('select');
    language.id = 'saslik-language';
    for (const [code, name] of Object.entries(languageNames)) language.add(new Option(name, code));
    language.value = current;
    label.append(language);
    const scopeLabel = document.createElement('label');
    scopeLabel.textContent = t('Language scope');
    const scope = document.createElement('select');
    scope.id = 'saslik-language-scope';
    scope.add(new Option(labels.shared, 'shared'));
    scope.add(new Option(labels.local, 'local'));
    scope.value = own ? 'local' : 'shared';
    scopeLabel.append(scope);
    box.append(label, scopeLabel);
    host.append(box);
    language.onchange = async () => {
      const selected = language.value;
      if (app === 'saslik' && location.pathname !== '/login') {
        try {
          const session = await fetch('/api/session', {cache: 'no-store'});
          if (session.ok) {
            const value = await session.json();
            await fetch('/api/account/language', {
              method: 'POST', headers: {'Content-Type': 'application/json', 'X-Saslik-CSRF': value.csrf},
              body: JSON.stringify({language: selected})
            });
          }
        } catch { /* Browser preference remains usable while offline. */ }
      }
      save(selected, scope.value);
    };
    scope.onchange = () => scope.value === 'shared' ? inherit() : save(current, 'local');
    document.addEventListener('saslik:languagechange', () => {
      language.value = current;
      scope.value = own ? 'local' : 'shared';
      label.firstChild.textContent = t('Language');
      scopeLabel.firstChild.textContent = t('Language scope');
      scope.options[0].textContent = t('Shared Saslik language');
      scope.options[1].textContent = t('Only this application');
    });
    // Reload the portal's views so cached labels, dialogs and API responses agree.
    // Integrating projects may subscribe and rerender instead.
    if (app === 'saslik') document.addEventListener('saslik:languagechange', () => {
      const persisted = (read(localKey) || read(key))?.language === current ||
        cookieLanguage()?.language === current;
      if (persisted) location.reload();
      else translatePage();
    });
  }
  window.addEventListener('storage', event => {
    if (event.key === key || event.key === localKey || event.key === null) {
      shared = read(key) || initial;
      own = read(localKey);
      apply();
    }
  });
  window.addEventListener('pageshow', () => {
    shared = read(key) || shared;
    own = read(localKey);
    apply();
  });
  globalThis.SaslikI18n = {
    t, template, register, save, inherit, translatePage, validatePreference,
    get: () => ({version: 1, language: current, scope: own ? 'local' : 'shared', app}),
    supported: [...supported]
  };
  apply();
  // Theme creates its dialog on DOMContentLoaded; append controls after it.
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => setTimeout(ui, 0), {once: true});
  else setTimeout(ui, 0);
})();
