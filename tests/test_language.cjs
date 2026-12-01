/* Run: node tests/test_language.cjs [--browser]
 * Browser mode uses PLAYWRIGHT_MODULE or an installed playwright package.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const web = path.join(__dirname, '../src/saslik/web');
const runtime = fs.readFileSync(path.join(web, 'saslik-language.js'), 'utf8');
const {validatePreference, interpolate} = require(path.join(web, 'saslik-language.js'));
assert.deepEqual(validatePreference({version: 1, language: 'cs'}), {version: 1, language: 'cs'});
for (const language of ['de', 'fr', null, '<script>', '../cs']) {
  assert.throws(() => validatePreference({version: 1, language}));
}
assert.equal(interpolate('Workspace {p0}', {p0: '$& <sample>'}), 'Workspace $& <sample>');
function application(app, storage, cookie = '', blocked = false) {
  const listeners = {}, events = [];
  const document = {
    currentScript: {dataset: {app}}, cookie, documentElement: {}, readyState: 'loading',
    addEventListener() {}, dispatchEvent(event) {events.push(event);}
  };
  const context = {
    document, location: {protocol: 'https:'},
    localStorage: {
      getItem(key) {if (blocked) throw Error('blocked'); return storage.get(key) || null;},
      setItem(key, value) {if (blocked) throw Error('blocked'); storage.set(key, value);},
      removeItem(key) {if (blocked) throw Error('blocked'); storage.delete(key);}
    },
    window: {addEventListener(name, callback) {listeners[name] = callback;}},
    CustomEvent: class {constructor(type, options) {this.type = type;this.detail = options.detail;}}
  };
  vm.createContext(context);
  vm.runInContext(runtime, context);
  return {api: context.SaslikI18n, listeners, events, document};
}
const storage = new Map();
const portal = application('saslik', storage), project = application('spider', storage);
assert.equal(portal.api.get().language, 'en');
portal.api.save('cs');
project.listeners.storage({key: 'saslik.language.v1'});
assert.equal(project.api.get().language, 'cs');
project.api.save('en', 'local');
portal.api.save('en');portal.api.save('cs');
project.listeners.storage({key: 'saslik.language.v1'});
assert.equal(project.api.get().language, 'en');
assert.equal(application('spider', storage).api.get().language, 'en');
project.api.inherit();
assert.equal(project.api.get().language, 'cs');
project.api.register('spider', {cs: {'Hello {p0}': 'Ahoj {p0}'}});
assert.equal(project.api.t('Hello {p0}', {p0: 'test'}), 'Ahoj test');
assert.equal(project.api.t('Missing translation'), 'Missing translation');
const offline = application('spider', new Map(), '', true);
assert.equal(offline.api.save('cs'), false);
assert.equal(offline.api.get().language, 'cs');
const invalid = new Map([['saslik.language.v1', '{broken']]);
assert.equal(application('saslik', invalid).api.get().language, 'en');
storage.clear();project.listeners.storage({key: null});
assert.equal(project.api.get().language, 'en');
console.log('Language contract: OK');

async function browserTests() {
  const http = require('node:http');
  const modulePath = process.env.PLAYWRIGHT_MODULE || process.argv.find(arg => arg.startsWith('--playwright='))?.split('=')[1] || 'playwright';
  const {chromium} = require(modulePath);
  const errors = [];
  const server = http.createServer((request, response) => {
    const url = new URL(request.url, 'http://localhost');
    if (url.pathname.startsWith('/api/')) {
      const status = {state: 'idle', id: 0, lines: [], revision: 0, instance: 'default',
        services: {}, health: {}, endpoints: {}, workspaces: []};
      const value = url.pathname === '/api/status' ? status : url.pathname === '/api/session'
        ? {csrf: 'test', expires_in: 3600, session_remaining: 1000, instance: 'default', workspaces: [], templates: []}
        : url.pathname === '/api/connect' ? {items: [{kind: 'TRUST', title: 'Certificate Authority', url: '/connect/ca.pem'}, {kind: 'CLIENT', title: 'Skewer', url: '/api/skewer'}], downloads: [], running: false}
        : {};
      response.setHeader('Content-Type', 'application/json');response.end(JSON.stringify(value));return;
    }
    if (url.pathname === '/project.html') {
      response.setHeader('Content-Type', 'text/html');
      response.end('<html><head><script src="/saslik-language.js" data-app="spider"></script></head><body><p id="user">Settings</p></body></html>');return;
    }
    const name = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
    if (name.includes('..')) {response.writeHead(400).end();return;}
    const file = path.join(web, name);
    if (!fs.existsSync(file)) {response.writeHead(404).end();return;}
    const mime = {'.html':'text/html','.js':'text/javascript','.css':'text/css','.json':'application/json','.svg':'image/svg+xml','.png':'image/png'};
    response.setHeader('Content-Type', mime[path.extname(file)] || 'application/octet-stream');
    response.end(fs.readFileSync(file));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  let browser;
  try {
    const executablePath = process.argv.find(arg => arg.startsWith('--chromium='))?.split('=')[1];
    browser = await chromium.launch({headless: true, ...(executablePath ? {executablePath} : {})});
    const context = await browser.newContext({locale: 'cs-CZ', viewport: {width: 1440, height: 1000}});
    const page = await context.newPage();
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(origin);console.log('Browser: portal loaded');
    await page.waitForSelector('#saslik-language', {state: 'attached'});
    assert.equal(await page.locator('html').getAttribute('lang'), 'en');
    assert.equal(await page.locator('.hero h1').textContent(), 'Your whole lab.On a single skewer.');
    assert.equal(await page.locator('#saslik-appearance #saslik-language').count(), 1);
    await page.locator('#saslik-appearance-open').click();
    await page.locator('#saslik-language').selectOption('cs');console.log('Browser: Czech selected');
    await page.waitForFunction(() => document.documentElement.lang === 'cs');
    await page.waitForSelector('#saslik-language', {state: 'attached'});
    assert.equal(await page.locator('.hero h1').textContent(), 'Celý lab.Na jednu špejli.');
    await page.screenshot({path: '/tmp/saslik-i18n-cs.png'});
    // Starting an existing lab must not depend on its translated status label.
    for (const language of ['en', 'cs']) {
      await page.evaluate(language => SaslikI18n.save(language), language);
      await page.waitForFunction(language => document.documentElement.lang === language, language);
      await page.waitForSelector('#saslik-language', {state: 'attached'});
      for (const initialized of [true, false]) {
        const result = await page.evaluate(initialized => {
          const host = document.createElement('div');
          host.innerHTML = renderWorkspaceRow({name: 'lab3', selected: true, initialized, egress: 'nat', running: false}, false);
          document.body.appendChild(host);
          const originalAction = action, calls = [];
          action = name => calls.push(name);
          try {
            $('ignite').onclick();
            return {calls, wizard: $('workspace-create-dialog').open,
              initialized: host.firstElementChild.dataset.initialized};
          } finally {
            action = originalAction;
            $('workspace-create-dialog').close();
            host.remove();
          }
        }, initialized);
        assert.deepEqual(result, {calls: initialized ? ['start'] : [], wizard: !initialized, initialized: String(initialized)});
      }
    }

    const projectPage = await context.newPage();await projectPage.goto(origin + '/project.html');
    assert.equal(await projectPage.evaluate(() => SaslikI18n.get().language), 'cs');
    assert.equal(await projectPage.locator('#user').textContent(), 'Settings');
    await projectPage.evaluate(() => SaslikI18n.save('en', 'local'));
    await page.evaluate(() => SaslikI18n.save('en'));
    await page.waitForFunction(() => document.documentElement.lang === 'en');
    await page.evaluate(() => SaslikI18n.save('cs'));
    await page.waitForFunction(() => document.documentElement.lang === 'cs');
    assert.equal(await projectPage.evaluate(() => SaslikI18n.get().language), 'en');
    await projectPage.evaluate(() => SaslikI18n.inherit());
    assert.equal(await projectPage.evaluate(() => SaslikI18n.get().language), 'cs');
    for (const guide of ['meet_saslik','three_ways_in','inside_the_inspection','your_first_traffic']) {
      await page.goto(`${origin}/guides/${guide}/index.html`);
      await page.waitForSelector('#saslik-language', {state: 'attached'});
      assert.equal(await page.locator('html').getAttribute('lang'), 'cs');
      assert.ok(!(await page.title()).includes('guide'));
    }
    await page.goto(origin + '/connect.html');
    await page.waitForSelector('#saslik-language', {state: 'attached'});
    assert.equal(await page.locator('#step-progress').textContent(), 'Krok 1 ze 4');
    assert.deepEqual(errors, []);
    console.log('Browser language integration: OK');
  } finally {
    await browser?.close();server.closeAllConnections();await new Promise(resolve => server.close(resolve));
  }
}
if (process.argv.includes('--browser')) browserTests().catch(error => {console.error(error);process.exitCode = 1;});
