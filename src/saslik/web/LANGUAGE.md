# Shared Saslik language contract, version 1

English (`en`) is the default regardless of the browser or operating-system locale.
Czech (`cs`) is selectable in **Appearance → Language**. The language has its own
scope selector: shared with Saslik, or only this application. Pages without an
appearance dialog expose the language controls at the bottom of the page.
German and French are not advertised until their catalogs are available.

## Integration with another project

Load `saslik-language.js` before application scripts, with a stable project ID:

```html
<script src="/saslik-language.js" data-app="spider"></script>
<script src="/spider-translations.js"></script>
```

The project catalog registers translations against English source messages:

```js
SaslikI18n.register('spider', {cs: {'Open capture': 'Otevřít záznam'}});
button.textContent = SaslikI18n.t('Open capture');
status.textContent = SaslikI18n.t('Loaded {p0} files', {p0: count});
document.addEventListener('saslik:languagechange', render);
```

`get()` returns `{version, language, scope, app}`. `save('cs', 'shared')` changes the
shared preference; `save('en', 'local')` creates an application override; `inherit()`
removes that override. Unsupported preference values are rejected. Missing catalog
entries fall back to their English source. Catalogs load synchronously from local
assets, so there is no translation network request or internet dependency.

Applications on the **same origin** share `saslik.language.v1` in localStorage.
An override uses `saslik.language.v1.<app>`. Storage events update open tabs; a local
override remains in force until removed. Separate hosts or ports are separate
preferences, just as for appearance. Adding the runtime is an integration contract;
it does not translate a project's source strings or modify another repository.

The portal reloads its views when the language changes, so cached dialogs and API
responses use the same language. Other projects should rerender on the event.
The portal also stores its effective language in the non-sensitive
`saslik_language` cookie, and authenticated changes in its administrator profile.
The account endpoint is `POST /api/account/language`, with the usual session and
CSRF requirements. Language is validated independently of appearance.

## Authoring translations

- Python: `message('English source {p1}', p1=value)`. `Message` retains the key and
  parameters while remaining string-compatible. HTTP request context is isolated
  with ContextVar; a request never changes process-global locale. CLI commands may
  explicitly set `SASLIK_LANGUAGE=cs`; the default is English.
- Browser: `SaslikI18n.t('English source')` or a tagged
  `SaslikI18n.template` template. Existing HTML escaping of interpolated values must
  be retained. Translation catalogs are trusted shipped code, never user uploads.
- Static HTML marks owned text with `data-i18n-text='["English source"]'` and
  translated attributes with `data-i18n-attrs="title aria-label"`. Translation does
  not walk or mutate arbitrary user content, identifiers, editor contents or logs.
- Python catalogs live in `src/saslik/locales`; browser catalogs in
  `src/saslik/web/locales`. The English source is the fallback catalog.
- `python3 scripts/build_translations.py` regenerates the offline browser bundle.
  `--check` verifies that the committed bundle is current.

To add a language, supply both catalogs, register its code in the Python and
browser supported-language lists, add its native label to the language selector,
and translate the shared selector labels. Retain the same placeholder set and HTML
structure. Extend the catalog and integration tests before enabling the selector.

## Logs and external components

Saslik's own messages use English source strings. The operation log and file-log
viewer recognize cataloged Saslik messages and render them in the selected language,
including messages retained from the older Czech logs. Unknown output is preserved.
Raw third-party command output and the interactive Smithproxy/GDB terminals remain
the producing program's output; translating those requires that program's own
localization support. Protocol identifiers, URLs, paths, names and user data are
never translation keys in API objects.

## Verification

```sh
python -m unittest discover -s tests
node tests/test_language.cjs
python3 scripts/build_translations.py --check
```

Optional browser integration uses Playwright and a locally installed Chromium:
`node tests/test_language.cjs --browser`. `--playwright=/path/to/playwright` and
`--chromium=/path/to/chrome` select existing installations. It serves a disposable
local fixture, checks the actual portal and guides, multi-tab sharing, overrides,
and language persistence without touching a running lab.
