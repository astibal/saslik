import concurrent.futures
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from saslik.i18n import (catalog, current_language, language_context, localize,
                         localize_log, message, normalize_language, validate_catalog)
from saslik.portal_auth import (ensure_portal_credentials, portal_language,
                                record_portal_login, set_portal_appearance,
                                set_portal_language, set_portal_password)


class TranslationTests(unittest.TestCase):
    def test_default_and_unsupported_language_are_english(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual('en', current_language())
        for value in ('de', 'fr', '../../cs', None, {}, 'cs-CZ'):
            self.assertEqual('en', normalize_language(value))

    def test_catalogs_preserve_parameters(self):
        validate_catalog(catalog('cs'))
        web = Path(__file__).resolve().parents[1] / 'src/saslik/web/locales/cs.json'
        validate_catalog(json.loads(web.read_text()))

    def test_request_languages_are_isolated(self):
        def render(language):
            with language_context(language):
                return str(message('Workspace already exists: {p1}', p1='lab-cs'))
        with concurrent.futures.ThreadPoolExecutor() as pool:
            values = list(pool.map(render, ['en', 'cs'] * 20))
        self.assertEqual(['Workspace already exists: lab-cs',
                          'Workspace už existuje: lab-cs'] * 20, values)
        self.assertEqual('en', current_language())

    def test_only_owned_messages_are_translated_in_api_objects(self):
        value = {'state': 'running', 'user_text': 'Unknown action.',
                 'error': message('Unknown action.'),
                 'parameters': [message('Workspace already exists: {p1}', p1='<lab>')]}
        translated = localize(value, 'cs')
        self.assertEqual('running', translated['state'])
        self.assertEqual('Unknown action.', translated['user_text'])
        self.assertEqual('Neznámá akce.', translated['error'])
        self.assertEqual(['Workspace už existuje: <lab>'], translated['parameters'])

    def test_logs_render_both_languages_and_keep_external_output(self):
        english = 'Workspace already exists: test\nexternal error 123\n'
        czech = 'Workspace už existuje: test\nexternal error 123\n'
        self.assertEqual(czech, localize_log(english, 'cs'))
        self.assertEqual(english, localize_log(czech, 'en'))
        self.assertEqual('running', localize_log('running', 'cs'))

    def test_language_survives_profile_updates(self):
        with tempfile.TemporaryDirectory() as directory:
            _, _, path = ensure_portal_credentials(Path(directory))
            self.assertEqual('en', portal_language(path))
            set_portal_language(path, 'cs')
            set_portal_password(path, 'correct horse battery')
            set_portal_appearance(path, {'palette': 'grill', 'mode': 'dark'})
            record_portal_login(path)
            self.assertEqual('cs', portal_language(path))
            self.assertTrue(json.loads(path.read_text())['password']['digest'])
            for invalid in ('fr', None, {}, '<script>'):
                with self.assertRaises(ValueError):
                    set_portal_language(path, invalid)
            self.assertEqual('cs', portal_language(path))

    def test_composed_errors_keep_translation_metadata(self):
        with language_context('cs'):
            value = message('Missing runtime components: ') + 'smithproxy'
            self.assertEqual('Chybí runtime komponenty: smithproxy', str(value))
            self.assertEqual('prefix: Chybí runtime komponenty: smithproxy', str('prefix: ' + value))

    def test_login_markup_preserves_user_attributes_and_escapes_translation(self):
        from saslik.i18n import localize_markup
        source = '<label>Password<input value="Password"></label><script>const x="Password";</script>'
        translated = localize_markup(source, 'cs')
        self.assertIn('<label>Heslo<input value="Password">', translated)
        self.assertIn('<script>const x="Password";</script>', translated)
