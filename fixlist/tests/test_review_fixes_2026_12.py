"""Fixes from the December 2026 code review: helpers' text inside the
analyzer's <script>, renaming another helper's log, a junk X-Forwarded-For
on the public share pages, settings that fail closed on Railway, whole-log
regex rules on re2, and whole_log in the twin-rule lookup."""

import json
import os
import subprocess
import sys
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase, TestCase
from django.urls import reverse

from .. import regex_engine
from ..analyzer import _index_rules, _new_buckets
from ..models import AccessLog, ClassificationRule, Fixlist, FixlistSnippet
from ..rule_utils import CONFLICT_ACTION_UPDATE_EXISTING, _apply_conflict_resolutions
from ..views.utils import script_json
from .factories import make_uploaded_log, make_user

PAYLOAD = '</script><script>alert(1)</script>'


class ScriptJsonTests(SimpleTestCase):
    def test_it_cannot_close_the_script(self):
        out = script_json({'content': PAYLOAD, 'amp': 'a & b'})
        self.assertNotIn('<', out)
        self.assertNotIn('>', out)
        self.assertNotIn('&', out)
        self.assertEqual(json.loads(out), {'content': PAYLOAD, 'amp': 'a & b'})


class AnalyzerScriptTests(TestCase):
    def test_another_helpers_snippet_cannot_run_code_on_the_analyzer_page(self):
        alice, bob = make_user('alice'), make_user('bob')
        snippet = FixlistSnippet.objects.create(owner=bob, name=PAYLOAD, content=PAYLOAD, is_shared=True)
        snippet.analyzer_users.add(alice)
        self.client.force_login(alice)
        response = self.client.get(reverse('log_analyzer'))
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(PAYLOAD, response.content.decode())


class RenameForumUserTests(TestCase):
    def setUp(self):
        self.alice, self.bob = make_user('alice'), make_user('bob')
        self.client.force_login(self.alice)

    def rename(self, log, name):
        self.client.post(reverse('view_uploaded_log', args=[log.upload_id]),
                         {'action': 'rename_forum_username', 'forum_username': name})
        log.refresh_from_db()
        return log.forum_username

    def test_another_helpers_log_is_left_alone(self):
        log = make_uploaded_log('bobs-log', forum_username='keep', recipient_user=self.bob)
        self.assertEqual(self.rename(log, 'changed'), 'keep')

    def test_own_and_general_logs_are_renamed(self):
        own = make_uploaded_log('own-log', forum_username='old', recipient_user=self.alice)
        general = make_uploaded_log('general-log', forum_username='old')
        self.assertEqual(self.rename(own, ' new '), 'new')
        self.assertEqual(self.rename(general, 'new'), 'new')

    def test_a_name_over_100_characters_is_refused_not_a_500(self):
        log = make_uploaded_log('long-name', forum_username='keep')
        response = self.client.post(reverse('view_uploaded_log', args=[log.upload_id]),
                                    {'action': 'rename_forum_username', 'forum_username': 'x' * 101})
        self.assertEqual(response.status_code, 302)
        log.refresh_from_db()
        self.assertEqual(log.forum_username, 'keep')


class ShareAccessLogTests(TestCase):
    def test_a_junk_forwarded_for_is_stored_as_none(self):
        owner = make_user('alice')
        fixlist = Fixlist.objects.create(owner=owner, username='forum', content='Start::\nEnd::')
        for name in ('shared_fixlist', 'download_fixlist'):
            with self.subTest(endpoint=name):
                response = self.client.get(reverse(name, args=[fixlist.share_token]), HTTP_X_FORWARDED_FOR='unknown')
                self.assertEqual(response.status_code, 200)
        self.assertEqual(list(AccessLog.objects.values_list('ip_address', flat=True)), [None, None])
        self.client.get(reverse('shared_fixlist', args=[fixlist.share_token]), HTTP_X_FORWARDED_FOR='203.0.113.7, 10.0.0.1')
        self.assertTrue(AccessLog.objects.filter(ip_address='203.0.113.7').exists())


class SettingsFailClosedTests(SimpleTestCase):
    ROOT = Path(__file__).resolve().parents[2]

    def load_settings(self, **env):
        clean = {k: v for k, v in os.environ.items() if k not in ('SECRET_KEY', 'DEBUG') and not k.startswith('RAILWAY_')}
        clean.update(env)
        code = 'import fenrishub.settings as s; print(s.DEBUG)'
        return subprocess.run([sys.executable, '-c', code], cwd=self.ROOT, env=clean, capture_output=True, text=True,
                              timeout=60)

    def test_railway_without_a_secret_key_does_not_start(self):
        env_file = self.ROOT / '.env'
        if env_file.exists() and 'SECRET_KEY' in env_file.read_text(encoding='utf-8', errors='ignore'):
            self.skipTest('.env sets SECRET_KEY')
        result = self.load_settings(RAILWAY_ENVIRONMENT_NAME='production')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('SECRET_KEY must be set', result.stderr)

    def test_railway_defaults_to_debug_off(self):
        result = self.load_settings(RAILWAY_ENVIRONMENT_NAME='production', SECRET_KEY='x' * 50)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'False')


class WholeLogRegexTests(SimpleTestCase):
    def test_whole_log_regex_rules_are_compiled_with_the_regex_engine(self):
        rule = ClassificationRule(pk=1, owner_id=1, status='B', match_type=ClassificationRule.MATCH_REGEX,
                                  source_text='malware.*evil', whole_log=True)
        buckets = _new_buckets(frozenset())
        with mock.patch.object(regex_engine, 'compile', wraps=regex_engine.compile) as compile_:
            _index_rules(buckets, [rule])
        compile_.assert_any_call('malware.*evil')
        [(indexed, compiled)] = buckets['__wholelog_regex']
        self.assertIs(indexed, rule)
        self.assertTrue(compiled.search('malware and evil'))


class TwinLookupTests(TestCase):
    def test_a_whole_log_rule_is_not_the_twin_of_a_line_rule(self):
        owner = make_user('alice')
        line = ClassificationRule.objects.create(owner=owner, status='C', match_type='regex', source_text='evil')
        whole = ClassificationRule.objects.create(owner=owner, status='B', match_type='regex', source_text='evil',
                                                  whole_log=True)
        _apply_conflict_resolutions(
            [{'id': 'c1', 'new_status': 'B'}], {'c1'},
            [{'change_id': 'c1', 'existing_rule_id': line.pk, 'action': CONFLICT_ACTION_UPDATE_EXISTING}], owner,
        )
        line.refresh_from_db()
        whole.refresh_from_db()
        self.assertEqual((line.status, line.is_enabled), ('B', True))
        self.assertTrue(whole.is_enabled)
