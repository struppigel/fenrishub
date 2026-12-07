"""Tests for the DB-backed log type detection (seeded built-in rules + custom rules)."""

from django.core.exceptions import ValidationError
from django.test import TestCase

from fixlist.models import LogTypeDetectionRule, UploadedLog, detect_log_type


class BuiltinSeedDetectionTests(TestCase):
    """Verifies the migration's seeded built-in rules match real samples."""

    # (old test name, content, expected log type)
    CASES = [
        ('english_frst_and_addition', 'Scan result of Farbar Recovery Scan Tool\n...', 'FRST'),
        ('english_frst_and_addition', 'Additional scan result of Farbar Recovery Scan Tool\n...', 'Addition'),
        (
            'composite_frst_and_addition',
            'Scan result of Farbar Recovery Scan Tool\nfirst part\n'
            'Additional scan result of Farbar Recovery Scan Tool\nsecond part',
            'FRST&Addition',
        ),
        ('fixlog', 'Fix result of Farbar Recovery Scan Tool\nfoo', 'Fixlog'),
        (
            'german_frst',
            'Untersuchungsergebnis von Farbar Recovery Scan Tool (FRST) (x64) Version: 28-04-2026\n'
            'durchgeführt von Ryuuga (Administrator) auf DESKTOP-QBABUGT\n',
            'FRST',
        ),
        (
            'german_addition',
            'Zusätzliches Untersuchungsergebnis von Farbar Recovery Scan Tool (x64) Version: 28-04-2026\n',
            'Addition',
        ),
        (
            'spanish_frst',
            'Resultado del análisis realizado por Farbar Recovery Scan Tool (FRST) (x64) Versión: 28-04-2026\n',
            'FRST',
        ),
        (
            'spanish_addition',
            'Resultados del Análisis Adicional de Farbar Recovery Scan Tool (x64) Versión: 28-04-2026\n',
            'Addition',
        ),
        (
            'french_frst',
            "Résultats d'analyse de  Farbar Recovery Scan Tool (FRST) (x64) Version: 14-05-2026\n",
            'FRST',
        ),
        (
            'french_addition',
            "Résultats de l'Analyse supplémentaire de Farbar Recovery Scan Tool (x64) Version: 14-05-2026\n",
            'Addition',
        ),
        (
            'polish_frst',
            'Rezultaty skanowania Farbar Recovery Scan Tool (FRST) (x64) Wersja: 28-04-2026\n',
            'FRST',
        ),
        (
            'polish_addition',
            'Rezultaty skanu uzupełniającego Farbar Recovery Scan Tool (x64) Wersja: 28-04-2026\n',
            'Addition',
        ),
        (
            'dutch_frst',
            'Scanresultaten van Farbar Recovery Scan Tool (FRST) (x64) Versie: 15-05-2026\n',
            'FRST',
        ),
        (
            'dutch_addition',
            'Extra scanresultaten van Farbar Recovery Scan Tool (x64) Versie: 15-05-2026\n',
            'Addition',
        ),
        (
            'portuguese_frst',
            'Resultado do análise da Farbar Recovery Scan Tool (FRST) (x64) Versão: 28-04-2026\n',
            'FRST',
        ),
        (
            'portuguese_addition',
            'Resultado da análise adicional Farbar Recovery Scan Tool (x64) Versão: 28-04-2026\n',
            'Addition',
        ),
        ('chinese_frst', '关于...的扫描结果 Farbar Recovery Scan Tool (FRST) (x64) 版本: 28-04-2026\n', 'FRST'),
        ('chinese_addition', '额外的扫描结果 Farbar Recovery Scan Tool (x64) 版本: 28-04-2026\n', 'Addition'),
        (
            'russian_frst',
            'Результат сканирования Farbar Recovery Scan Tool (FRST) (x64) Версия: 28-04-2026\n',
            'FRST',
        ),
        ('frst_shortcut', 'Users shortcut scan result (x64) Version: 16-05-2026\nRan by Wes\n', 'Shortcut'),
        (
            'hitmanpro',
            '[code]\nHitmanPro 3.8.50.346\nwww.hitmanpro.com\n\n'
            '   Computer name . . . . : LAPTOP\n',
            'HitmanPro',
        ),
        (
            'adwcleaner',
            '# -------------------------------\n'
            '# Malwarebytes AdwCleaner 8.5.0.595\n'
            '# -------------------------------\n',
            'AdwCleaner',
        ),
        ('emsisoft', 'Emsisoft Emergency Kit - Version 2025.7\nLast update: N/A\n', 'Emsisoft'),
        (
            'malwarebytes_threat_scan',
            'Malwarebytes\nwww.malwarebytes.com\n\n'
            '-Log Details-\nScan Date: 5/12/2026\n',
            'Malwarebytes',
        ),
        (
            'eset_english',
            '5/15/2026 11:20:04 AM\n'
            'Scanned files: 1351708\n'
            'Detected files: 9\n'
            'Cleaned files: 9\n'
            'Total scan time 01:30:29\n'
            'Scan status: Finished\n',
            'ESET',
        ),
        ('unknown_for_random_paste', 'https://paste.centos.org/view/3f94ab3e', 'Unknown'),
        ('unknown_for_random_paste', 'lealalaa', 'Unknown'),
        ('unknown_for_random_paste', '', 'Unknown'),
    ]

    def test_seeded_rules_detect_samples(self):
        for name, content, expected in self.CASES:
            with self.subTest(name, content=content[:50]):
                self.assertEqual(detect_log_type(content), expected)


class CustomRuleDetectionTests(TestCase):
    def test_custom_rule_match_is_picked_up_immediately(self):
        self.assertEqual(detect_log_type('Custom marker line\nbody'), 'Unknown')
        LogTypeDetectionRule.objects.create(
            name='Custom test rule',
            log_type='HitmanPro',
            pattern=r'^Custom marker line',
            scope=LogTypeDetectionRule.SCOPE_START,
            priority=5,
        )
        self.assertEqual(detect_log_type('Custom marker line\nbody'), 'HitmanPro')

    def test_disabling_a_rule_stops_matches(self):
        rule = LogTypeDetectionRule.objects.create(
            name='Toggle test',
            log_type='AdwCleaner',
            pattern=r'^Toggle marker',
            scope=LogTypeDetectionRule.SCOPE_START,
            priority=5,
        )
        self.assertEqual(detect_log_type('Toggle marker\nbody'), 'AdwCleaner')
        rule.is_enabled = False
        rule.save()
        self.assertEqual(detect_log_type('Toggle marker\nbody'), 'Unknown')

    def test_deleting_a_rule_stops_matches(self):
        rule = LogTypeDetectionRule.objects.create(
            name='Delete test',
            log_type='Emsisoft',
            pattern=r'^Delete marker',
            scope=LogTypeDetectionRule.SCOPE_START,
            priority=5,
        )
        self.assertEqual(detect_log_type('Delete marker\n...'), 'Emsisoft')
        rule.delete()
        self.assertEqual(detect_log_type('Delete marker\n...'), 'Unknown')

    def test_priority_breaks_ties_to_lower_first(self):
        LogTypeDetectionRule.objects.create(
            name='Higher priority',
            log_type='ESET',
            pattern=r'^AMBIGUOUS marker',
            scope=LogTypeDetectionRule.SCOPE_START,
            priority=1,
        )
        LogTypeDetectionRule.objects.create(
            name='Lower priority',
            log_type='HitmanPro',
            pattern=r'^AMBIGUOUS marker',
            scope=LogTypeDetectionRule.SCOPE_START,
            priority=50,
        )
        self.assertEqual(detect_log_type('AMBIGUOUS marker\nfoo'), 'ESET')


class LogTypeDetectionRuleModelTests(TestCase):
    def test_clean_rejects_invalid_regex(self):
        rule = LogTypeDetectionRule(
            name='Bad regex',
            log_type='FRST',
            pattern='(unclosed',
            scope=LogTypeDetectionRule.SCOPE_FULL,
        )
        with self.assertRaises(ValidationError) as cm:
            rule.full_clean()
        self.assertIn('pattern', cm.exception.message_dict)

    def test_clean_rejects_empty_pattern(self):
        rule = LogTypeDetectionRule(
            name='Empty regex',
            log_type='FRST',
            pattern='   ',
            scope=LogTypeDetectionRule.SCOPE_FULL,
        )
        with self.assertRaises(ValidationError):
            rule.full_clean()


class UploadedLogReclassificationTests(TestCase):
    def test_recalculate_log_type_uses_db_rules(self):
        log = UploadedLog.objects.create(
            upload_id='test-localized',
            forum_username='u',
            original_filename='FRST.txt',
            content='Untersuchungsergebnis von Farbar Recovery Scan Tool (FRST) (x64)\n',
        )
        log.recalculate_log_type()
        log.refresh_from_db()
        self.assertEqual(log.log_type, 'FRST')
