"""Rules with a long source text save: their unique constraints index the
source's MD5, not the text (a PostgreSQL btree entry holds at most ~2.7 KB)."""

import hashlib

from django.contrib.auth.models import User
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.test import TestCase

from ..models import ClassificationRule, Fact, FactRule
from ..views.facts import create_fact_rules


def _long_script(marker: str = "x") -> str:
    # ~8 KB of hex digests in a comment: too long for a btree entry and too
    # random for PostgreSQL to compress below the limit.
    digests = "".join(hashlib.sha256(str(i).encode()).hexdigest() for i in range(128))
    lines = [f"# {digests[i:i + 100]}" for i in range(0, len(digests), 100)]
    return "\n".join(lines + [f'result = "{marker}" in line'])


class LongFactRuleSourceTests(TestCase):

    def setUp(self):
        self.user = User.objects.create_superuser(username="mod", password="pw")
        self.fact = Fact.objects.create(name="random-looking name")
        self.source = _long_script()
        self.assertGreater(len(self.source), 8000)

    def _rule(self, **overrides):
        fields = {
            "owner": self.user, "fact": self.fact, "match_type": FactRule.MATCH_SCRIPT,
            "source_text": self.source,
        }
        fields.update(overrides)
        return FactRule.objects.create(**fields)

    def test_long_source_saves(self):
        rule = self._rule()
        self.assertEqual(FactRule.objects.get(pk=rule.pk).source_text, self.source)

    def test_identical_rule_is_refused(self):
        self._rule()
        with self.assertRaises(IntegrityError), transaction.atomic():
            self._rule()

    def test_rules_differing_in_identity_fields_save(self):
        self._rule()
        self._rule(whole_log=True)
        self._rule(fact=Fact.objects.create(name="other fact"))
        self._rule(source_text=_long_script("y"))
        self.assertEqual(FactRule.objects.count(), 4)

    def test_constraint_validation_reports_the_duplicate(self):
        self._rule()
        duplicate = FactRule(
            owner=self.user, fact=self.fact, match_type=FactRule.MATCH_SCRIPT, source_text=self.source,
        )
        with self.assertRaises(ValidationError) as ctx:
            duplicate.validate_constraints()
        self.assertIn("already exists", str(ctx.exception))

    def test_create_fact_rules_saves_long_script_and_skips_it_again(self):
        fact, created, skipped, error = create_fact_rules(
            self.user, fact_id=str(self.fact.pk), match_type=FactRule.MATCH_SCRIPT, source_text=self.source,
        )
        self.assertIsNone(error)
        self.assertEqual(len(created), 1)
        self.assertEqual(skipped, [])

        _fact, created, skipped, error = create_fact_rules(
            self.user, fact_id=str(self.fact.pk), match_type=FactRule.MATCH_SCRIPT, source_text=self.source,
        )
        self.assertIsNone(error)
        self.assertEqual(created, [])
        self.assertEqual(skipped, [self.source])


class LongClassificationRuleSourceTests(TestCase):

    def setUp(self):
        self.user = User.objects.create_superuser(username="mod", password="pw")
        self.source = _long_script()

    def _rule(self, **overrides):
        fields = {
            "owner": self.user, "status": ClassificationRule.STATUS_MALWARE,
            "match_type": ClassificationRule.MATCH_SCRIPT, "source_text": self.source,
        }
        fields.update(overrides)
        return ClassificationRule.objects.create(**fields)

    def test_long_source_saves(self):
        rule = self._rule()
        self.assertEqual(ClassificationRule.objects.get(pk=rule.pk).source_text, self.source)

    def test_identical_rule_is_refused(self):
        self._rule()
        with self.assertRaises(IntegrityError), transaction.atomic():
            self._rule()

    def test_rules_differing_in_identity_fields_save(self):
        self._rule()
        self._rule(status=ClassificationRule.STATUS_PUP)
        self._rule(whole_log=True)
        self._rule(condition_key="require:1")
        self._rule(match_unit=ClassificationRule.MATCH_UNIT_BLOCK)
        self._rule(source_text=_long_script("y"))
        self.assertEqual(ClassificationRule.objects.count(), 6)
