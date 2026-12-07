"""Shared fixtures for tests of facts and rules conditioned on them."""

from ..models import ClassificationRule, Fact, FactRule


class FactRulesMixin:
    """Mix in before LogAnalyzerApiBaseTestCase (it provides self.user).

    Gives every test the fact "Kaspersky installed" as self.fact and helpers to
    create classification rules and fact rules owned by self.user.
    """

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        cls.fact = Fact.objects.create(name="Kaspersky installed")

    def _rule(self, source_text, status=ClassificationRule.STATUS_MALWARE,
              match_type=ClassificationRule.MATCH_SUBSTRING, **overrides):
        return ClassificationRule.objects.create(
            owner=self.user, status=status, match_type=match_type, source_text=source_text, **overrides,
        )

    def _fact_rule(self, source_text, *, fact=None, match_type=FactRule.MATCH_SUBSTRING, **overrides):
        return FactRule.objects.create(
            owner=self.user, fact=fact or self.fact, match_type=match_type,
            source_text=source_text, **overrides,
        )
