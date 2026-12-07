from django.contrib.auth.models import User
from django.test import TestCase

from ..analyzer import invalidate_rule_buckets_cache


class LogAnalyzerApiBaseTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create_user(username="analyzer", password="password123")
        cls.other_user = User.objects.create_user(username="other_helper", password="password123")

    def setUp(self):
        invalidate_rule_buckets_cache()
