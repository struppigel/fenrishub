from django.contrib.auth.models import User
from django.core.cache import cache


class UploadedLogSharedSetupMixin:
    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        cls.user = User.objects.create_user(username='alice', password='password123')
        cls.other_user = User.objects.create_user(username='bob', password='password123')

    def setUp(self):
        super().setUp()
        cache.clear()
