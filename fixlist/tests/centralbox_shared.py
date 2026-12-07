"""Shared setup for the centralbox hash lookup tests."""

from django.core.cache import cache

from .. import centralbox
from ..models import UploadedLogFileHash
from .factories import make_uploaded_log, make_user
from .test_log_highlighting import MALWAREBYTES


class CentralboxLogMixin:
    """A fresh cache and failure count, a logged-in user, and one uploaded log with its file hashes.

    The log is a Malwarebytes log by default; set upload_id, upload_log_type and
    upload_content to use another. It is stored as self.<upload_attr>.
    """

    upload_id = 'mb-log'
    upload_log_type = 'Malwarebytes'
    upload_content = MALWAREBYTES
    upload_attr = 'upload'

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        cls.user = make_user()

    def setUp(self):
        super().setUp()
        cache.clear()
        centralbox._consecutive_failures = 0
        self.client.force_login(self.user)
        upload = make_uploaded_log(self.upload_id, log_type=self.upload_log_type, content=self.upload_content,
                                   forum_username='nobody')
        UploadedLogFileHash.rebuild_for(upload)
        setattr(self, self.upload_attr, upload)
