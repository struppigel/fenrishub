import json
import urllib.error
from unittest.mock import MagicMock, patch

from django.test import TestCase
from django.urls import reverse

from .factories import make_user

URLOPEN = 'fixlist.views.analyzer.urllib.request.urlopen'
UBLOCK_ID = 'uBlock0@raymondhill.net'
UBLOCK_URL = 'https://addons.mozilla.org/en-US/firefox/addon/ublock-origin/'
UBLOCK_LISTING = {'guid': UBLOCK_ID, 'slug': 'ublock-origin', 'url': UBLOCK_URL}


def _amo_response(payload):
    fake = MagicMock()
    fake.status = 200
    fake.read.return_value = (payload if isinstance(payload, bytes) else json.dumps(payload).encode())
    fake.__enter__.return_value = fake
    fake.__exit__.return_value = False
    return fake


def _http_error(code):
    return urllib.error.HTTPError(url='', code=code, msg='', hdrs=None, fp=None)


class FirefoxAddonRedirectTests(TestCase):

    def setUp(self):
        self.user = make_user()
        self.client.login(username=self.user.username, password='password123')

    def _get(self, addon_id, to=None, **patch_kwargs):
        url = reverse('firefox_addon_redirect', args=[addon_id])
        if to is not None:
            url += f'?to={to}'
        with patch(URLOPEN, **patch_kwargs) as mock_urlopen:
            response = self.client.get(url)
        return response, mock_urlopen

    def test_redirects_to_amo_listing_by_default(self):
        response, _ = self._get(UBLOCK_ID, return_value=_amo_response(UBLOCK_LISTING))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response['Location'], UBLOCK_URL)

    def test_extensionchecker_gets_the_store_url(self):
        response, _ = self._get(UBLOCK_ID, 'extensionchecker', return_value=_amo_response(UBLOCK_LISTING))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            response['Location'],
            'https://app.extensionchecker.org/results?extensionUrl='
            'https%3A%2F%2Faddons.mozilla.org%2Fen-US%2Ffirefox%2Faddon%2Fublock-origin%2F',
        )

    def test_extensionsecurity_gets_the_slug(self):
        response, _ = self._get(UBLOCK_ID, 'extensionsecurity', return_value=_amo_response(UBLOCK_LISTING))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response['Location'], 'https://extensionsecurity.io/report/firefox/ublock-origin')

    def test_guid_id_is_quoted_in_the_api_call_with_a_short_timeout(self):
        guid = '{e4a8a97b-f2ed-450b-b12d-ee082ba24781}'
        listing = {'slug': 'greasemonkey', 'url': 'https://addons.mozilla.org/en-US/firefox/addon/greasemonkey/'}
        response, mock_urlopen = self._get(guid, return_value=_amo_response(listing))
        self.assertEqual(response.status_code, 302)
        request = mock_urlopen.call_args[0][0]
        self.assertEqual(
            request.full_url,
            'https://addons.mozilla.org/api/v5/addons/addon/%7Be4a8a97b-f2ed-450b-b12d-ee082ba24781%7D/',
        )
        # A Mozilla outage must not stall a user click.
        self.assertLessEqual(mock_urlopen.call_args[1].get('timeout', 999), 10)

    def test_addon_missing_from_amo_gets_a_not_listed_page(self):
        response, _ = self._get('evil@example.com', 'extensionchecker', side_effect=_http_error(404))
        self.assertEqual(response.status_code, 404)
        body = response.content.decode()
        self.assertIn('evil@example.com is not listed on addons.mozilla.org', body)
        self.assertIn('https://www.google.com/search?q=evil%40example.com', body)

    def test_upstream_failures_get_a_502_page(self):
        failures = {
            'server error': {'side_effect': _http_error(500)},
            'network': {'side_effect': urllib.error.URLError('connection refused')},
            'timeout': {'side_effect': TimeoutError()},
            'bad json': {'return_value': _amo_response(b'<html>')},
            'no slug': {'return_value': _amo_response({'url': UBLOCK_URL})},
        }
        for name, kwargs in failures.items():
            with self.subTest(name):
                response, _ = self._get(UBLOCK_ID, **kwargs)
                self.assertEqual(response.status_code, 502)
                self.assertIn('could not be asked', response.content.decode())

    def test_rejects_invalid_ids_without_calling_upstream(self):
        for addon_id in ['not-an-addon-id', '{not-a-guid}', 'a b@example.com', 'ihlecoggeaconmpkjmfjeplggdnemakk']:
            with self.subTest(addon_id):
                response, mock_urlopen = self._get(addon_id)
                self.assertEqual(response.status_code, 400)
                mock_urlopen.assert_not_called()

    def test_rejects_unknown_target_without_calling_upstream(self):
        response, mock_urlopen = self._get(UBLOCK_ID, 'evil.example')
        self.assertEqual(response.status_code, 400)
        mock_urlopen.assert_not_called()
