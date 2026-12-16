import json
import os
from html.parser import HTMLParser
from http import cookiejar
from urllib import request
from urllib.parse import urlencode, urlsplit

BASE_URL = os.environ.get('E2E_PORTAL_URL', '').rstrip('/')
REQUEST_TIMEOUT = 30
LOCAL_HOSTS = frozenset(('localhost', '127.0.0.1'))


class LoginForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.action = None

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if tag == 'form' and attrs.get('id') == 'kc-form-login':
            self.action = attrs['action']


class LocalBrowserCookies(cookiejar.DefaultCookiePolicy):
    def return_ok_secure(self, cookie, browser_request):
        hostname = urlsplit(browser_request.full_url).hostname
        if hostname in LOCAL_HOSTS:
            return True
        return super().return_ok_secure(cookie, browser_request)


def login_action(browser):
    page = LoginForm()
    url = f'{BASE_URL}/api/v1/session/login'
    with browser.open(url, timeout=REQUEST_TIMEOUT) as response:
        issuer = urlsplit(response.url)
        assert issuer.hostname in LOCAL_HOSTS
        page.feed(response.read().decode())
    assert page.action
    assert urlsplit(page.action).netloc == issuer.netloc
    return page.action


def login(browser, username, password):
    credentials = urlencode({
        'username': username, 'password': password,
    }).encode()
    with browser.open(
        login_action(browser), data=credentials, timeout=REQUEST_TIMEOUT,
    ) as response:
        assert response.url == f'{BASE_URL}/'
    with browser.open(me_url(), timeout=REQUEST_TIMEOUT) as response:
        return json.load(response)


def submit(browser, url, body, csrf_token, content_type):
    upload = request.Request(
        url, data=body,
        headers={'Content-Type': content_type, 'X-CSRF-Token': csrf_token},
    )
    with browser.open(upload, timeout=REQUEST_TIMEOUT) as response:
        return response.status, json.load(response)


def me_url():
    return f'{BASE_URL}/api/v1/me'


def processed_scan(browser, scans_url, scanner_id):
    with browser.open(scans_url, timeout=REQUEST_TIMEOUT) as response:
        page = json.load(response)
    for scan in page['items']:
        if scan['scanner_scan_id'] == scanner_id:
            assert scan['status'] != 'failed', scan
            if scan['processing_status'] == 'completed':
                return scan
    return None
