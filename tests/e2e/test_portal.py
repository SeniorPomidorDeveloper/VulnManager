import json
import uuid
from http import HTTPStatus, cookiejar
from urllib import request
from urllib.error import HTTPError

import pytest

import portal_client
import settings
import waiting

PORTAL_URL = portal_client.BASE_URL
REQUEST_TIMEOUT = portal_client.REQUEST_TIMEOUT
SHA256_LENGTH = 64
pytestmark = pytest.mark.skipif(
    not PORTAL_URL, reason='requires a full Compose stand',
)


@pytest.fixture
def browser():
    jar = cookiejar.CookieJar(policy=portal_client.LocalBrowserCookies())
    return request.build_opener(request.HTTPCookieProcessor(jar))


@pytest.fixture
def session(browser):
    user = portal_client.login(browser, 'demo', 'demo')
    assert user['email'] == 'demo@example.test'
    return user


@pytest.fixture
def project_url(browser, session):
    slug = uuid.uuid4().hex
    project = f'compose-smoke-{slug}'
    status, created = portal_client.submit(
        browser, f'{PORTAL_URL}/api/v1/projects',
        json.dumps({'id': project, 'name': 'Compose smoke test'}).encode(),
        session['csrf_token'], 'application/json',
    )
    assert status == HTTPStatus.CREATED
    assert created['id'] == project
    return f'{PORTAL_URL}/api/v1/projects/{project}'


def test_portal_requires_session(browser):
    with browser.open(PORTAL_URL, timeout=REQUEST_TIMEOUT) as response:
        assert b'VulnManager' in response.read()
    with pytest.raises(HTTPError) as failure:
        browser.open(portal_client.me_url(), timeout=REQUEST_TIMEOUT)
    assert failure.value.code == HTTPStatus.UNAUTHORIZED


@pytest.fixture
def uploaded_report(browser, session, project_url):
    body = settings.CORPUS.read_bytes()
    status, accepted = portal_client.submit(
        browser, f'{project_url}/reports?tool=trivy', body,
        session['csrf_token'], 'application/octet-stream',
    )
    assert status == HTTPStatus.ACCEPTED
    assert len(accepted['sha256']) == SHA256_LENGTH
    return accepted['scan_id'], body


def test_portal_imports_report(browser, project_url, uploaded_report):
    scanner_id, body = uploaded_report
    scans_url = f'{project_url}/scans'
    scan = waiting.until(
        lambda: portal_client.processed_scan(browser, scans_url, scanner_id),
    )
    assert scan['finding_count'] > 0
    with browser.open(
        f'{scans_url}/{scan["id"]}/report', timeout=REQUEST_TIMEOUT,
    ) as response:
        assert response.read() == body
