import json
from http import HTTPStatus, cookiejar
from urllib import request
from urllib.error import HTTPError

import pytest

import client
import portal_client

PROJECTS_URL = f'{portal_client.BASE_URL}/api/v1/projects'
PROJECT_ID = 'portal-access-test'
PROJECT_URL = f'{PROJECTS_URL}/{PROJECT_ID}'
REPORTS_URL = f'{PROJECT_URL}/reports?tool=trivy'
OWNER = 'test-owner'
READER = 'test-reader'
OUTSIDER = 'test-outsider'
pytestmark = pytest.mark.skipif(
    not portal_client.BASE_URL, reason='requires a full test Compose stand',
)


@pytest.fixture
def browser():
    jar = cookiejar.CookieJar(policy=portal_client.LocalBrowserCookies())
    return request.build_opener(request.HTTPCookieProcessor(jar))


@pytest.mark.parametrize(
    ('username', 'role', 'can_create'),
    ((OWNER, 'owner', True), (READER, 'member', False)),
)
def test_project_is_visible_to_members(browser, username, role, can_create):
    user = portal_client.login(browser, username, username)
    assert user['can_create_projects'] == can_create
    with browser.open(
        PROJECT_URL, timeout=portal_client.REQUEST_TIMEOUT,
    ) as response:
        project = json.load(response)
    assert project['id'] == PROJECT_ID
    assert project['role'] == role


def test_outsider_cannot_read_project(browser):
    portal_client.login(browser, OUTSIDER, OUTSIDER)
    with browser.open(
        PROJECTS_URL, timeout=portal_client.REQUEST_TIMEOUT,
    ) as response:
        assert not json.load(response)['items']
    with pytest.raises(HTTPError) as failure:
        browser.open(PROJECT_URL, timeout=portal_client.REQUEST_TIMEOUT)
    assert failure.value.code == HTTPStatus.FORBIDDEN


def test_reader_cannot_create_projects(browser):
    reader = portal_client.login(browser, READER, READER)
    with pytest.raises(HTTPError) as failure:
        portal_client.submit(
            browser, PROJECTS_URL,
            json.dumps({'id': 'reader-project', 'name': 'Reader'}).encode(),
            reader['csrf_token'], 'application/json',
        )
    assert failure.value.code == HTTPStatus.FORBIDDEN


def test_reader_cannot_upload_reports(browser):
    reader = portal_client.login(browser, READER, READER)
    with pytest.raises(HTTPError) as failure:
        portal_client.submit(
            browser, REPORTS_URL, client.unique_trivy_report(),
            reader['csrf_token'], 'application/octet-stream',
        )
    assert failure.value.code == HTTPStatus.FORBIDDEN


def test_owner_can_upload_reports(browser):
    owner = portal_client.login(browser, OWNER, OWNER)
    status, accepted = portal_client.submit(
        browser, REPORTS_URL, client.unique_trivy_report(),
        owner['csrf_token'], 'application/octet-stream',
    )
    assert status == HTTPStatus.ACCEPTED
    assert accepted['scan_id']
