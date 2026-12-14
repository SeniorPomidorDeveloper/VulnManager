from http import HTTPStatus

import pytest

from reports_client import BEARER_PREFIX, post
from settings import DATABASE, INGEST_TOKEN


@pytest.mark.parametrize(
    'token',
    [
        False,
        '',
        BEARER_PREFIX,
        f'{BEARER_PREFIX}wrong-token',
        INGEST_TOKEN,
        f'Basic {INGEST_TOKEN}',
    ],
)
async def test_request_without_valid_token_is_rejected(
    service_client, pgsql, assert_matches_spec, token,
):
    response = await post(service_client, token=token)

    assert response.status == HTTPStatus.UNAUTHORIZED
    assert_matches_spec(response, response.json())
    cursor = pgsql[DATABASE].cursor()
    cursor.execute('SELECT count(*) FROM ingest_job')
    assert cursor.fetchone()[0] == 0


async def test_expired_token_is_rejected(
    service_client, pgsql, assert_matches_spec,
):
    pgsql[DATABASE].cursor().execute(
        'UPDATE tenant_token SET expires_at = now() - interval \'1 hour\'',
    )

    response = await post(service_client)

    assert response.status == HTTPStatus.UNAUTHORIZED
    assert_matches_spec(response, response.json())


async def test_revoked_token_is_rejected(
    service_client, pgsql, assert_matches_spec,
):
    pgsql[DATABASE].cursor().execute(
        'UPDATE tenant_token SET revoked_at = now()',
    )

    response = await post(service_client)

    assert response.status == HTTPStatus.UNAUTHORIZED
    assert_matches_spec(response, response.json())
