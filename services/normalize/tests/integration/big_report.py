import json

VECTOR = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
PER_RUN = (
    'SELECT count(*) FROM {table} x JOIN finding f '
    'ON f.id = x.finding_id AND f.tenant_id = x.tenant_id '
    'JOIN import_run r '
    'ON r.id = f.import_run_id AND r.tenant_id = f.tenant_id '
    'WHERE r.raw_sha256 = %s'
)


def vulnerability(index):
    return {
        'VulnerabilityID': 'CVE-2030-{0:06d}'.format(index),
        'PkgName': 'pkg-{0}'.format(index),
        'InstalledVersion': '1.0.0',
        'Severity': 'HIGH',
        'Title': 'issue {0}'.format(index),
        'CweIDs': ['CWE-79', 'CWE-79', 'CWE-89'],
        'CVSS': {'nvd': {'V3Vector': VECTOR, 'V3Score': 9.8}},
    }


def trivy_report(count):
    vulns = [vulnerability(index) for index in range(count)]
    return json.dumps({
        'SchemaVersion': 2,
        'ArtifactName': '/target',
        'Results': [
            {'Target': 'package-lock.json', 'Vulnerabilities': vulns},
        ],
    }).encode()


def rows_of(cursor, table, sha256):
    cursor.execute(PER_RUN.format(table=table), (sha256,))
    return cursor.fetchone()[0]
