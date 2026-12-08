import big_report
import waiting
from submission import TRIVY

DONE = 'done'
FINDINGS = 1001


async def test_report_over_batch_keeps_rows(submit, cursor):
    submission = submit(big_report.trivy_report(FINDINGS), TRIVY)
    submission.upload()
    await submission.send()

    await waiting.until(lambda: submission.state() == DONE)

    sha = submission.report.sha
    assert submission.findings() == FINDINGS
    assert big_report.rows_of(cursor, 'finding_cwe', sha) == 2 * FINDINGS
    assert big_report.rows_of(cursor, 'finding_rating', sha) == FINDINGS
