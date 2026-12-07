import time

import pytest

from experiment.athena import run_query, safe_ids, sql_in


def _row(*values):
    return {"Data": [{} if v is None else {"VarCharValue": v} for v in values]}


class PagedAthena:
    """Two result pages; the header row appears only on the first page."""

    def __init__(self, state="SUCCEEDED"):
        self.state = state
        self.result_calls = []
        self.stopped = False

    def start_query_execution(self, **kwargs):
        self.query = kwargs
        return {"QueryExecutionId": "q-1"}

    def get_query_execution(self, **kwargs):
        return {"QueryExecution": {"Status": {"State": self.state}}}

    def get_query_results(self, **kwargs):
        self.result_calls.append(kwargs)
        if "NextToken" not in kwargs:
            return {"ResultSet": {"Rows": [_row("request_id", "status"), _row("a", "200")]},
                    "NextToken": "page-2"}
        return {"ResultSet": {"Rows": [_row("b", None)]}}

    def stop_query_execution(self, **kwargs):
        self.stopped = True


def test_run_query_paginates():
    client = PagedAthena()
    rows = run_query(client, "db", "wg", "SELECT 1", time.monotonic() + 5)
    assert rows == [{"request_id": "a", "status": "200"}, {"request_id": "b", "status": None}]
    assert client.result_calls[1]["NextToken"] == "page-2"
    assert client.query["QueryExecutionContext"] == {"Database": "db"}
    assert client.query["WorkGroup"] == "wg"


def test_run_query_failed_raises():
    with pytest.raises(RuntimeError, match="failed"):
        run_query(PagedAthena("FAILED"), "db", "wg", "SELECT 1", time.monotonic() + 5)


def test_run_query_timeout_stops_query():
    client = PagedAthena("RUNNING")
    with pytest.raises(TimeoutError):
        run_query(client, "db", "wg", "SELECT 1", time.monotonic() + 0.01)
    assert client.stopped


def test_safe_ids_rejects_injection():
    with pytest.raises(ValueError):
        safe_ids(["ok-id", "x' OR '1'='1"])
    with pytest.raises(ValueError):
        safe_ids([""])
    with pytest.raises(ValueError):
        safe_ids(["a" * 257])
    assert safe_ids(["a", "a", "b"]) == ["a", "b"]
    assert safe_ids(["Zx9_+=/.-AbC=="]) == ["Zx9_+=/.-AbC=="]


def test_sql_in_quotes_ids():
    assert sql_in(["a", "b"]) == "('a','b')"
    with pytest.raises(ValueError):
        sql_in([])
