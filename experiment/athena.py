"""Small Athena helpers shared by the deployment verifier and the experiment join.

Athena has no bind parameters for these queries, so any ID interpolated into
SQL must pass safe_ids() first: request IDs come from HTTP response headers.
"""
from __future__ import annotations

import re
import time
from collections.abc import Iterable
from datetime import datetime, timedelta

SAFE_ID = re.compile(r"[A-Za-z0-9_+=/.-]{1,256}")


def partition_filter(start: datetime, end: datetime) -> str:
    days = []
    day = start.date()
    while day <= end.date():
        days.append(f"(year='{day:%Y}' AND month='{day:%m}' AND day='{day:%d}')")
        day += timedelta(days=1)
    return "(" + " OR ".join(days) + ")"


def run_query(client, database: str, workgroup: str, query: str,
              deadline: float) -> list[dict[str, str | None]]:
    """Run one query to completion and return every result row keyed by column name."""
    response = client.start_query_execution(
        QueryString=query, QueryExecutionContext={"Database": database}, WorkGroup=workgroup)
    query_id = response["QueryExecutionId"]
    while time.monotonic() < deadline:
        execution = client.get_query_execution(QueryExecutionId=query_id)["QueryExecution"]
        status = execution["Status"]["State"]
        if status == "SUCCEEDED":
            return _results(client, query_id)
        if status in ("FAILED", "CANCELLED"):
            raise RuntimeError(f"Athena query {query_id} {status.lower()}; inspect AWS for details")
        time.sleep(min(1, max(0, deadline - time.monotonic())))
    client.stop_query_execution(QueryExecutionId=query_id)
    raise TimeoutError("Athena query exceeded its deadline")


def _results(client, query_id: str) -> list[dict[str, str | None]]:
    header: list[str] | None = None
    rows: list[dict[str, str | None]] = []
    kwargs = {"QueryExecutionId": query_id}
    while True:
        page = client.get_query_results(**kwargs)
        for row in page["ResultSet"]["Rows"]:
            values = [cell.get("VarCharValue") for cell in row["Data"]]
            if header is None:
                header = [value or "" for value in values]
                continue
            # Unnamed columns get Athena's own default names (_col0, _col1, ...).
            names = header + [f"_col{i}" for i in range(len(header), len(values))]
            rows.append(dict(zip(names, values)))
        token = page.get("NextToken")
        if not token:
            return rows
        kwargs = {"QueryExecutionId": query_id, "NextToken": token}


def safe_ids(ids: Iterable[str]) -> list[str]:
    """Deduplicate (keeping order) and reject anything unsafe to quote into SQL."""
    seen: dict[str, None] = {}
    for value in ids:
        if not isinstance(value, str) or not SAFE_ID.fullmatch(value):
            raise ValueError("unsafe identifier for an Athena query")
        seen.setdefault(value, None)
    return list(seen)


def sql_in(ids: list[str]) -> str:
    """Render an IN list. Callers pass only safe_ids() output."""
    if not ids:
        raise ValueError("an IN list needs at least one ID")
    return "(" + ",".join(f"'{value}'" for value in ids) + ")"
