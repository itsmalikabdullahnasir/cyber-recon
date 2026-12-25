"""Tiny PostgREST client using the service-role key (bypasses RLS: keep it on the VM only)."""

import logging
import random
import time
from datetime import datetime, timezone

import httpx

from .config import get_settings

log = logging.getLogger(__name__)


# Answers that mean "try again in a moment", not "your request is wrong".
RETRY_STATUS = {429, 502, 503, 504}
RETRY_WAITS = (0.5, 1.5, 4.0)


class DbError(RuntimeError):
    pass


class RpcMissing(DbError):
    """The database does not have this function (yet, or any more)."""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def storable(value):
    """Postgres refuses a whole batch for one NUL character or half a surrogate pair
    in it, and scanned sites decide what is in these texts."""
    if isinstance(value, str):
        return value.replace("\0", "").encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, dict):
        return {storable(k): storable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [storable(v) for v in value]
    return value


class Supabase:
    def __init__(self) -> None:
        s = get_settings()
        self._client = httpx.Client(
            base_url=f"{s.supabase_url}/rest/v1",
            headers={
                "apikey": s.supabase_service_key,
                "Authorization": f"Bearer {s.supabase_service_key}",
                "Content-Type": "application/json",
            },
            timeout=30,
            transport=httpx.HTTPTransport(retries=3),  # connection errors only
        )

    def close(self) -> None:
        self._client.close()

    def _send(self, method: str, path: str, retry: bool = True, **kw) -> httpx.Response:
        """One call. With retry, a short outage is waited out; use retry=False
        for calls that must not happen twice."""
        waits = RETRY_WAITS if retry else ()
        if "json" in kw:
            kw["json"] = storable(kw["json"])
        for attempt in range(len(waits) + 1):
            error = res = None
            try:
                res = self._client.request(method, path, **kw)
                if res.status_code not in RETRY_STATUS:
                    break
            except httpx.TransportError as e:  # includes timeouts
                error = e
            if attempt < len(waits):
                time.sleep(waits[attempt] * random.uniform(0.7, 1.3))
        if error:
            raise DbError(f"Supabase {method} {path}: {type(error).__name__} {error}"[:300]) from error
        if res.status_code >= 400:
            kind = RpcMissing if res.status_code == 404 and path.startswith("/rpc/") else DbError
            raise kind(f"Supabase {method} {path}: {res.status_code} {res.text[:300]}")
        return res

    @staticmethod
    def _rows(res: httpx.Response) -> list[dict]:
        return res.json() if res.content else []

    def select(self, table: str, filters: dict[str, str], columns: str = "*") -> list[dict]:
        return self._rows(self._send("GET", f"/{table}", params={"select": columns, **filters}))

    def count(self, table: str, filters: dict[str, str]) -> int:
        res = self._send("GET", f"/{table}", params={"select": "id", "limit": "1", **filters},
                         headers={"Prefer": "count=exact"})
        return int(res.headers.get("content-range", "*/0").rsplit("/", 1)[-1])

    def rpc(self, name: str, args: dict | None = None, retry: bool = True):
        """Call a database function. Returns its JSON answer (a list for set-returning ones)."""
        res = self._send("POST", f"/rpc/{name}", json=args or {}, retry=retry)
        return res.json() if res.content else None

    def select_all(self, table: str, filters: dict[str, str], columns: str = "*", page: int = 1000) -> list[dict]:
        """Every matching row. Supabase silently caps one response at 1000 rows."""
        rows: list[dict] = []
        while True:
            batch = self.select(table, {**filters, "order": "id.asc", "limit": str(page), "offset": str(len(rows))}, columns)
            rows += batch
            if len(batch) < page:
                return rows

    def insert(self, table: str, rows: dict | list[dict], on_conflict: str | None = None,
               ignore_duplicates: bool = False) -> list[dict]:
        headers = {"Prefer": "return=representation"}
        params = {}
        if on_conflict:
            headers["Prefer"] += ",resolution=" + ("ignore-duplicates" if ignore_duplicates else "merge-duplicates")
            params["on_conflict"] = on_conflict
        # Only an upsert may be sent twice: a repeated plain insert is a second row.
        return self._rows(self._send("POST", f"/{table}", json=rows, headers=headers, params=params,
                                     retry=bool(on_conflict)))

    def update(self, table: str, filters: dict[str, str], values: dict, columns: str = "*",
               retry: bool = True) -> list[dict]:
        """Returns the changed rows, so an empty list means the filter matched nothing."""
        return self._rows(self._send("PATCH", f"/{table}", params={"select": columns, **filters}, json=values,
                                     headers={"Prefer": "return=representation"}, retry=retry))

    # -- helpers used by the pipeline ---------------------------------------
    def notify(self, email: str | None, title: str, message: str, target_id: str) -> None:
        if not email:
            return
        try:
            self.insert("notifications", {
                "user_email": email, "title": title, "message": message[:500],
                "target_id": target_id, "read": False,
            })
        except Exception:
            log.exception("notification insert failed")

    def discord(self, content: str) -> None:
        """Post a short alert to the configured Discord webhook, if any."""
        url = get_settings().discord_webhook_url
        if not url:
            return
        try:
            httpx.post(url, json={"content": content[:1900]}, timeout=10)
        except Exception:
            log.exception("discord post failed")

    def activity(self, target_id: str, action: str, detail: str) -> None:
        try:
            self.insert("activities", {
                "target_id": target_id, "user_name": "recon-worker",
                "action": action, "detail": detail[:1000],
            })
        except Exception:
            log.exception("activity insert failed")
