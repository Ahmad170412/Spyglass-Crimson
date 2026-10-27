from __future__ import annotations

import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from concurrent.futures import as_completed
from datetime import datetime, timezone
from typing import Any

from .cache import Cache
from .config import Settings
from .credentials import CredentialStore
from .db import (
    connect,
    finish_source_run,
    insert_entity,
    insert_observation,
    insert_source_run,
    get_run,
    mark_source_running,
    record_source_health,
    update_run_status,
)
from .http import HttpClient, redact_secrets
from .models import SourceContext, SourceError, Target
from .sources.nvd import NvdSource
from .sources.registry import META_BY_ID, get_source, sources_for
from .validation import expand_network

# Sources that send traffic to the target. Planned only after the gate opens,
# and re-checked at execution time. Derived from the registry so a new active
# module cannot be forgotten here.
AGGRESSIVE_SOURCES = {
    meta.id for meta in META_BY_ID.values() if meta.layer == "aggressive"
}

# Core sources that depend on an earlier source's output. The orchestrator
# runs independent sources first, then fills in dependants with derived data.
DERIVED_SOURCES = {"subdomains", "nvd"}

# How many sources may run at the same time. Every source is I/O-bound
# (one upstream HTTP call, or a local subprocess), so a small pool turns a
# sequential checklist into one round-trip while keeping upstream politeness.
MAX_PARALLEL_SOURCES = 8

# Sources that operate on one address at a time when the target is a range.
# Only local-match datasets belong here: fetching one list and matching
# addresses against it costs nothing extra per address.
PER_IP_SOURCES = {"asn", "internetdb", "ptr", "tor", "spamhaus", "blocklists"}

# Sources that query an upstream API once per address. Sampling a range would
# multiply their quota cost, so they record a skip reason instead. Every other
# source that does not accept the target's kind is skipped generically by the
# same rule in run_sources().
RANGE_SKIP_REASONS = {
    "censys": "Censys lookups are capped; not run for a range",
    "passivedns": "Passive DNS is queried per address; not run for a range",
    "greynoise": "GreyNoise is quota-limited; not run for a range",
}

# Sources that are always worth including once a key exists, even when the
# caller narrows the plan with an explicit source list.
ALWAYS_PLANNED_LAYERS = {"enrichment"}

ENRICHMENT_PROVIDERS = {
    "shodan": "shodan",
    "censys": "censys",
    "ipinfo": "ipinfo",
    "otx": "otx",
    "urlscan": "urlscan",
}

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_run_id() -> str:
    return uuid.uuid4().hex[:12]


def gate_allows_aggressive(settings: Settings, target_value: str) -> bool:
    """Server-side check for aggressive modules.

    An aggressive run is allowed only when a recorded authorization exists for
    this exact target and has not expired. The UI toggle is not enforcement.
    """
    from .db import connect as _connect, init_db

    init_db(settings.db_path)
    now = utcnow()
    with _connect(settings.db_path) as conn:
        row = conn.execute(
            """
            SELECT COUNT(*) AS n FROM authorizations
            WHERE target = ?
              AND expires_at IS NOT NULL
              AND expires_at > ?
            """,
            (target_value, now),
        ).fetchone()
    return bool(row and row["n"])


def record_authorization(
    settings: Settings,
    target_value: str,
    scope: str = "aggressive",
    note: str | None = None,
    ttl_days: int | None = None,
) -> dict[str, Any]:
    """Record an authorization that expires.

    A record without an expiry would authorize the target forever, so every
    record gets one: ``ttl_days`` if given, otherwise the configured default.
    """
    from datetime import timedelta

    from .db import connect as _connect, init_db, utcnow as _now

    days = settings.authorization_ttl_days if ttl_days is None else ttl_days
    if days <= 0:
        raise ValueError("Authorization ttl_days must be positive")
    init_db(settings.db_path)
    created_at = datetime.now(timezone.utc)
    expires_at = (created_at + timedelta(days=days)).isoformat(timespec="seconds")
    with _connect(settings.db_path) as conn:
        conn.execute(
            """
            INSERT INTO authorizations (target, scope, note, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (target_value, scope, note, _now(), expires_at),
        )
        conn.commit()
    return {"created_at": _now(), "expires_at": expires_at}


# A CIDR and an ASN are conceptually IP targets: they run the IP source list,
# with the orchestrator sampling addresses for ranges.
PLAN_KIND = {"cidr": "ip", "asn": "ip"}


def build_plan(
    kind: str,
    layer: str | None,
    mode: str,
    sources: list[str] | None = None,
    *,
    include_aggressive: bool = False,
    active_sources: list[str] | None = None,
) -> list[str]:
    """Return the ordered source ids for a run.

    ``sources`` narrows the core sources to the ones the caller selected.
    Enrichment providers stay in the plan (they record their own skip reason
    when no key is configured), and derived sources always run last.
    ``active_sources`` optionally narrows the gated modules; omitting it plans
    every active module for an aggressive run.
    """
    metas = sources_for(
        PLAN_KIND.get(kind, kind),
        layer=layer,
        include_aggressive=include_aggressive,
    )
    # Active modules act on exactly one host. Ranges and ASNs are sampled and
    # enriched passively only, even if the caller asked for aggressive mode.
    if kind in {"cidr", "asn"}:
        metas = [meta for meta in metas if meta.layer != "aggressive"]
    if sources is not None:
        requested = set(sources)
        metas = [
            meta
            for meta in metas
            if meta.id in requested
            or meta.layer in ALWAYS_PLANNED_LAYERS
            or meta.id in DERIVED_SOURCES
            # `sources` narrows the passive plan; an aggressive opt-in still adds
            # its module, and the gate has already been checked by the caller.
            or meta.layer == "aggressive"
        ]
    plan = []
    for meta in metas:
        if meta.id in DERIVED_SOURCES:
            continue
        plan.append(meta.id)
    if active_sources is not None:
        requested_active = set(active_sources)
        plan = [
            source_id
            for source_id in plan
            if source_id not in AGGRESSIVE_SOURCES or source_id in requested_active
        ]
    # Run dependants (subdomains) after everything else.
    for meta in metas:
        if meta.id in DERIVED_SOURCES:
            plan.append(meta.id)
    return plan


def _select_ips(target: Target, settings: Settings) -> tuple[list[str], dict[str, Any]]:
    """Return the IP addresses to enrich, plus a note about sampling."""
    if target.kind == "ip":
        return [str(target.ip)], {}
    if target.kind == "cidr":
        expansion = expand_network(target.network, limit=settings.max_ips_per_run)
        note = {
            "sampled": len(expansion.addresses),
            "total": expansion.total,
            "truncated": expansion.truncated,
        }
        return expansion.addresses, note
    return [], {}


def run_sources(
    settings: Settings,
    run_id: str,
    target: Target,
    plan: list[str],
    budget_seconds: float,
    options: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Execute the plan in parallel, honoring the run budget.

    Independent sources run concurrently in a small pool — they are all
    I/O-bound upstream lookups, so a sequential checklist is pure waiting.
    Each source keeps its own timeout and its half-budget ceiling, so one
    hung upstream still cannot stretch the run. Derived sources (subdomains,
    NVD matching) run last, fed by whatever the independent sources found.
    """
    ctx = SourceContext(
        settings=settings,
        cache=Cache(settings.db_path),
        http=HttpClient(
            timeout=settings.source_timeout,
            user_agent=settings.user_agent,
            retries=settings.http_retries,
            proxy=settings.proxy_url,
        ),
        options=dict(options or {}),
    )
    creds = CredentialStore(
        settings.credentials_path, use_keyring=settings.use_keyring
    )
    configured = creds.configured()
    budget_start = time.monotonic()
    results: list[dict[str, Any]] = []
    derived: dict[str, Any] = {}

    try:
        # Pass 1: decide, without touching the network, what each planned
        # source will do — run it, or record why it cannot.
        runnable: list[dict[str, Any]] = []
        deferred: list[str] = []
        for source_id in plan:
            meta = META_BY_ID.get(source_id)
            if meta is None:
                continue

            reason = None
            # Per-address sources act on CIDR targets one address at a time;
            # the target's own kind ("cidr") would fail their accepts check.
            per_ip = target.kind == "cidr" and source_id in PER_IP_SOURCES
            if time.monotonic() - budget_start >= budget_seconds:
                reason = "run budget exhausted"
            elif meta.layer == "aggressive" and not gate_allows_aggressive(
                settings, target.value
            ):
                reason = "authorization required for aggressive sources"
            elif meta.requires_key and not configured.get(
                ENRICHMENT_PROVIDERS.get(source_id, source_id)
            ):
                reason = "no API key configured"
            elif source_id in DERIVED_SOURCES:
                deferred.append(source_id)
                continue
            elif not per_ip and not get_source(source_id).accepts_target(target):
                reason = RANGE_SKIP_REASONS.get(source_id) if target.kind == "cidr" else None
                reason = reason or f"{meta.label} does not accept {target.kind} targets"

            if reason is not None:
                _record_skipped(settings, run_id, source_id, reason)
                results.append({"source": source_id, "status": "skipped", "error": reason})
                continue

            if per_ip:
                ips, note = _select_ips(target, settings)
                if not ips:
                    reason = "no addresses to sample"
                    _record_skipped(settings, run_id, source_id, reason)
                    results.append(
                        {"source": source_id, "status": "skipped", "error": reason}
                    )
                    continue
                runnable.append(
                    {"source_id": source_id, "kind": "per_ip", "ips": ips, "note": note}
                )
            else:
                runnable.append({"source_id": source_id, "kind": "single"})

        # Pass 2: run the independent sources concurrently. Every task starts
        # marked "running" so the dashboard shows real in-flight work instead
        # of inferring it from plan order.
        records: dict[str, dict[str, Any]] = {}
        if runnable:
            workers = max(1, min(MAX_PARALLEL_SOURCES, len(runnable)))
            pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="src")
            futures = {}
            try:
                for task in runnable:
                    remaining = budget_seconds - (time.monotonic() - budget_start)
                    if remaining <= 0:
                        source_id = task["source_id"]
                        reason = "run budget exhausted"
                        _record_skipped(settings, run_id, source_id, reason)
                        records[source_id] = {
                            "source": source_id, "status": "skipped", "error": reason
                        }
                        continue
                    task["allowance"] = min(remaining, budget_seconds / 2.0)
                    task["row_id"] = mark_source_running(
                        settings.db_path, run_id, task["source_id"]
                    )
                    futures[
                        pool.submit(_execute_task, task, settings, run_id, ctx, target)
                    ] = task
                for future in as_completed(futures):
                    task = futures[future]
                    try:
                        record = future.result()
                    except Exception as exc:  # noqa: BLE001 - task already guards; belt and braces
                        record = _task_crashed(settings, run_id, task, exc)
                    records[task["source_id"]] = record
                    _harvest(task["source_id"], record, derived)
            finally:
                # Abandon stragglers rather than join them: each task's own
                # allowance already bounded it, and waiting would let one hung
                # upstream hold the whole run open.
                pool.shutdown(wait=False, cancel_futures=True)
        results.extend(
            records[task["source_id"]]
            for task in runnable
            if task["source_id"] in records
        )

        # Pass 3: derived sources, fed by what the independent sources found.
        for source_id in deferred:
            if time.monotonic() - budget_start >= budget_seconds:
                reason = "run budget exhausted"
                _record_skipped(settings, run_id, source_id, reason)
                results.append({"source": source_id, "status": "skipped", "error": reason})
                continue
            if source_id == "subdomains":
                names = derived.get("hostnames") or []
                _record_subdomains(settings, run_id, names, results)
            elif source_id == "nvd":
                _record_nvd(
                    settings, run_id, target, derived.get("fingerprints") or [],
                    ctx, budget_seconds, budget_start, results,
                )
    finally:
        ctx.http.close()

    return results


def _execute_task(
    task: dict[str, Any],
    settings: Settings,
    run_id: str,
    ctx: SourceContext,
    target: Target,
) -> dict[str, Any]:
    """Run one source on a worker thread and persist its outcome.

    The per-source allowance is enforced here: on timeout the inner worker is
    abandoned rather than joined, so one hung upstream cannot hold the run —
    or the pool slot — past its allowance.
    """
    source_id = task["source_id"]
    row_id = task["row_id"]
    started = time.monotonic()

    def finish(
        status: str,
        *,
        record_count: int = 0,
        error: str | None = None,
        data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        duration_ms = int((time.monotonic() - started) * 1000)
        finish_source_run(
            settings.db_path, row_id, status,
            record_count=record_count, error=error, data=data, duration_ms=duration_ms,
        )
        healthy = status in {"ok", "empty", "not_found", "partial"}
        record_source_health(
            settings.db_path, source_id,
            "ok" if healthy else "error",
            latency_ms=duration_ms,
            error=None if healthy else (error or status),
        )
        record: dict[str, Any] = {
            "source": source_id,
            "status": status,
            "record_count": record_count,
            "duration_ms": duration_ms,
        }
        if data is not None:
            record["data"] = data
        if error is not None:
            record["error"] = error
        return record

    if task["kind"] == "per_ip":
        return _run_per_ip(
            settings, run_id, task, ctx, deadline=started + task["allowance"]
        )

    outcome = _run_single(source_id, target, ctx, task["allowance"])
    return finish(
        outcome["status"],
        record_count=outcome.get("record_count", 0),
        error=outcome.get("error"),
        data=outcome.get("data"),
    )


def _task_crashed(
    settings: Settings, run_id: str, task: dict[str, Any], exc: Exception
) -> dict[str, Any]:
    """Last-resort handler: a task that failed outside its own error paths."""
    source_id = task["source_id"]
    error = f"{source_id} failed: {redact_secrets(str(exc))}"
    try:
        finish_source_run(settings.db_path, task["row_id"], "error", error=error)
    except Exception:  # noqa: BLE001 - the run must survive its own bookkeeping
        pass
    return {"source": source_id, "status": "error", "error": error}


def _run_single(
    source_id: str,
    target: Target,
    ctx: SourceContext,
    allowance: float,
) -> dict[str, Any]:
    """Run one source with its own timeout. Never raises, never writes.

    No single source may take more than its allowance — half of the *total*
    budget — because one hung upstream would otherwise consume everything.
    On timeout the worker is abandoned rather than joined: waiting would
    block the run and let a hung upstream defeat the budget entirely. The
    abandoned thread is bounded by its own HTTP timeout.
    """
    source = get_source(source_id)
    started = time.monotonic()
    pool = ThreadPoolExecutor(max_workers=1)
    future = pool.submit(source.run, target, ctx)
    try:
        result = future.result(timeout=allowance)
    except FutureTimeout:
        future.cancel()
        return {
            "status": "error",
            "error": f"{source_id} timed out after {allowance:.1f}s",
            "duration_ms": int((time.monotonic() - started) * 1000),
        }
    except SourceError as exc:
        return {
            "status": "error",
            "error": redact_secrets(str(exc)),
            "duration_ms": int((time.monotonic() - started) * 1000),
        }
    except Exception as exc:  # noqa: BLE001 - a single source must never kill the run
        return {
            "status": "error",
            "error": redact_secrets(f"{source_id} failed: {exc}"),
            "duration_ms": int((time.monotonic() - started) * 1000),
        }
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    return {
        "status": result.status,
        "record_count": result.record_count,
        "data": result.data,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }

def _run_per_ip(
    settings: Settings,
    run_id: str,
    task: dict[str, Any],
    ctx: SourceContext,
    *,
    deadline: float,
) -> dict[str, Any]:
    """Run one source across sampled addresses of a range, by deadline.

    One row per source, not one per sampled address: the plan's source count
    should reflect the plan, not the size of the range. Each address gets a
    share of the time left, so a hung address cannot consume the whole sample.
    """
    source_id = task["source_id"]
    ips: list[str] = task["ips"]
    note: dict[str, Any] = task["note"]
    row_id = task["row_id"]
    started = time.monotonic()
    ok = 0
    errors = 0
    collected: list[dict[str, Any]] = []
    error_messages: list[str] = []

    for index, address in enumerate(ips):
        now = time.monotonic()
        remaining = deadline - now
        if remaining <= 0:
            break
        # Fair share of the time left, with a floor so a single address still
        # gets a real chance; the deadline is the hard bound either way.
        left = len(ips) - index
        allowance = min(remaining, max(remaining / left, 1.0))
        ip_target = Target(kind="ip", value=address, raw=address, ip=_ip(address))
        record = _run_single(source_id, ip_target, ctx, allowance)
        if record.get("status") in {"ok", "empty", "not_found", "partial"}:
            ok += 1
            if record.get("data"):
                collected.append(record["data"])
        else:
            errors += 1
            if record.get("error"):
                error_messages.append(str(record["error"]))

    duration_ms = int((time.monotonic() - started) * 1000)
    status = "ok" if ok else ("error" if errors else "empty")
    error = "; ".join(error_messages) if error_messages and not ok else None
    finish_source_run(
        settings.db_path, row_id, status,
        record_count=ok, error=error,
        data={"note": note, "sampled": len(ips), "results": collected},
        duration_ms=duration_ms,
    )
    record_source_health(
        settings.db_path, source_id,
        "ok" if ok else "error",
        latency_ms=duration_ms,
        error=None if ok else (error or "no addresses answered"),
    )
    return {
        "source": source_id,
        "status": status,
        "record_count": ok,
        "ip_count": len(ips),
        "errors": errors,
        "note": note,
        "results": collected,
        "duration_ms": duration_ms,
    }


def _ip(address: str):
    import ipaddress

    return ipaddress.ip_address(address)


def _hostname_like(value: str) -> bool:
    """Dotted, unquoted, and not an address: safe to record as a hostname."""
    if not value or len(value) > 253 or " " in value or "/" in value or "." not in value:
        return False
    import ipaddress

    try:
        ipaddress.ip_address(value)
    except ValueError:
        return True
    return False


def _record_subdomains(
    settings: Settings, run_id: str, hostnames: list[str], results: list[dict[str, Any]]
) -> None:
    if not hostnames:
        insert_source_run(
            settings.db_path, run_id, "subdomains", "empty", record_count=0,
            error="no certificate hostnames to derive from",
        )
        results.append({"source": "subdomains", "status": "empty", "record_count": 0, "error": "no certificate hostnames to derive from"})
        return
    seen: set[str] = set()
    unique = []
    for name in hostnames:
        lowered = str(name).lower().rstrip(".")
        if lowered and lowered not in seen:
            seen.add(lowered)
            unique.append(lowered)
    data = {"subdomains": unique, "count": len(unique), "derived_from": "ct"}
    insert_source_run(
        settings.db_path, run_id, "subdomains", "ok", record_count=len(unique), data=data
    )
    for name in unique:
        insert_entity(settings.db_path, run_id, "hostname", name, {"hostname": name}, "subdomains")
    results.append({"source": "subdomains", "status": "ok", "record_count": len(unique), "data": data})


def _record_skipped(settings: Settings, run_id: str, source_id: str, reason: str) -> None:
    insert_source_run(settings.db_path, run_id, source_id, "skipped", error=reason)


def _record_nvd(
    settings: Settings,
    run_id: str,
    target: Target,
    fingerprints: list[dict[str, Any]],
    ctx: SourceContext,
    budget_seconds: float,
    budget_start: float,
    results: list[dict[str, Any]],
) -> None:
    """Derived source: match harvested CPE fingerprints against the NVD.

    Marked "running" while it paces through its lookups — it can take longer
    than the parallel phase when the cache is cold.
    """
    row_id = mark_source_running(settings.db_path, run_id, "nvd")
    started = time.monotonic()
    if started - budget_start >= budget_seconds:
        finish_source_run(
            settings.db_path, row_id, "skipped", error="run budget exhausted",
            duration_ms=0,
        )
        results.append(
            {"source": "nvd", "status": "skipped", "error": "run budget exhausted"}
        )
        return

    status = "error"
    data: dict[str, Any] | None = None
    error: str | None = None
    count = 0
    try:
        result = NvdSource().match(
            ctx, fingerprints, deadline=budget_start + budget_seconds
        )
        status, data, count = result.status, result.data, result.record_count
    except SourceError as exc:
        error = str(exc)

    duration_ms = int((time.monotonic() - started) * 1000)
    finish_source_run(
        settings.db_path, row_id, status,
        record_count=count, error=error, data=data, duration_ms=duration_ms,
    )
    healthy = status in {"ok", "empty", "not_found", "partial"}
    record_source_health(
        settings.db_path, "nvd",
        "ok" if healthy else "error",
        latency_ms=duration_ms,
        error=None if healthy else error,
    )
    record: dict[str, Any] = {
        "source": "nvd",
        "status": status,
        "record_count": count,
        "duration_ms": duration_ms,
    }
    if data is not None:
        record["data"] = data
    if error is not None:
        record["error"] = error
    results.append(record)


def _harvest(source_id: str, record: dict[str, Any], derived: dict[str, Any]) -> None:
    """Capture cross-source outputs the orchestrator feeds into later steps."""
    data = record.get("data")
    if isinstance(data, dict):
        if source_id == "ct":
            names = data.get("hostnames") or []
            if names:
                derived["hostnames"] = names
        _harvest_fingerprints(source_id, data, derived)
    # Per-IP sources aggregate one payload per sampled address under
    # "results"; each address can contribute its own service fingerprints.
    payloads = record.get("results")
    if isinstance(payloads, list):
        for payload in payloads:
            if isinstance(payload, dict):
                _harvest_fingerprints(source_id, payload, derived)
    return


def _harvest_fingerprints(
    source_id: str, data: dict[str, Any], derived: dict[str, Any]
) -> None:
    """Collect CPE fingerprints for the derived NVD CVE matcher."""
    fingerprints = derived.setdefault("fingerprints", [])
    seen: set[str] = derived.setdefault("_fingerprint_seen", set())

    def add(item: dict[str, Any]) -> None:
        if item["cpe"] in seen:
            return
        seen.add(item["cpe"])
        fingerprints.append(item)

    if source_id == "nmap":
        for port in data.get("open_ports") or []:
            if not isinstance(port, dict):
                continue
            for cpe in port.get("cpes") or []:
                if cpe:
                    add({
                        "cpe": str(cpe),
                        "port": port.get("port"),
                        "product": port.get("product"),
                        "version": port.get("version"),
                        "origin": "nmap",
                    })
    elif source_id == "internetdb":
        for cpe in data.get("cpes") or []:
            if cpe:
                add({"cpe": str(cpe), "port": None, "origin": "internetdb"})


def extract_entities(
    settings: Settings,
    run_id: str,
    target: Target,
    results: list[dict[str, Any]],
) -> None:
    """Persist normalized entities and observations from source results."""
    hosts: set[str] = set()
    ips: set[str] = set()

    if target.kind == "domain" and target.host:
        hosts.add(target.host)
    if target.kind == "ip" and target.ip:
        ips.add(str(target.ip))

    flattened: list[dict[str, Any]] = []
    for record in results:
        # Per-IP sources aggregate one row per source and keep each address's
        # payload under "results"; expand them so every sampled address still
        # contributes entities and observations.
        payloads = record.get("results")
        if isinstance(payloads, list) and payloads:
            flattened.extend(
                {"source": record.get("source"), "data": payload}
                for payload in payloads
                if isinstance(payload, dict)
            )
        else:
            flattened.append(record)

    for record in flattened:
        source_id = record.get("source")
        data = record.get("data")
        if not isinstance(data, dict):
            continue

        if source_id == "dns":
            records = data.get("records") or {}
            for address in records.get("A") or []:
                ips.add(str(address))
            for address in records.get("AAAA") or []:
                ips.add(str(address))
            for record_entry in data.get("records", {}).get("MX") or []:
                host = record_entry.get("host") if isinstance(record_entry, dict) else None
                if host:
                    hosts.add(str(host).lower().rstrip("."))
            insert_entity(
                settings.db_path, run_id, "dns", str(target.value),
                {"records": records, "host": data.get("host")}, source_id,
            )

        elif source_id == "rdap":
            insert_entity(
                settings.db_path, run_id, "registration", str(target.value),
                {k: v for k, v in data.items() if k != "status"}, source_id,
            )

        elif source_id == "ct":
            for cert in data.get("certificates") or []:
                if not isinstance(cert, dict):
                    continue
                name = str(cert.get("name") or cert.get("common_name") or "").lower().rstrip(".")
                if not name:
                    continue
                insert_entity(
                    settings.db_path, run_id, "certificate", name,
                    {k: v for k, v in cert.items() if k != "status"}, source_id,
                )
            for hostname in data.get("hostnames") or []:
                lowered = str(hostname).lower().rstrip(".")
                if lowered:
                    hosts.add(lowered)

        elif source_id == "subdomains":
            for hostname in data.get("subdomains") or []:
                hosts.add(str(hostname).lower().rstrip("."))

        elif source_id == "asn":
            for key in ("asn", "as_name", "prefix", "country", "registry", "allocation"):
                if data.get(key):
                    insert_entity(
                        settings.db_path, run_id, "asn", str(data.get("asn") or target.value),
                        {k: v for k, v in data.items() if k != "status"}, source_id,
                    )
                    break

        elif source_id == "internetdb":
            address = str(data.get("ip") or target.value)
            ips.add(address)
            insert_entity(
                settings.db_path, run_id, "host", address,
                {k: v for k, v in data.items() if k != "status"}, source_id,
            )
            vulns = data.get("vulns") or []
            if vulns:
                insert_observation(
                    settings.db_path, run_id, source=source_id, category="exposure",
                    severity="medium", title=f"{len(vulns)} CVE(s) referenced for {address}",
                    detail=", ".join(str(v) for v in vulns[:20]),
                    data={"vulns": vulns},
                )

        elif source_id in ENRICHMENT_PROVIDERS:
            _harvest_enrichment(settings, run_id, source_id, data)

        elif source_id == "wayback":
            for archived_host in data.get("hosts") or []:
                hosts.add(str(archived_host).lower().rstrip("."))

        elif source_id == "tor":
            if data.get("is_tor_exit"):
                insert_observation(
                    settings.db_path, run_id, source=source_id, category="anonymity",
                    severity="info",
                    title=f"{data.get('ip') or target.value} is a Tor exit node",
                    detail="Address appears on the Tor Project's bulk exit list.",
                    data={"dataset": data.get("dataset"), "list_size": data.get("list_size")},
                )

        elif source_id == "spamhaus":
            matches = data.get("matches") or []
            if matches:
                netblocks = ", ".join(str(item.get("cidr")) for item in matches[:10])
                sbl = ", ".join(
                    str(item.get("sblid")) for item in matches if item.get("sblid")
                )
                insert_observation(
                    settings.db_path, run_id, source=source_id, category="reputation",
                    severity="high",
                    title=f"{data.get('ip') or target.value} is listed in Spamhaus DROP",
                    detail=netblocks + (f" ({sbl})" if sbl else ""),
                    data={"matches": matches},
                )

        elif source_id == "passivedns":
            # Historical answers extend the entity graph: addresses this name
            # used before, and names that resolved here.
            for address in data.get("observed_ips") or []:
                ips.add(str(address))
            for record in data.get("records") or []:
                if not isinstance(record, dict):
                    continue
                if record.get("rrtype") not in {"cname", "ptr", "ns", "mx"}:
                    continue
                answer = str(record.get("answer") or "").lower().rstrip(".")
                if _hostname_like(answer):
                    hosts.add(answer)

        elif source_id == "commoncrawl":
            for archived_host in data.get("hosts") or []:
                hosts.add(str(archived_host).lower().rstrip("."))

        elif source_id == "openphish":
            matched = [str(url) for url in data.get("matched") or []]
            if matched:
                insert_observation(
                    settings.db_path, run_id, source=source_id, category="reputation",
                    severity="high",
                    title=f"{data.get('domain') or target.value} appears in live phishing",
                    detail=" · ".join(matched[:5])
                    + (f" (+{len(matched) - 5} more)" if len(matched) > 5 else ""),
                    data={"matched": matched[:20], "feed_size": data.get("feed_size")},
                )

        elif source_id == "blocklists":
            matches = data.get("matches") or []
            if matches:
                listing = ", ".join(
                    f"{item.get('cidr')} ({item.get('feed')})"
                    for item in matches[:10]
                    if isinstance(item, dict)
                )
                insert_observation(
                    settings.db_path, run_id, source=source_id, category="reputation",
                    severity="high",
                    title=f"{data.get('ip') or target.value} is listed as an attack source",
                    detail=listing,
                    data={"matches": matches[:20]},
                )

        elif source_id == "greynoise":
            classification = str(data.get("classification") or "")
            if data.get("seen") and classification in {"malicious", "benign"}:
                insert_observation(
                    settings.db_path, run_id, source=source_id, category="exposure",
                    severity="high" if classification == "malicious" else "info",
                    title=(
                        f"{data.get('ip') or target.value} is observed scanning the internet "
                        f"({classification})"
                    ),
                    detail="GreyNoise classifies this address from its own sensors; "
                    f"last seen {data.get('last_seen') or 'recently'}.",
                    data={
                        "classification": classification,
                        "noise": data.get("noise"),
                        "riot": data.get("riot"),
                        "link": data.get("link"),
                    },
                )

        elif source_id == "http":
            host = str(data.get("host") or target.value)
            insert_entity(
                settings.db_path, run_id, "enrichment", f"http:{host}",
                {k: v for k, v in data.items() if k != "status"}, source_id,
            )
            title = data.get("title") or host
            insert_observation(
                settings.db_path, run_id, source=source_id, category="surface",
                severity="info",
                title=f"HTTP {data.get('status_code')} on {host}",
                detail=f"{title} · {data.get('server') or 'no Server header'}"
                + (f" · {len(data.get('missing_security_headers') or [])} security headers missing"
                   if data.get("missing_security_headers") else ""),
                data={
                    "redirect": data.get("redirect"),
                    "missing_security_headers": data.get("missing_security_headers"),
                },
            )
            # Severity-ranked posture findings from the same single request.
            audit = [item for item in (data.get("audit") or []) if isinstance(item, dict)]
            for finding in audit[:8]:
                insert_observation(
                    settings.db_path, run_id, source=source_id, category="surface",
                    severity=str(finding.get("severity") or "info"),
                    title=f"{finding.get('title')} on {host}",
                    detail=finding.get("detail"),
                    data={"check": finding.get("id")},
                )

        elif source_id == "nmap":
            address = str(data.get("ip") or target.value)
            ports = data.get("open_ports") or []
            insert_entity(
                settings.db_path, run_id, "host", address,
                {
                    "ip": address,
                    "host": data.get("host"),
                    "host_up": data.get("host_up"),
                    "open_ports": ports,
                    "ports_scanned": data.get("ports_scanned"),
                },
                source_id,
            )
            if ports:
                listing = ", ".join(
                    f"{port.get('port')}/{port.get('protocol') or 'tcp'}"
                    f" ({port.get('service') or 'unknown'}"
                    + (
                        f" {port.get('product')} {port.get('version')}".rstrip()
                        if port.get("product") or port.get("version")
                        else ""
                    )
                    + ")"
                    for port in ports[:20]
                    if isinstance(port, dict)
                )
                insert_observation(
                    settings.db_path, run_id, source=source_id, category="exposure",
                    severity="medium",
                    title=f"{len(ports)} open TCP port(s) on {address}",
                    detail=listing,
                    data={"ports": ports, "ports_scanned": data.get("ports_scanned")},
                )

        elif source_id == "nvd":
            matches = [
                match for match in (data.get("matches") or [])
                if isinstance(match, dict)
            ]
            # One finding per CVE, highest score first, capped: the full list
            # lives on the Vulnerabilities card regardless.
            for match in matches[:10]:
                severity = str(match.get("severity") or "info")
                products = ", ".join(
                    str(product) for product in (match.get("products") or [])[:4]
                ) or str(target.value)
                ports = match.get("ports") or []
                where = f" on port {ports[0]}" if ports else ""
                insert_observation(
                    settings.db_path, run_id, source=source_id,
                    category="vulnerability", severity=severity,
                    title=f"{match.get('cve')} affects {products}{where}",
                    detail=(
                        (str(match.get("summary") or "").strip() + " — ")
                        if match.get("summary") else ""
                    )
                    + "matched by service version: potential, not verified. "
                    "Verify with Template checks.",
                    data={
                        "cve": match.get("cve"),
                        "score": match.get("score"),
                        "url": match.get("url"),
                        "products": match.get("products"),
                        "ports": ports,
                        "basis": data.get("basis"),
                    },
                )

        elif source_id == "nuclei":
            host = str(data.get("host") or target.value)
            findings = [
                finding for finding in (data.get("findings") or [])
                if isinstance(finding, dict)
            ]
            insert_entity(
                settings.db_path, run_id, "enrichment", f"nuclei:{host}",
                {
                    "host": host,
                    "url": data.get("url"),
                    "finding_count": len(findings),
                    "truncated": data.get("truncated"),
                },
                source_id,
            )
            for finding in findings:
                label = (
                    finding.get("name")
                    or finding.get("template")
                    or "Template match"
                )
                insert_observation(
                    settings.db_path, run_id, source=source_id, category="vulnerability",
                    severity=str(finding.get("severity") or "info"),
                    title=f"{label} on {host}",
                    detail=" · ".join(
                        part for part in (
                            str(finding.get("template") or ""),
                            str(finding.get("matched_at") or ""),
                        ) if part
                    ),
                    data=finding,
                )

        elif source_id == "tls":
            host = str(data.get("host") or target.value)
            cert = data.get("certificate")
            if isinstance(cert, dict) and cert:
                insert_entity(
                    settings.db_path, run_id, "certificate", f"tls:{host}",
                    {
                        "host": host,
                        "port": data.get("port"),
                        "protocol": data.get("protocol"),
                        "cipher": data.get("cipher"),
                        "verified": data.get("verified"),
                        "verify_error": data.get("verify_error"),
                        **cert,
                    },
                    source_id,
                )
                expired = bool(cert.get("expired"))
                expiring = bool(cert.get("expiring_soon"))
                unverified = data.get("verified") is False
                if expired:
                    severity = "high"
                    title = (
                        f"Certificate for {host} expired on {cert.get('not_after') or '?'}"
                    )
                elif unverified:
                    severity = "high"
                    title = f"Certificate for {host} does not validate"
                elif expiring:
                    severity = "medium"
                    title = (
                        f"Certificate for {host} expires in "
                        f"{cert.get('days_until_expiry')} days"
                    )
                else:
                    severity = "info"
                    title = f"Certificate for {host} is valid until {cert.get('not_after')}"
                insert_observation(
                    settings.db_path, run_id, source=source_id, category="surface",
                    severity=severity,
                    title=title,
                    detail=(
                        f"{data.get('protocol') or 'TLS'} · "
                        f"{(data.get('cipher') or {}).get('name') or 'no cipher'} · "
                        f"{cert.get('issuer_cn') or cert.get('issuer') or 'unknown issuer'}"
                        f" · {cert.get('san_count') or 0} SAN(s)"
                        + (f" · {data.get('verify_error')}" if data.get("verify_error") else "")
                    ),
                    data={
                        "verified": data.get("verified"),
                        "verify_error": data.get("verify_error"),
                        "not_after": cert.get("not_after"),
                        "days_until_expiry": cert.get("days_until_expiry"),
                        "matches_host": cert.get("matches_host"),
                        "sha256": cert.get("sha256"),
                    },
                )

        elif source_id == "axfr":
            host = str(data.get("domain") or target.value)
            if data.get("allowed"):
                insert_entity(
                    settings.db_path, run_id, "enrichment", f"axfr:{host}",
                    {
                        "domain": host,
                        "server": data.get("server"),
                        "nameserver": data.get("nameserver"),
                        "record_count": data.get("record_count"),
                        "types": data.get("types"),
                        "truncated": data.get("truncated"),
                    },
                    source_id,
                )
                insert_observation(
                    settings.db_path, run_id, source=source_id, category="exposure",
                    severity="high",
                    title=f"{host} allows a full DNS zone transfer",
                    detail=(
                        f"{data.get('record_count')} records served by "
                        f"{data.get('nameserver')} ({data.get('server')}) — anyone can "
                        "request this zone. Restrict transfers to named secondaries."
                    ),
                    data={"types": data.get("types"), "server": data.get("server")},
                )
            else:
                insert_observation(
                    settings.db_path, run_id, source=source_id, category="surface",
                    severity="info",
                    title=f"Zone transfer refused for {host}",
                    detail=(
                        f"{(data.get('nameservers') or [])} answered "
                        f"{data.get('outcome')}: expected and healthy."
                    ),
                    data={"outcome": data.get("outcome"), "attempts": data.get("attempts")},
                )

    for hostname in sorted(hosts):
        insert_entity(settings.db_path, run_id, "hostname", hostname, {"hostname": hostname}, None)
    for address in sorted(ips):
        insert_entity(settings.db_path, run_id, "ip", address, {"ip": address}, None)


def _harvest_enrichment(
    settings: Settings, run_id: str, source_id: str, data: dict[str, Any]
) -> None:
    key = str(data.get("ip") or data.get("domain") or source_id)
    insert_entity(
        settings.db_path, run_id, "enrichment", f"{source_id}:{key}",
        {k: v for k, v in data.items() if k != "status"}, source_id,
    )


# Run options the API accepts. Anything else is rejected rather than
# silently dropped, so a typo in the caller shows up as an error.
RUN_OPTIONS = {
    "version_detect": bool,  # nmap -sV: service versions + CPE fingerprints
}


def _normalize_options(options: dict[str, Any] | None) -> dict[str, Any]:
    if not options:
        return {}
    unknown = sorted(set(options) - set(RUN_OPTIONS))
    if unknown:
        raise ValueError(f"unknown run option: {', '.join(unknown)}")
    normalized: dict[str, Any] = {}
    for key, value in options.items():
        expected = RUN_OPTIONS[key]
        if not isinstance(value, expected):
            raise ValueError(f"run option {key} must be {expected.__name__}")
        normalized[key] = value
    return normalized


def create_run(
    settings: Settings,
    target_value: str,
    mode: str = "passive",
    layer: str | None = None,
    target: Target | None = None,
    sources: list[str] | None = None,
    aggressive: bool = False,
    active_sources: list[str] | None = None,
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    from .validation import ValidationError, parse_target, parse_website

    if target is None:
        target = parse_website(target_value) if mode == "website" else parse_target(target_value)

    if (
        target.kind == "cidr"
        and target.network is not None
        and target.network.num_addresses > settings.max_cidr_hosts
    ):
        raise ValidationError(
            f"CIDR is larger than the {settings.max_cidr_hosts}-address limit"
        )

    if aggressive and target.kind in {"cidr", "asn"}:
        raise ValidationError(
            "active modules require a single host; CIDR and ASN targets are passive only"
        )

    from .db import init_db

    init_db(settings.db_path)  # idempotent; keeps first-run and test paths safe
    run_id = new_run_id()

    # Never plan an aggressive source unless the gate is open right now. A
    # direct caller asking for one without an authorization gets an error
    # rather than a silently downgraded passive run.
    if aggressive and not gate_allows_aggressive(settings, target.value):
        raise PermissionError(
            "aggressive mode requires a recorded authorization for this target"
        )
    if active_sources is not None:
        unknown = sorted(set(active_sources) - AGGRESSIVE_SOURCES)
        if unknown:
            raise ValidationError(
                f"not an active module: {', '.join(unknown)}"
            )
        if not active_sources:
            raise ValidationError("active_sources must not be empty")
        if not aggressive:
            raise ValidationError("active_sources requires aggressive=true")
    include_aggressive = bool(aggressive)
    normalized_options = _normalize_options(options)
    plan = build_plan(
        target.kind,
        layer,
        mode,
        sources,
        include_aggressive=include_aggressive,
        active_sources=active_sources,
    )
    meta = {
        "plan": plan,
        "layer": layer,
        "requested_mode": mode,
        "requested_sources": list(sources) if sources is not None else None,
        "requested_active_sources": (
            list(active_sources) if active_sources is not None else None
        ),
        "aggressive": include_aggressive,
        "options": normalized_options,
        "budget_seconds": settings.run_budget_seconds,
    }
    insert_row = connect(settings.db_path)
    try:
        insert_row.execute(
            """
            INSERT INTO runs (id, target, target_kind, mode, status, created_at, meta_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                target.value,
                target.kind,
                "aggressive" if include_aggressive else "passive",
                "queued",
                utcnow(),
                _dumps(meta),
            ),
        )
        insert_row.commit()
    finally:
        insert_row.close()

    return {"id": run_id, "target": target.value, "target_kind": target.kind, "plan": plan}


def _dumps(value: Any) -> str:
    import json

    return json.dumps(value, default=str)


def execute_run(settings: Settings, run_id: str) -> dict[str, Any]:
    """Run the plan for an existing run row and persist results."""
    run = get_run(settings.db_path, run_id)
    if run is None:
        raise KeyError(f"Unknown run: {run_id}")

    meta = run.get("meta") or {}
    plan = meta.get("plan") or []
    blocked = [
        source_id
        for source_id in plan
        if source_id in AGGRESSIVE_SOURCES
        and not gate_allows_aggressive(settings, run["target"])
    ]
    for source_id in blocked:
        _record_skipped(
            settings, run_id, source_id, "authorization required for aggressive sources"
        )
    if blocked:
        plan = [source_id for source_id in plan if source_id not in blocked]
    raw_budget = meta.get("budget_seconds")
    budget = (
        float(raw_budget)
        if raw_budget is not None
        else settings.run_budget_seconds
    )
    kind = run["target_kind"]
    raw_target = run["target"]

    if kind == "domain":
        from .validation import parse_website

        target = parse_website(raw_target)
    else:
        from .validation import parse_target

        target = parse_target(raw_target)

    update_run_status(settings.db_path, run_id, "running", started_at=utcnow())
    try:
        results = run_sources(
            settings, run_id, target, plan, budget,
            options=meta.get("options"),
        )
        extract_entities(settings, run_id, target, results)
        update_run_status(settings.db_path, run_id, "complete", finished_at=utcnow())
    except Exception as exc:  # noqa: BLE001 - surface orchestration failure on the run
        update_run_status(settings.db_path, run_id, "error", finished_at=utcnow(), error=str(exc))
        raise
    return {"id": run_id, "status": "complete", "results": results}


def start_run_in_background(
    settings: Settings,
    target_value: str,
    mode: str = "passive",
    layer: str | None = None,
    sources: list[str] | None = None,
    aggressive: bool = False,
    active_sources: list[str] | None = None,
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a run and execute it on a worker thread. Returns the run handle."""
    import threading

    created = create_run(
        settings,
        target_value,
        mode=mode,
        layer=layer,
        sources=sources,
        aggressive=aggressive,
        active_sources=active_sources,
        options=options,
    )
    run_id = created["id"]

    def _worker() -> None:
        try:
            execute_run(settings, run_id)
        except Exception:  # noqa: BLE001 - the run row already carries the error
            pass

    thread = threading.Thread(target=_worker, daemon=True, name=f"run-{run_id}")
    thread.start()
    return {"id": run_id, "target": created["target"], "plan": created["plan"], "status": "queued"}
