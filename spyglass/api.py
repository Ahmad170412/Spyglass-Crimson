from __future__ import annotations

import shutil

from flask import Blueprint, current_app, jsonify, request

from .cache import cache_stats
from .config import Settings
from .credentials import CredentialStore, PROVIDERS
from .http import redact_secrets
from .db import (
    counts,
    db_ok,
    get_run,
    list_entities,
    list_observations,
    list_runs,
    list_source_runs,
    source_health,
    utcnow,
)
from .orchestrator import (
    AGGRESSIVE_SOURCES,
    create_run,
    gate_allows_aggressive,
    start_run_in_background,
)
from .sources.registry import META_BY_ID, all_meta, get_source
from .validation import ValidationError, parse_target, parse_website

bp = Blueprint("api", __name__, url_prefix="/api")


def _settings() -> Settings:
    return current_app.extensions["spyglass_settings"]


def _availability(meta) -> dict[str, object]:
    """Whether an external scanner this source needs is on PATH."""
    if not meta.requires_binary:
        return {"available": True, "missing": None}
    found = shutil.which(meta.requires_binary) is not None
    return {
        "available": found,
        "missing": None if found else meta.requires_binary,
    }


@bp.after_request
def _no_store(response):
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.get("/health")
def health():
    settings = _settings()
    healthy = db_ok(settings.db_path)
    payload = {
        "status": "ok" if healthy else "degraded",
        "database": healthy,
        "version": settings.api_version,
        "sources_registered": len(list(all_meta())),
        "counts": counts(settings.db_path) if healthy else {},
        "cache": cache_stats(settings.db_path) if healthy else {"entries": 0, "live": 0},
        "egress": {
            **settings.egress,
            # The active modules always connect directly; say so where the
            # routing is displayed rather than only in the README.
            "active_modules": "direct",
        },
    }
    return jsonify(payload), (200 if healthy else 503)


@bp.get("/sources")
def sources():
    settings = _settings()
    health_by_source = source_health(settings.db_path)
    items = []
    for meta in all_meta():
        item = meta.public()
        item.update(_availability(meta))
        item["health"] = health_by_source.get(
            meta.id,
            {
                "status": "unknown",
                "checked_at": None,
                "latency_ms": None,
                "error": None,
            },
        )
        items.append(item)
    core = [item for item in items if item["layer"] == "core"]
    enrichment = [item for item in items if item["layer"] == "enrichment"]
    aggressive = [item for item in items if item["layer"] == "aggressive"]
    return jsonify(
        {
            "sources": items,
            "summary": {
                "core": len(core),
                "core_implemented": sum(1 for item in core if item["implemented"]),
                "enrichment": len(enrichment),
                "enrichment_implemented": sum(
                    1 for item in enrichment if item["implemented"]
                ),
                "aggressive": len(aggressive),
                "aggressive_implemented": sum(
                    1 for item in aggressive if item["implemented"]
                ),
                "aggressive_available": sum(
                    1 for item in aggressive if item["available"]
                ),
                "keyless": sum(
                    1 for item in core if item["implemented"] and not item["requires_key"]
                ),
            },
        }
    )


@bp.get("/sources/<source_id>")
def source_detail(source_id: str):
    meta = META_BY_ID.get(source_id)
    if meta is None:
        return jsonify({"error": "unknown source"}), 404
    health = source_health(_settings().db_path).get(
        source_id,
        {"status": "unknown", "checked_at": None, "latency_ms": None, "error": None},
    )
    payload = meta.public()
    payload.update(_availability(meta))
    payload["health"] = health
    return jsonify(payload)


def _settings_obj() -> Settings:
    return _settings()


def _normalize_authorization_target(value: str) -> str:
    """Normalise a target the same way a run does, so the gate compares like
    with like: ``https://example.com/path`` and ``example.com`` must resolve to
    one authorization rather than two.
    """
    try:
        return parse_target(value).value
    except ValidationError:
        try:
            return parse_website(value).value
        except ValidationError:
            return value


@bp.post("/runs")
def create_run_endpoint():
    body = request.get_json(silent=True) or {}
    target_value = str(body.get("target") or "").strip()
    mode = str(body.get("mode") or "passive").strip().lower()
    layer = body.get("layer")
    aggressive = body.get("aggressive", False)
    if not isinstance(aggressive, bool):
        return jsonify({"error": "aggressive must be a boolean"}), 400
    sources = body.get("sources")
    active_sources = body.get("active_sources")
    options = body.get("options")
    if options is not None and not isinstance(options, dict):
        return jsonify({"error": "options must be an object"}), 400

    if layer not in (None, "core", "enrichment"):
        return jsonify({"error": "layer must be core, enrichment, or omitted"}), 400

    if active_sources is not None:
        if not isinstance(active_sources, list) or not all(
            isinstance(item, str) for item in active_sources
        ):
            return jsonify({"error": "active_sources must be a list of module ids"}), 400
        if not active_sources:
            return jsonify({"error": "active_sources must not be empty"}), 400
        if not aggressive:
            return jsonify(
                {"error": "active_sources requires aggressive=true"}
            ), 400
        unknown_active = sorted(
            item for item in set(active_sources) if item not in AGGRESSIVE_SOURCES
        )
        if unknown_active:
            return jsonify(
                {"error": f"unknown active module: {', '.join(unknown_active)}"}
            ), 400

    if sources is not None:
        if not isinstance(sources, list) or not all(isinstance(s, str) for s in sources):
            return jsonify({"error": "sources must be a list of source ids"}), 400
        unknown = sorted(
            source
            for source in set(sources)
            if source not in META_BY_ID or META_BY_ID[source].layer == "aggressive"
        )
        if unknown:
            return jsonify({"error": f"unknown or unsupported source: {', '.join(unknown)}"}), 400

    if not target_value:
        return jsonify({"error": "target is required"}), 400
    if mode not in {"passive", "website"}:
        return jsonify({"error": "mode must be passive or website"}), 400

    settings = _settings_obj()
    try:
        target = parse_website(target_value) if mode == "website" else parse_target(target_value)
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    if aggressive and not gate_allows_aggressive(settings, target.value):
        return (
            jsonify(
                {
                    "error": "aggressive mode requires a recorded authorization for this target",
                    "target": target.value,
                }
            ),
            403,
        )

    try:
        handle = start_run_in_background(
            settings,
            target.value,
            mode=mode,
            layer=layer,
            sources=list(sources) if sources is not None else None,
            aggressive=aggressive,
            active_sources=(
                list(active_sources) if active_sources is not None else None
            ),
            options=options,
        )
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    except ValueError as exc:
        # Rejected run options (unknown key, wrong type) are caller errors.
        return jsonify({"error": str(exc)}), 400
    except PermissionError as exc:
        return jsonify({"error": str(exc), "target": target.value}), 403
    return jsonify(handle), 202


@bp.get("/runs")
def list_runs_endpoint():
    limit = request.args.get("limit", default=50, type=int)
    limit = max(1, min(limit, 200))
    return jsonify({"runs": list_runs(_settings_obj().db_path, limit=limit)})


@bp.get("/runs/<run_id>")
def get_run_endpoint(run_id: str):
    settings = _settings_obj()
    run = get_run(settings.db_path, run_id)
    if run is None:
        return jsonify({"error": "unknown run"}), 404
    run["source_runs"] = list_source_runs(settings.db_path, run_id)
    run["summary"] = _run_summary(run["source_runs"])
    return jsonify(run)


@bp.get("/runs/<run_id>/results")
def run_results(run_id: str):
    settings = _settings_obj()
    run = get_run(settings.db_path, run_id)
    if run is None:
        return jsonify({"error": "unknown run"}), 404
    source_runs = list_source_runs(settings.db_path, run_id)
    return jsonify(
        {
            "run": run,
            "source_runs": source_runs,
            "entities": list_entities(settings.db_path, run_id),
            "observations": list_observations(settings.db_path, run_id),
            "summary": _run_summary(source_runs),
        }
    )


def _run_summary(source_runs: list[dict]) -> dict:
    complete = sum(1 for s in source_runs if s.get("status") in {"ok", "empty", "not_found", "partial"})
    failed = sum(1 for s in source_runs if s.get("status") == "error")
    skipped = sum(1 for s in source_runs if s.get("status") == "skipped")
    return {
        "sources_total": len(source_runs),
        "complete": complete,
        "failed": failed,
        "skipped": skipped,
        "records": sum(int(s.get("record_count") or 0) for s in source_runs),
    }


@bp.get("/credentials")
def credentials_status():
    settings = _settings_obj()
    store = CredentialStore(settings.credentials_path, use_keyring=settings.use_keyring)
    configured = store.configured()
    items = []
    for provider, env_name in PROVIDERS.items():
        meta = META_BY_ID.get(provider)
        items.append(
            {
                "provider": provider,
                "label": meta.label if meta else provider,
                "env": env_name,
                "configured": bool(configured.get(provider)),
                "docs_url": meta.docs_url if meta else "",
            }
        )
    return jsonify({"credentials": items, "backend": store.backend})


@bp.put("/credentials/<provider>")
def set_credential(provider: str):
    settings = _settings_obj()
    if provider not in PROVIDERS:
        return jsonify({"error": "unknown provider"}), 404
    body = request.get_json(silent=True) or {}
    secret = str(body.get("secret") or "").strip()
    if not secret:
        return jsonify({"error": "secret is required"}), 400
    store = CredentialStore(settings.credentials_path, use_keyring=settings.use_keyring)
    store.set(provider, secret)
    return jsonify({"provider": provider, "configured": True})


@bp.delete("/credentials/<provider>")
def delete_credential(provider: str):
    settings = _settings_obj()
    if provider not in PROVIDERS:
        return jsonify({"error": "unknown provider"}), 404
    store = CredentialStore(settings.credentials_path, use_keyring=settings.use_keyring)
    store.delete(provider)
    return jsonify({"provider": provider, "configured": False})


@bp.post("/credentials/<provider>/test")

def test_credential(provider: str):
    settings = _settings_obj()
    if provider not in PROVIDERS:
        return jsonify({"error": "unknown provider"}), 404
    try:
        source = get_source(provider)
    except KeyError:
        return jsonify({"error": "provider has no test adapter"}), 404
    if not hasattr(source, "test_key"):
        return jsonify({"error": "provider cannot be tested"}), 400

    from .services import build_context, close_context

    ctx = build_context(settings)
    try:
        ok, message = source.test_key(ctx)
    except Exception as exc:  # noqa: BLE001 - report the provider failure verbatim
        ok, message = False, str(exc)
    finally:
        close_context(ctx)

    # Fixed provider messages carry no secrets, but an escaped exception can
    # embed the keyed request URL — scrub before storing or returning it.
    message = redact_secrets(message)
    _record_credential_test(settings, provider, ok, message)
    return jsonify({"provider": provider, "ok": ok, "message": message})


def _record_credential_test(settings: Settings, provider: str, ok: bool, message: str) -> None:
    from .db import connect

    with connect(settings.db_path) as conn:
        conn.execute(
            """
            INSERT INTO credential_status (provider, configured, last_tested_at, last_error, updated_at)
            VALUES (?, 1, ?, ?, ?)
            ON CONFLICT(provider) DO UPDATE SET
                last_tested_at = excluded.last_tested_at,
                last_error = excluded.last_error,
                updated_at = excluded.updated_at
            """,
            (provider, utcnow(), None if ok else message, utcnow()),
        )
        conn.commit()


@bp.post("/authorizations")

def create_authorization():
    settings = _settings_obj()
    body = request.get_json(silent=True) or {}
    target_value = str(body.get("target") or "").strip()
    if not target_value:
        return jsonify({"error": "target is required"}), 400

    target_value = _normalize_authorization_target(target_value)
    from .orchestrator import record_authorization

    ttl_days = body.get("ttl_days")
    if ttl_days is not None:
        try:
            ttl_days = int(ttl_days)
        except (TypeError, ValueError):
            return jsonify({"error": "ttl_days must be an integer"}), 400
        if ttl_days <= 0:
            return jsonify({"error": "ttl_days must be positive"}), 400

    created = record_authorization(
        settings, target_value, note=body.get("note"), ttl_days=ttl_days
    )
    return (
        jsonify(
            {
                "target": target_value,
                "created_at": created["created_at"],
                "expires_at": created["expires_at"],
                "scope": "aggressive",
            }
        ),
        201,
    )


@bp.get("/authorizations")

def list_authorizations():
    from .db import connect

    settings = _settings_obj()
    with connect(settings.db_path) as conn:
        rows = conn.execute(
            "SELECT id, target, scope, note, created_at, expires_at FROM authorizations ORDER BY id DESC"
        ).fetchall()
    return jsonify({"authorizations": [dict(row) for row in rows]})


@bp.get("/aggressive-gate")
def aggressive_gate():
    settings = _settings_obj()
    target_value = (request.args.get("target") or "").strip()
    # Callers pass whatever they typed — a URL, an AS number, a host:port — so
    # normalise before consulting the gate or it answers false for a target
    # that is in fact authorized.
    target_value = _normalize_authorization_target(target_value) if target_value else ""
    allowed = gate_allows_aggressive(settings, target_value) if target_value else False
    return jsonify({"target": target_value, "allowed": allowed})
