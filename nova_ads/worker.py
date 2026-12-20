"""Background jobs (Celery + Redis): monitors, scheduled reports/audits, retention purge, connection health.

Run:  celery -A nova_ads.worker worker -l info      and      celery -A nova_ads.worker beat -l info
Nothing here executes a change plan. Monitoring may at most DRAFT pause plans when an administrator enabled that.
"""
from __future__ import annotations

import datetime as dt
import smtplib
from email.message import EmailMessage

from celery import Celery
from celery.schedules import crontab
from sqlalchemy import delete, select

from . import analysis as A, db as D, services as S
from .config import NovaError, get_settings
from .core import SYSTEM

celery = Celery("nova_ads", broker=get_settings().redis_url, backend=get_settings().redis_url)
celery.conf.update(task_acks_late=True, worker_prefetch_multiplier=1, task_time_limit=1800, timezone="UTC",
                   beat_schedule={
                       "monitors-hourly": {"task": "nova_ads.worker.monitors", "schedule": crontab(minute=15), "args": ("hourly",)},
                       "monitors-daily": {"task": "nova_ads.worker.monitors", "schedule": crontab(hour=6, minute=0), "args": ("daily",)},
                       "monitors-weekly": {"task": "nova_ads.worker.monitors", "schedule": crontab(hour=6, minute=30, day_of_week=1), "args": ("weekly",)},
                       "monitors-monthly": {"task": "nova_ads.worker.monitors", "schedule": crontab(hour=7, minute=0, day_of_month=1), "args": ("monthly",)},
                       "scheduled-jobs": {"task": "nova_ads.worker.scheduled_jobs", "schedule": crontab(minute=0)},
                       "purge": {"task": "nova_ads.worker.purge", "schedule": crontab(hour=3, minute=30)},
                   })


@celery.task(name="nova_ads.worker.monitors")
def monitors(frequency: str | None = None) -> dict:
    with D.session_scope() as db:
        return A.run_monitors(db, frequency)


_DUE = {"daily": 86400, "weekly": 7 * 86400, "monthly": 30 * 86400}


@celery.task(name="nova_ads.worker.scheduled_jobs")
def scheduled_jobs() -> dict:
    ran = 0
    with D.session_scope() as db:
        jobs = list(db.scalars(select(D.ScheduledJob).where(D.ScheduledJob.enabled.is_(True))))
        for job in jobs:
            if job.last_run_at and D.now() - job.last_run_at < _DUE.get(job.frequency, 86400) - 600:
                continue
            try:
                end = dt.date.today() - dt.timedelta(days=1)
                start = end - dt.timedelta(days={"daily": 0, "weekly": 6}.get(job.frequency, 29))
                if job.kind == "report":
                    data = S.report(db, SYSTEM, job.account_id, job.params.get("report", "campaign"), start.isoformat(), end.isoformat())
                    body, _, ext = S.export(data, "csv")
                    summary = S.totals(data["rows"])
                    db.add(D.Report(account_id=job.account_id, kind="scheduled", data={"summary": summary, "report": job.params.get("report"), "range": [start.isoformat(), end.isoformat()]}))
                    _email(job.email, f"Nova Ads report {job.account_id} {start}..{end}", _summary_text(summary), (f"report.{ext}", body))
                elif job.kind == "audit":
                    out = A.run_audit(db, SYSTEM, job.account_id)
                    _email(job.email, f"Nova Ads audit {job.account_id}: score {out['score']} (coverage {out['coverage_pct']}%)",
                           "\n".join(f"[{f['severity']}] {f['title']}" for f in out["critical"] + out["warnings"]) or "No failing rules.", None)
                elif job.kind == "optimisation":
                    out = A.optimise(db, SYSTEM, job.account_id)
                    _email(job.email, f"Nova Ads optimisation {job.account_id}: {len(out['recommendations'])} recommendations",
                           "\n".join(f"- {r['problem']} -> {r['recommended_action']}" for r in out["recommendations"]) + "\n\nEstimates, not guarantees.", None)
                job.last_status = "ok"
            except NovaError as e:
                job.last_status = f"error: {e.code}"
            job.last_run_at = D.now()
            ran += 1
    return {"ran": ran}


def _summary_text(t: dict) -> str:
    return "\n".join(f"{k}: {v}" for k, v in t.items()) + "\n\nSource: Google Ads API. Recent conversions may still be reported."


def _email(to: str | None, subject: str, text: str, attachment: tuple[str, bytes] | None) -> None:
    s = get_settings()
    if not to or not s.smtp_host:
        return
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, s.smtp_from, to
    msg.set_content(text)
    if attachment:
        msg.add_attachment(attachment[1], maintype="text", subtype="csv", filename=attachment[0])
    with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=30) as smtp:
        smtp.starttls()
        if s.smtp_user:
            smtp.login(s.smtp_user, s.smtp_password)
        smtp.send_message(msg)


@celery.task(name="nova_ads.worker.purge")
def purge() -> dict:
    """Retention: audit log, evidence, expired sessions/states/rate limits. Plans, approvals and executions are kept."""
    s = get_settings()
    t = D.now()
    with D.session_scope() as db:
        n = {
            "audit_logs": db.execute(delete(D.AuditLog).where(D.AuditLog.ts < t - s.retention_days_audit_log * 86400)).rowcount,
            "evidence": db.execute(delete(D.Evidence).where(D.Evidence.created_at < t - s.retention_days_evidence * 86400)).rowcount,
            "sessions": db.execute(delete(D.WebSession).where(D.WebSession.expires_at < t)).rowcount,
            "oauth_states": db.execute(delete(D.OAuthState).where(D.OAuthState.expires_at < t)).rowcount,
            "rate_limits": db.execute(delete(D.RateLimit).where(D.RateLimit.window_start < t - 86400)).rowcount,
            "resolved_alerts": db.execute(delete(D.Alert).where(D.Alert.resolved_at.is_not(None), D.Alert.resolved_at < t - 180 * 86400)).rowcount,
            "oauth_pending": db.execute(delete(D.OAuthPending).where(D.OAuthPending.expires_at < t)).rowcount,
            "oauth_codes": db.execute(delete(D.OAuthCode).where(D.OAuthCode.expires_at < t - 86400)).rowcount,
            "oauth_refresh": db.execute(delete(D.OAuthRefresh).where(D.OAuthRefresh.expires_at < t)).rowcount,
            "expired_tokens": db.execute(delete(D.ApiToken).where(D.ApiToken.grant_id.is_not(None), D.ApiToken.expires_at < t - 7 * 86400)).rowcount,
        }
        D.audit(db, "system", "scheduler", "retention_purge", detail=n)
    return n
