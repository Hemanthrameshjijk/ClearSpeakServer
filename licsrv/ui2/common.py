"""Shared bits for the ui2 pages."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from fastapi import Request

from ..agent2 import roles


def org_session(h, request: Request, csrf: str | None = None, manage: bool = False):
    """(session, None) for an organisation's signed-in admin, else (None, response to return).
    session is (db, admin, csrf); the caller closes db (h.page closes it when given "_s")."""
    s = h.need(request, csrf)
    if not s:
        return None, h.login_redirect()
    if (r := h.gate(s)) is not None:
        return None, r
    if s[1].org_id is None:
        h.deny(s[0], "These pages are for an organisation's admins.")
    if manage and not roles.can_manage(s[1]):
        h.deny(s[0], "Only the owner or an admin can do that.")
    return s, None


def initials(name: str) -> str:
    parts = (name or "").split()
    if not parts:
        return "?"
    return (parts[0][:1] + (parts[-1][:1] if len(parts) > 1 else parts[0][1:2])).upper()


# ---- days and times in the site's time zone -------------------------------------------------------------------------
# Days (report rows, chart bars, History headings, From/To dates) are cut at midnight in this server's own time zone,
# the site's (India: IST), as every time on the pages is shown in it. Tests set TZ to a fixed zone.
TZ = None


def local_dt(d: datetime) -> datetime:
    """A stored or UTC time in the site's time zone."""
    d = d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    return d.astimezone(TZ) if TZ is not None else d.astimezone()


def local_ms(ms: int | float) -> datetime:
    """A PC time stamp (ms since 1970) in the site's time zone."""
    return local_dt(datetime.fromtimestamp((ms or 0) / 1000, timezone.utc))


def local_now() -> datetime:
    return local_dt(datetime.now(timezone.utc))


def midnight(day: date) -> datetime:
    """The start of `day` in the site's time zone (aware)."""
    if TZ is not None:
        return datetime(day.year, day.month, day.day, tzinfo=TZ)
    return datetime(day.year, day.month, day.day).astimezone()


def parse_day(text: str, default: datetime | None = None) -> datetime | None:
    """A YYYY-MM-DD from a form: the start of that day in the site's time zone, else `default`."""
    try:
        return midnight(datetime.strptime(text, "%Y-%m-%d").date())
    except ValueError:
        return default


def tz_label(when: datetime | None = None) -> str:
    """'UTC+05:30': the site's offset, for CSV headers and page notes."""
    off = (when or local_now()).utcoffset() or timedelta(0)
    mins = int(off.total_seconds() // 60)
    sign = "+" if mins >= 0 else "-"
    return f"UTC{sign}{abs(mins) // 60:02d}:{abs(mins) % 60:02d}"


def ends_in(until: datetime | None, now: datetime | None = None) -> str:
    """When something ends, in words: 'in 3 days', 'in 1 day', 'today, in 5 hours', 'within the hour', 'already'.
    Never 'in 0 days' while hours remain."""
    if until is None:
        return ""
    until = until if until.tzinfo else until.replace(tzinfo=timezone.utc)
    secs = (until - (now or datetime.now(timezone.utc))).total_seconds()
    if secs <= 0:
        return "already"
    if secs < 3600:
        return "within the hour"
    if secs < 86400:
        h = int(secs // 3600)
        return f"in {h} hour{'s' if h != 1 else ''}" if local_dt(until).date() != local_now().date() else f"today, in {h} hour{'s' if h != 1 else ''}"
    d = int(secs // 86400)
    return f"in {d} day{'s' if d != 1 else ''}"

def period(days: int, from_date: str = "", to_date: str = "") -> tuple:
    """The days a report covers, in the site's time zone: (first day, last day, number of days, custom, error).
    Without a From/To range it is the last `days` days, today included. A custom range (YYYY-MM-DD, both days included,
    up to 366 days) gives custom = {"from", "to", "start", "end"}; a range that is not valid gives an error and the `days` period."""
    today = local_now().date()
    days = max(1, min(days, 366))
    error = ""
    if from_date or to_date:
        try:
            d_from, d_to = date.fromisoformat(from_date), date.fromisoformat(to_date)
            span = (d_to - d_from).days + 1
            if span < 1:
                error = "The From date must be on or before the To date."
            elif span > 366:
                error = "Choose a range of up to 366 days."
            else:
                return d_from, d_to, span, {"from": from_date, "to": to_date, "start": d_from, "end": d_to}, ""
        except ValueError:
            error = "Enter both dates, From and To."
    return today - timedelta(days=days - 1), today, days, None, error
