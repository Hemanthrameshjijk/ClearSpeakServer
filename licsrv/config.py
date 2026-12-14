from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LICSRV_", env_file=".env", extra="ignore")

    # cloud = ClearSpeak Cloud (Super Admin: sells, makes customers, certifies Admin Servers).
    # onprem = a customer's Admin Server: one organisation, signs its agents' licenses under a certificate from the Cloud.
    mode: str = "cloud"
    database_url: str = "sqlite:///./licsrv.db"
    # Signing key: an encrypted file made by scripts/newkey.py, opened with the passphrase.
    signing_key_file: Path = Path("signing.key")
    key_passphrase: str = ""
    # The public key the ClearNAI app trusts (hex). If set, the server refuses to start with any other signing key,
    # so licenses the app would reject can never be issued by mistake.
    expected_public_key: str = ""
    # Signs the admin session cookie. Must be long and random in production.
    session_secret: str = ""
    session_hours: int = 8
    remember_days: int = 30  # "Keep me signed in on this device" on the sign-in page
    cookie_secure: bool = True  # set false only for local http testing
    max_failed_logins: int = 5
    # Per network address: this many wrong sign-ins within the window blocks that address for the window.
    max_failed_logins_per_ip: int = 20
    login_ip_window_minutes: int = 15
    lockout_minutes: int = 15
    min_days: int = 1
    max_days: int = 400
    public_url: str = "http://127.0.0.1:8000"
    # Payments. "mock" = a fake checkout for local testing (never use in production); "razorpay" = real payments.
    payment_provider: str = "mock"
    razorpay_key_id: str = ""
    razorpay_key_secret: str = ""
    razorpay_webhook_secret: str = ""
    currency: str = "INR"
    seat_price_paise: int = 29900  # price of one seat for one month, in paise (INR 299.00). Placeholder: set your real price.
    max_seats: int = 5000
    max_months: int = 24
    # Reverse proxy / tunnel (cloudflared, Caddy) on these addresses: the visitor's address is read from the
    # CF-Connecting-IP or X-Forwarded-For header they send. Comma-separated. Requests from anywhere else use the socket address.
    trusted_proxies: str = "127.0.0.1,::1"
    # The ClearSpeak app checking in (online licenses).
    agent_checkin_hours: int = 6  # how often the app should check in
    agent_default_grace_days: int = 3  # a PC that has not checked in for this long stops working (per org, changeable)
    agent_min_version: str = ""  # apps older than this are asked to update ("" = no minimum)
    activation_code_hours: int = 72  # an unused activation code stops working after this long
    # Cloud: optional certificate chain (text file, one CLNCRT1 per line) when the online key is not the root key itself
    # (made by scripts/make_cloud_key.py). The root key can then stay offline.
    chain_file: Path | None = None
    server_code_hours: int = 72  # an unused Admin Server activation code stops working after this long
    # On-prem: where ClearSpeak Cloud is, this server's own key, and how often it checks in.
    cloud_url: str = "https://clearspeak.quantanex.io"
    server_key_file: Path = Path("server.key")
    server_checkin_hours: int = 12
    # On-prem only: no seat limit stops licenses being made (neither the organisation's seats nor the seats in the
    # certificate from the Cloud). Seats used are still counted and reported. Ignored in cloud mode.
    unlimited_seats: bool = False
    # Agent API v2: where uploaded logs, recordings and releases are kept, and how long data stays (days).
    data_dir: Path = Path("data")
    keep_events_days: int = 365
    # Call form ("Call insights"): on for every organisation, as before. LICSRV_SHOW_CALL_FORM=0 switches it off; then
    # LICSRV_CALL_FORM_ORGS (comma-separated organisation ids) gives it only to those (client feedback, page 5).
    show_call_form: bool = True
    call_form_orgs: str = ""
    keep_perf_days: int = 30
    keep_logs_days: int = 30
    keep_recordings_days: int = 30
    keep_transcripts_days: int = 90


settings = Settings()


def call_form_enabled(org_id: str | None) -> bool:
    """The one check for whether an organisation has the Call form (menu, pages, call page and the fill request). Fails closed:
    no organisation, or one that is not listed, does not have it. Enabling it is configuration only; nothing is deleted."""
    if not org_id:
        return False
    return settings.show_call_form or org_id in {x.strip() for x in settings.call_form_orgs.split(",") if x.strip()}
