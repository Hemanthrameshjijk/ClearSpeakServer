"""Admin Server (on-prem) pages of the new portal layout: Overview, Agents, Add agents, Calls, Alerts, Settings,
Server, ... Each module has `register(app, h)`; `h` is the helpers object `licsrv.web.register` returns.
Registered on an Admin Server only, so the Cloud portal is unchanged."""


def register(app, h) -> None:
    from . import agents, calls, control, org, overview, technical

    for m in (overview, agents, calls, control, org, technical):
        m.register(app, h)
