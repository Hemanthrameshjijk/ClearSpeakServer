"""Agent API v2 and the Admin Panel pages built on it (docs/agent-api-v2.md): enrolment, teams and roles, signed
policies, events, logs, live agents and commands, recordings, transcripts, live listen and updates.

Kept apart from the v1 code: its own tables (none of the existing ones change), its own routes (/v2/agent/... and new
pages), registered from main.create_app. An app or a server that does not use it behaves as before."""
