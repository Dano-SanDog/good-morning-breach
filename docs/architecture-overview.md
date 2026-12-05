# Architecture Overview

Good Morning Breach is a private, loopback-only application for a single-machine deployment. It combines a React single-page client, a Go/Gin HTTPS API and scheduler, PostgreSQL, local collection and analysis jobs, and SMTP and Slack delivery.

The runtime uses one Go process for the HTTP server and background jobs. PostgreSQL provides the shared application state.

## Main directories

| Directory | Purpose |
---|---
| `cmd/` | Executable entry points for the server, migrations, collection, bootstrap, and SMTP testing. |
| `internal/httpserver/` | Gin HTTPS routing, request limits, security headers, CSRF, sessions, and JSON API handlers. |
| `internal/identity/` | Password authentication, lockout, sessions, password reset, accounts, roles, and authorization. |
| `internal/catalog/` | Source and category records and administration rules. |
| `internal/ingest/` | Source-specific collection adapters and story normalization. |
| `internal/store/postgres/` | PostgreSQL persistence and filtered story queries. |
| `internal/analyzer/` | Categories, risk, sentiment, CVE extraction, and MITRE ATT&CK tags. |
| `internal/alerting/` | Alert scheduling, user story selection, email and Slack rendering, retries, and delivery records. |
| `internal/contentrights/` | Central gate that decides whether a story may display an excerpt or summary. |
| `internal/retention/` | Deletion of expired stories and delivery records. |
| `internal/secrets/` | Local data-key handling and AES-GCM encryption of Slack webhooks. |
| `internal/applog/` | Private, structured JSON application logging. |
| `src/` | React and TypeScript single-page client. |
| `migrations/` | Versioned PostgreSQL schema migrations. |
| `design/` | Design assets and the static design preview. |
| `reports/` | Source-license and terms research. |

The normative documents are `REQUIREMENTS.md` for behavior, `ARCHITECTURE.md` for components and technology, `SECURITY.md` for security controls, and `DESIGN.md` for the interface.

## Entry points

### Server

`cmd/server` is the primary entry point. It:

1. Loads TLS certificates and application secrets.
2. Opens PostgreSQL.
3. Configures the Gin HTTPS server.
4. Starts authentication and API middleware.
5. Starts collection, alert, retention, and analysis-backfill schedulers.
6. Serves the embedded React build.

The server listens only on loopback addresses.

### Collection

`cmd/collect` performs a one-shot collection run. It uses the restricted `gb_app` database role and a PostgreSQL advisory lock, so collection cannot overlap itself through the server or another CLI run.

### Installation and maintenance

- `cmd/migrate` applies the versioned database schema.
- `cmd/bootstrap` creates the initial administrator locally. There is no HTTP account-signup flow.
- `cmd/smtptest` verifies SMTP configuration without touching the database.

## Architecture diagram

```mermaid
flowchart LR
    subgraph Browser["Browser / React SPA"]
        UI[Dashboard<br/>Sign-in<br/>Alert settings<br/>Admin screens]
    end

    subgraph App["Go process"]
        HTTP[HTTPS / Gin API]
        AUTH[Identity<br/>sessions and authorization]
        STORE[Story store]
        SRC[Source registry]
        COLLECT[Collector]
        ANALYZE[Analyzer]
        ALERT[Alerting scheduler]
        RETAIN[Retention job]
        RIGHTS[Content rights gate]
        AUDIT[Audit log]
    end

    subgraph PostgreSQL["PostgreSQL"]
        DB[(Accounts<br/>Stories<br/>Sources<br/>Settings<br/>Delivery records)]
    end

    subgraph External["External services"]
        SOURCES[Licensed news sources]
        MITRE[MITRE ATT&CK bundle]
        SMTP[SMTP provider]
        SLACK[Slack webhooks]
        HIBP[HIBP range API]
    end

    UI -->|JSON over HTTPS| HTTP
    HTTP --> AUTH
    HTTP --> STORE
    HTTP --> SRC
    HTTP --> ALERT
    HTTP --> AUDIT

    AUTH --> DB
    STORE --> DB
    SRC --> DB
    ALERT --> DB
    AUDIT --> DB
    RETAIN --> DB

    COLLECT --> SOURCES
    COLLECT --> STORE
    COLLECT --> SRC
    ANALYZE --> MITRE
    ANALYZE --> STORE
    ALERT --> RIGHTS
    RIGHTS --> STORE
    ALERT --> SMTP
    ALERT --> SLACK
    AUTH --> HIBP
```

## Main data flows

### Collection

1. The server or `cmd/collect` starts the collector.
2. The collector reads enabled sources and their persisted poll intervals.
3. External feeds are fetched through the SSRF-protected outbound HTTP client.
4. Responses are size-limited, normalized to plain text, and deduplicated by canonical link.
5. Stories and source associations are persisted.
6. Collection successes or failures and source status are recorded.

### Analysis

1. The analyzer receives collected headlines.
2. It applies local semantic cues, structured source hints, CVE extraction, and pinned ATT&CK technique-name matching.
3. It assigns categories, risk, sentiment, CVEs, and ATT&CK techniques.
4. Results are persisted by story.
5. A deterministic fallback ensures stories are always analyzed.

No collected content is sent to an external AI or analysis service.

### Dashboard

1. React sends an authenticated API request.
2. Gin checks session validity, CSRF, authorization, and ownership.
3. The story store applies filters, risk ordering, pagination, and content-rights rules.
4. The API returns only displayable fields.
5. React renders story data as text or safe links.

All dashboard output passes through `contentrights.Gate`, preventing prohibited excerpts or summaries from reaching the browser.

### Alert delivery

1. The alert scheduler runs every minute.
2. It compares each user's schedule and channel state with newly collected stories.
3. It filters by collection time and minimum risk.
4. It applies content-rights rules and limits the result to 10 stories.
5. Email and Slack channels render and deliver independently.
6. Every attempt records success or failure, channel, time, and cause.

A failure in one channel does not prevent delivery through another.

### Retention

The periodic retention job deletes stories older than 365 days and delivery records older than 90 days. It uses bounded batches and continues processing the second table if the first fails.

## Trust boundaries

- **Browser to HTTP API:** authentication, session timeout, CSRF, and server-side authorization are enforced before domain work.
- **External sources to collector:** outbound URLs and addresses are guarded against SSRF, redirects are refused, and collected content is treated as untrusted.
- **Server to PostgreSQL:** migration ownership and runtime DML use separate database roles.
- **Server to providers:** SMTP and Slack are isolated behind channel adapters. Secrets are never exposed to the client.
- **Content output:** one gate controls dashboard and alert rendering.

Business rules remain in domain packages. Gin handlers, React code, SQL, and vendor adapters do not become sources of application policy.
