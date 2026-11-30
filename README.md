# talaan-api

Talaan HTTP API: entry history, change feed, time-travel search.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. Axum routes for Talaan's own API: time-travel search, per-entry history, the change feed and the backup export. Errors are RFC 9457 problem details.

Read API under `/api/v1` (search with time travel, history, events, backup with long-poll for replicas, failed-login reports from replicas and cluster followers).

Docs: https://talaan-dev.github.io/docs/

```toml
[dependencies]
talaan-api = "0.4.1"
```

License: Apache-2.0
