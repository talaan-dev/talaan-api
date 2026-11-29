# talaan-api

Talaan HTTP API: entry history, change feed, time-travel search.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. Axum routes for Talaan's own API: time-travel search, per-entry history, the change feed and the backup export. Errors are RFC 9457 problem details.

```toml
[dependencies]
talaan-api = { git = "https://github.com/talaan-dev/talaan-api", tag = "v0.1.0" }
```

License: Apache-2.0
