# Deployment capability matrix

The default image and Compose file are intentionally standalone. They run the SQLite backend and do not assume an external Docker network or an upstream service.

| Capability | Default image/profile | Explicit build/runtime requirement |
| --- | --- | --- |
| SQLite mapping store | Included | `AEGIS_STORAGE_BACKEND=sqlite` |
| Redis mapping store | Not installed | Build with `--build-arg AEGIS_STORAGE_EXTRAS=redis`, then set `AEGIS_STORAGE_BACKEND=redis` |
| Redis nonce cache | Not installed | Same `redis` build capability, then set `AEGIS_NONCE_CACHE_BACKEND=redis` |
| PostgreSQL mapping store | Not installed | Build with `--build-arg AEGIS_STORAGE_EXTRAS=postgres`, set `AEGIS_STORAGE_BACKEND=postgres` and `AEGIS_POSTGRES_DSN` |
| Observability extras | Not installed by the storage build arg | Install the `observability` extra separately when enabling the corresponding exporters |
| External Docker upstreams | Disabled | Add `docker-compose.integrations.yml`; create only the external networks for enabled upstreams |
| Python runtime | 3.10–3.13 | CI tests all four versions; release artifacts are built on Python 3.12 |
| Process model | Single process | `/health` and `/ready` return `deployment_mode=single_process`; multi-worker deployment is not a supported scale-out contract |
| Release traceability | Tag-driven | `vX.Y.Z` must equal `pyproject.toml` and `aegisgate.__version__`; the release workflow publishes matching package and image tags |

`postgresql` remains accepted as a compatibility spelling and is normalized to `postgres` before backend selection. Unknown backend, nonce-cache, security-level, or failure-action values fail during settings construction instead of silently falling back to a safer-looking but different mode.

The integration override is deliberately separate from the base profile. A clean host can run:

```bash
docker compose config
docker compose up -d
```

For a host that intentionally connects to CLIProxyAPI, sub2api, or AIClient-2-API, first create the matching external networks and then use:

```bash
docker compose -f docker-compose.yml -f docker-compose.integrations.yml config
docker compose -f docker-compose.yml -f docker-compose.integrations.yml up -d
```

Redis and PostgreSQL startup smoke checks belong to the image variant that installs the requested extra; the default SQLite image must not claim to provide those drivers.

## Security configuration checklist

Before enabling a deployment or changing its security posture, review these fields explicitly:

- `AEGIS_ENV`, HMAC/signing settings, trusted proxy IPs, and loopback/public bypass controls.
- `AEGIS_V2_TARGET_ALLOWLIST`, upstream whitelist settings, and any Docker upstream networks.
- `AEGIS_STORAGE_BACKEND`, `AEGIS_NONCE_CACHE_BACKEND`, and the matching optional extras.
- `AEGIS_LOG_FULL_REQUEST_BODY`, audit path/rotation settings, and log retention permissions.
- `AEGIS_ENABLE_V2_PROXY`, relay enablement, route/token files, and other startup-only settings; restart after changing them.

Do not treat Redis storage as full horizontal-scaling support: statistics, rate limits, compiled-rule caches, and background workers remain process-local. Use the health payload's `deployment_mode` and `instance` fields when diagnosing a multi-process deployment.
