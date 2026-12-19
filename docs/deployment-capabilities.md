# Deployment capability matrix

The default image and Compose file are intentionally standalone. They run the SQLite backend and do not assume an external Docker network or an upstream service.

| Capability | Default image/profile | Explicit build/runtime requirement |
| --- | --- | --- |
| SQLite mapping store | Included | `AEGIS_STORAGE_BACKEND=sqlite` |
| Redis mapping store | Not installed | Build with `--build-arg AEGIS_STORAGE_EXTRAS=redis`, then set `AEGIS_STORAGE_BACKEND=redis` |
| Redis nonce cache | Not installed | Same `redis` build capability, then set `AEGIS_NONCE_CACHE_BACKEND=redis` |
| PostgreSQL mapping store | Not installed | Build with `--build-arg AEGIS_STORAGE_EXTRAS=postgres`, set `AEGIS_STORAGE_BACKEND=postgres` and `AEGIS_POSTGRES_DSN` |
| Observability extras | Not installed by the storage build arg | Install the `observability` extra separately when enabling the corresponding exporters |
| External Docker upstreams | Disabled | Use one explicit `docker-compose.integrations.<provider>.yml` overlay; create only that provider's external network |
| Python runtime | 3.10–3.13 | CI tests all four versions; release artifacts are built on Python 3.12 |
| Process model | Single process | `/health` and `/ready` return version, commit, `deployment_mode=single_process`, pid and instance; multi-worker deployment is not a supported scale-out contract |
| Release traceability | Tag-driven | `vX.Y.Z` must equal `pyproject.toml` and `aegisgate.__version__`; the release workflow publishes matching package and image tags |

`postgresql` remains accepted as a compatibility spelling and is normalized to `postgres` before backend selection. Unknown backend, nonce-cache, security-level, or failure-action values fail during settings construction instead of silently falling back to a safer-looking but different mode.

The integration override is deliberately separate from the base profile. A clean host can run:

```bash
docker compose config
docker compose up -d
```

`docker-compose.integrations.yml` is a safe compatibility overlay and does not
attach external networks. For an intentional provider integration, create only
the provider network and select its explicit overlay:

```bash
# CLIProxyAPI
docker network create cliproxyapi_default
docker compose -f docker-compose.yml -f docker-compose.integrations.cliproxy.yml up -d

# or sub2api / AIClient-2-API with their matching overlay files
```

Multiple provider overlays may be combined only when all referenced networks
exist and `AEGIS_DOCKER_UPSTREAMS` contains the matching services. The base
profile never injects Docker upstream tokens.

Redis and PostgreSQL startup smoke checks belong to the image variant that installs the requested extra; the default SQLite image must not claim to provide those drivers.

## Security configuration checklist

Before enabling a deployment or changing its security posture, review these fields explicitly:

- `AEGIS_ENV`, HMAC/signing settings, trusted proxy IPs, and loopback/public bypass controls.
- `AEGIS_V2_TARGET_ALLOWLIST`, upstream whitelist settings, and any Docker upstream networks.
- `AEGIS_STORAGE_BACKEND`, `AEGIS_NONCE_CACHE_BACKEND`, and the matching optional extras.
- `AEGIS_LOG_FULL_REQUEST_BODY`, audit path/rotation settings, and log retention permissions. Debug bodies are field-redacted; free-form non-JSON bodies are never emitted.
- `AEGIS_ENABLE_V2_PROXY`, relay enablement, route/token files, and other startup-only settings; restart after changing them.

Audit sink failures are reported as `checks.audit=degraded` and in the `audit` health payload, but do not by themselves fail readiness; audit files rotate by UTC date/size and retain the configured number of days.

Do not treat Redis storage as full horizontal-scaling support: statistics, rate limits, compiled-rule caches, and background workers remain process-local. Use the health payload's `deployment_mode`, `version`, `commit`, and `instance` fields when diagnosing a multi-process deployment.
