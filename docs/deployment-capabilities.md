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
