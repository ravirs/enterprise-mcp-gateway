# Load test

The goal is under 50 ms added at p95, at 50 calls per second on one instance. **The gateway added 9.3 ms.**

| Path | Calls | p50 | p95 | p99 |
|---|---|---|---|---|
| Straight to the sample server | 1,000 | 3.1 ms | 4.2 ms | 5.5 ms |
| Through the gateway | 1,000 | 9.6 ms | 13.4 ms | 18.8 ms |

Measured on December 22, 2026, on a 4-core cloud machine that also ran the client, the sample server, Postgres,
Redis and Keycloak. Your results will differ.

In shorter runs, one instance kept up at 120 calls per second (13.5 ms added at p95). At 150 it fell behind, and
p95 rose to about 600 ms. Run more instances for higher traffic.

## Run it

`scripts/loadtest.py` needs to reach both the gateway and a sample server, so run it inside the demo network.
First raise the caller limit, because 50 calls per second is above the default of 600 a minute: set
`MCPGW_CALLER_CALLS_PER_MINUTE: 1000000` under `x-gateway-env` in `compose.yaml`. Then:

```sh
docker compose up --build --detach --wait
docker compose run --rm demo
docker compose run --rm --volume ./scripts:/app/scripts demo python -m scripts.loadtest
```
