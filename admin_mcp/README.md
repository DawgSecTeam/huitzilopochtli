# Huitz admin MCP

The stdio bridge runs on the agent runner's machine. It sends authenticated requests
to the configured Huitz engine, which owns competition state and workflow jobs.
The engine and ranked boxes use their existing dependencies.

## Setup

From the repository checkout, use Python 3.10 or later.

```sh
python -m venv .venv
.venv/bin/python -m pip install -r requirements-mcp.txt
```

Set `HUITZILOPOCHTLI_ENGINE_URL` and `HUITZILOPOCHTLI_ADMIN_TOKEN` in the runner's
environment. Configure the same token on the engine. The bridge accepts loopback
HTTP for tests and HTTPS for deployed engines. The existing
`HUITZILOPOCHTLI_ALLOW_INSECURE_ENGINE=1` option permits plain HTTP on an isolated
lab network.

All examples use an absolute checkout path. The full catalog is loaded by default.
Append `--profile workflow` to the command arguments to expose only scenario and
competition reads plus deployment, teardown, and operation status. Both profiles
use the same engine admin token.

### OpenCode

Add a local server to the `mcp.servers` section in OpenCode v2. OpenCode v1
uses the server entry directly under `mcp`. Launch it from the checkout and
omit the v2-specific `cwd`, `codemode`, and `protocol` fields. In v1,
`timeout` is a number in milliseconds.

```json
{
  "mcp": {
    "servers": {
      "huitz": {
        "type": "local",
        "command": ["/path/to/huitzilopochtli/.venv/bin/python", "-m", "admin_mcp"],
        "cwd": "/path/to/huitzilopochtli",
        "codemode": false,
        "protocol": "legacy",
        "timeout": {"execution": 35000},
        "environment": {
          "HUITZILOPOCHTLI_ENGINE_URL": "{env:HUITZILOPOCHTLI_ENGINE_URL}",
          "HUITZILOPOCHTLI_ADMIN_TOKEN": "{env:HUITZILOPOCHTLI_ADMIN_TOKEN}"
        }
      }
    }
  }
}
```

Check the registration with `opencode mcp list`. [OpenCode MCP configuration](https://opencode.ai/docs/mcp-servers/#local)

### DeepSeek Harness

Add an entry to the harness plugin configuration for the agent's scope.

```yaml
- id: mcp-huitz
  name: '@deepseek-ai/dsh-mcp-client'
  config:
    serverName: huitz
    transport: stdio
    command: /path/to/huitzilopochtli/.venv/bin/python
    args: ['-m', admin_mcp]
    cwd: /path/to/huitzilopochtli
    env:
      HUITZILOPOCHTLI_ENGINE_URL: !!js process.env.HUITZILOPOCHTLI_ENGINE_URL
      HUITZILOPOCHTLI_ADMIN_TOKEN: !!js process.env.HUITZILOPOCHTLI_ADMIN_TOKEN
```

The tools appear with the `mcp__huitz__` prefix. [DeepSeek Harness MCP configuration](https://github.com/deepseek-ai/deepseek-harness/blob/master/packages/mcp/mcp-client/README.md#minimal-configuration)

### Hermes Agent

Add this to `~/.hermes/config.yaml`. Supply both variables to the Hermes process,
for example through its local `.env` file.

```yaml
mcp_servers:
  huitz:
    command: /path/to/huitzilopochtli/.venv/bin/python
    args: ['-m', admin_mcp]
    cwd: /path/to/huitzilopochtli
    timeout: 35
    env:
      HUITZILOPOCHTLI_ENGINE_URL: "${HUITZILOPOCHTLI_ENGINE_URL}"
      HUITZILOPOCHTLI_ADMIN_TOKEN: "${HUITZILOPOCHTLI_ADMIN_TOKEN}"
```

Restart Hermes and check that Huitz tools are available. [Hermes MCP configuration](https://hermes-agent.nousresearch.com/docs/user-guide/features/mcp#basic-configuration-reference)

## Deploy, inspect, and clean up

1. Call `list_scenarios` to find current scenario names.
2. Call `deploy_competition` with settings such as the following and a `warm_count`
   for each entry in the ordered lineup.

   ```json
   {
     "settings": {
       "name": "Ranked smoke test",
       "slug": "ranked-smoke-test-1",
       "scenarios": [{"name": "My ranked scenario"}],
       "max_players": 4,
       "duration_s": 900
     },
     "warm_count": 2
   }
   ```

3. Poll `get_operation_status` with the returned `operation_id`. The statuses are
   `pending`, `succeeded`, and `failed`. Huitz starts the draft when every pool
   reaches readiness. On a failure, inspect the draft and warm status before
   continuing with the individual admin tools. Repeating the same deployment
   request returns its existing operation, even after completion or failure.
   Use a fresh slug for a new deployment.
4. Use `get_competition` to check roster, run slots, or standings during a test.
   Player joins, agent check-ins, and test assertions run in the test harness.
5. Call `teardown_competition` with the competition ID and poll its operation until
   `succeeded`. Huitz retries pending cleanup through its sweeper. Use
   `export_results` to retrieve the CSV and `delete_competition` to remove the
   ended record if desired.

The full profile also covers direct lifecycle controls, pool management, seat
actions, audit, build and health checks, scenario imports, and enrollment token
issuance. Mount it only in runners trusted with engine admin access. Explicit
seat and enrollment actions can return credentials in tool results.

Run the MCP integration suite with the SDK installed alongside test dependencies.

```sh
python -m pytest -q tests/integration/test_admin_mcp.py
```
