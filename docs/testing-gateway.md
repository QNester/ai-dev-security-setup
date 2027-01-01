# Testing the gateway workflow

This runbook covers `config generate`, `config apply`, and the managed LiteLLM
process on macOS arm64. Run the smoke tests on a disposable machine or VM.

## Preconditions

```bash
cd dist/macos-arm64
chmod +x sandboxctl sandboxctl-linux-arm64
shasum -a 256 -c SHA256SUMS
./sandboxctl version
./sandboxctl status
```

`status` must show an existing installation. `config apply` and
`gateway up --bundle` use the owner/AI accounts recorded in that state.

## 1. Portable unit tests

Requires a Go 1.22 toolchain.

```bash
gofmt -l cmd internal tests
go vet ./...
go test -race ./...
go test ./internal/configapply/... ./internal/gateway/... -v
```

Expected: everything passes. The `configapply` and `gateway` tests skip when run
as root because they need a normal account for ownership checks.

Covered:

- bundle validation, destination mapping, `0600` modes, secret merge, one-time
  key generation, dry-run, rollback on failure;
- gateway URL and health endpoint, env-file permissions, stale pid handling,
  start/status/stop against a fake LiteLLM process.

## 2. Config apply smoke test

Create a throwaway bundle. The provider key is intentionally fake.

```bash
./sandboxctl config generate --tool pi \
  --model sonnet=anthropic/claude-sonnet-4-5 \
  --api-key sk-test-not-real \
  --output /tmp/sandbox-gateway-test
```

Preview, then apply:

```bash
./sandboxctl config apply --bundle /tmp/sandbox-gateway-test --dry-run
./sandboxctl config apply --bundle /tmp/sandbox-gateway-test
```

The command asks for sudo because it writes the AI account's home. Expected
output includes `applied N files`, `generated a new LiteLLM gateway key`, and
`next: sandboxctl gateway up`.

Verify modes and ownership:

```bash
stat -f '%Sp %Su:%Sg %N' \
  ~/.config/ai-sandbox/litellm/config.yaml \
  ~/.config/ai-sandbox/litellm/env \
  ~/.config/ai-sandbox/litellm/run

sudo stat -f '%Sp %Su:%Sg %N' \
  /Users/ai-dev/.pi/agent/models.json \
  /Users/ai-dev/.pi/agent/settings.json \
  /Users/ai-dev/.secrets/env
```

Expected: `-rw-------` (`600`) for files, owner home files owned by `ai-dev`.
The original provider key must not appear in AI files:

```bash
sudo grep -R "sk-test-not-real" /Users/ai-dev/.pi /Users/ai-dev/.secrets 2>/dev/null
```

Apply again and confirm the key is reused (no "generated a new key" line):

```bash
./sandboxctl config apply --bundle /tmp/sandbox-gateway-test
```

## 3. Gateway process smoke test without a provider

Use a fake `litellm` executable so the test does not call any real API.

```bash
mkdir -p /tmp/fakebin
cat > /tmp/fakebin/litellm <<'EOF'
#!/bin/sh
python3 - "$@" <<'PY'
import http.server, sys
args = sys.argv[1:]
port = int(args[args.index("--port") + 1])
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.endswith("/models"):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"data":[{"id":"sonnet"}]}')
        else:
            self.send_response(404)
            self.end_headers()
    def log_message(self, *args):
        pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
PY
EOF
chmod +x /tmp/fakebin/litellm
```

Start, inspect, query, stop:

```bash
PATH=/tmp/fakebin:$PATH ./sandboxctl gateway up
PATH=/tmp/fakebin:$PATH ./sandboxctl gateway status

key=$(sed -n 's/^LITELLM_MASTER_KEY=//p' "$HOME/.config/ai-sandbox/litellm/env" | tr -d "'\"")
curl -sS -H "Authorization: Bearer $key" http://127.0.0.1:4000/v1/models

pid=$(cat "$HOME/.config/ai-sandbox/litellm/run/litellm.pid")
ps -o user,pid,command -p "$pid"

PATH=/tmp/fakebin:$PATH ./sandboxctl gateway down
PATH=/tmp/fakebin:$PATH ./sandboxctl gateway status
```

Expected:

- `up` reports `started`, `status` reports `running`;
- `curl` returns a JSON model list;
- `ps` shows the owner account, not `root`;
- `down` reports `stopped` and removes the pid file.

Idempotency and stale pid checks:

```bash
PATH=/tmp/fakebin:$PATH ./sandboxctl gateway up
PATH=/tmp/fakebin:$PATH ./sandboxctl gateway up   # must not start a second process
pid=$(cat "$HOME/.config/ai-sandbox/litellm/run/litellm.pid")
kill -9 "$pid"
PATH=/tmp/fakebin:$PATH ./sandboxctl gateway status   # stale pid file
PATH=/tmp/fakebin:$PATH ./sandboxctl gateway up       # replaces the stale record
PATH=/tmp/fakebin:$PATH ./sandboxctl gateway down
```

## 4. Real LiteLLM

Without the fake `PATH`:

```bash
./sandboxctl gateway up
./sandboxctl gateway status --json
```

The first start installs LiteLLM into
`~/.local/share/ai-sandbox/litellm-venv` and may take several minutes.
`/v1/models` should become healthy even with the fake provider key. A real chat
request will return an upstream authentication error — that is expected.

To test a full Pi request, regenerate the bundle with a real provider key (or
point `--upstream` at a mock OpenAI-compatible server), apply it, then:

```bash
./sandboxctl gateway up
sudo ./sandboxctl enter --tool pi --start-dir /Users/ВЫ/Developer
```

Ask Pi for a short answer. Stop the gateway afterwards:

```bash
./sandboxctl gateway down
```

## 5. One-command setup path

A fresh bundle can be applied and started together:

```bash
./sandboxctl gateway up --bundle /tmp/sandbox-gateway-test
```

This is the command to use when `gateway up` reports
`LiteLLM config is missing`.

## 6. VM backend checklist

`./sandboxctl status` must report the `vm` backend. The bundle must use a
host address reachable from the guest, not `127.0.0.1`:

```bash
./sandboxctl config generate --tool pi \
  --model sonnet=anthropic/claude-sonnet-4-5 \
  --api-key sk-test-not-real \
  --gateway http://host.lima.internal:4000/v1 \
  --allow-insecure-http \
  --output /tmp/sandbox-gateway-vm

./sandboxctl gateway up --bundle /tmp/sandbox-gateway-vm --bind 0.0.0.0
```

`host.lima.internal` resolves to the host from current Lima guests. If it does
not resolve, use the Lima host address (`192.168.5.2` by default) or a host LAN
address instead. `--bind 0.0.0.0` exposes LiteLLM on host interfaces, so keep
the port restricted to trusted networks.

Verify the guest side:

```bash
limactl shell sandboxctl -- sudo ls -l /home/ai-dev/.pi/agent /home/ai-dev/.secrets/env
limactl shell sandboxctl -- sudo sed -n '1,20p' /home/ai-dev/.pi/agent/models.json
```

Query the gateway from the guest:

```bash
key=$(sed -n 's/^LITELLM_MASTER_KEY=//p' "$HOME/.config/ai-sandbox/litellm/env" | tr -d "'\"")
limactl shell sandboxctl -- curl -sS \
  -H "Authorization: Bearer $key" \
  http://host.lima.internal:4000/v1/models
```

Then launch Pi from the host with `enter --tool pi`.

## 7. Troubleshooting

- `LiteLLM config is missing` — use `gateway up --bundle DIR` or run
  `config apply --bundle DIR` first.
- `config apply requires an installed sandbox` — run `install` first.
- `LiteLLM is not installed` — normally auto-installed; check the gateway log at
  `~/.config/ai-sandbox/litellm/run/litellm.log`.
- Port already in use — change `litellm_base_url` in the config used by
  `install`/`update`, regenerate the bundle with `--gateway`, and apply again.
- VM cannot reach the gateway — the bundle still points at `127.0.0.1`; use a
  host address reachable from the guest and `--allow-insecure-http`.
- Permission errors — `config apply` and `gateway up --bundle` re-exec through
  sudo automatically; run them from an interactive terminal.
