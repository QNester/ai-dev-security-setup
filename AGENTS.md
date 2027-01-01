# Project working agreements

## Product principle: minimize manual work

The operator should never have to copy generated files around or start
supporting services by hand. Every workflow must finish in a usable state.

Concrete rules:

- When `sandboxctl` generates configuration, the workflow must have an
  automated apply step (`config apply`) that installs it at the real
  destination (AI home, owner home, secrets file, service config) with the
  correct owner and mode. `--output` is only an explicit export escape hatch,
  not the normal way to use generated files.
- When a workflow needs LiteLLM or another helper service, `sandboxctl` starts
  it, verifies it is healthy, and can stop or report its status. Do not end an
  answer or a command with instructions such as "now copy this file" or "now
  run `litellm ...` yourself".
- Interactive prompts collect missing required values. Non-interactive runs
  still fail closed with usage errors and must never block waiting for input.
- Automation must stay within the existing privilege boundaries: root-owned
  files remain root-owned, AI-owned files remain AI-owned. Never widen
  permissions to avoid a privilege transition.
- Applies must be idempotent, verifiable, and reversible. A failed apply must
  roll back or stop without leaving a half-configured host.
- Prefer extending the existing plan/backend architecture over adding ad-hoc
  shell commands. The project uses only the Go standard library.
