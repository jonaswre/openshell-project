---
name: osbx-network-credentials
description: Use when an osbx sandbox cannot reach a host, or needs an API key, token or login, even if the user just says "the sandbox can't download", "403 from the proxy", "connection refused", "add my OpenAI key" or "let it reach the registry". Covers diagnosing blocked requests (`osbx policy log`/`check`), allow and deny rules, pending approvals, policy presets, and secrets that the proxy injects without the sandbox ever seeing them.
license: Apache-2.0
compatibility: osbx 0.1 with the OpenShell CLI ≥ 0.1.11. sbx-compatible `policy` and `secret` commands; OpenShell-specific limits are called out below.
---

# osbx: network policy and credentials

Every sandbox reaches the network only through OpenShell's egress proxy, and
the proxy allows only what the policy names. Secrets live on the host: the
sandbox sees a **placeholder**, and the proxy swaps in the real value only on
requests to that secret's hosts. Sandbox lifecycle lives in `osbx-lifecycle`.

## Inside a sandbox

When `SANDBOX_NAME` is set, report the destination, port and reason for
access. Give the user a host command with the actual name in place of
`app-box`. For example, request
`osbx policy allow network --sandbox app-box api.example.com:443` for
a blocked HTTPS host or `osbx secret set --sandbox app-box github` for a
missing GitHub credential. Keep secret values out of chat and logs.
Retry the original operation after the user applies the change.

## Unblock a request on the host

Work this loop until the request goes through:

1. **Find the block.** Run the failing command, then:

   ```sh
   osbx policy log app-box --json            # allowed and blocked connections, with host and port
   osbx policy check network pypi.org --sandbox app-box --json
   ```

2. **Confirm the host is meant to be reachable.** Allowing a host is a
   security decision: allow what the task needs (a package index, an API the
   user named), and ask the user about anything else.
3. **Allow it, scoped to the sandbox:**

   ```sh
   osbx --no-input policy allow network --sandbox app-box files.pythonhosted.org,pypi.org
   ```

   Rules apply live to running sandboxes; no restart. Omit `--sandbox` only
   when the user wants the host open for every sandbox.
4. **Retry** the original command.

Rule syntax:

- `RESOURCES` is a comma-separated list of hosts, `*.domain` wildcards, IPs or
  CIDRs, each optionally with `:PORT`.
- A host without a port allows 80 and 443. Name other ports explicitly
  (`registry.internal:5000`).
- `--method`, `--path` and `--query` narrow a rule to HTTP requests.
- Deny rules always win: `osbx policy deny network HOST`.
- Remove with `osbx policy rm network --resource HOST [--sandbox S]` or
  `--id ID` from `osbx policy ls`.

### Pending approvals

OpenShell drafts a rule for each blocked request. A human can answer them:

```sh
osbx policy approval ls --json
osbx policy approval respond ID --option allow         # allow, allow-global, deny, dismiss
```

Prefer an explicit `policy allow` that you can explain; answer approvals the
user asked you to handle.

### Presets

`osbx policy init balanced|allow-all|deny-all` replaces the global preset.
*balanced* covers AI providers, package registries and code hosts. Change
the preset only on the user's request.

Under **allow-all**, OpenShell's DNS resolves only names already in the
policy, so the **first** connection to a new host fails and the rule is
approved automatically within seconds. Retry once after a short wait before
treating it as a real block.

### Hard limits

- **No UDP** leaves a sandbox (no QUIC, no custom DNS, no UDP games or VPNs).
  UDP rules are stored but have no effect.
- `osbx policy show SANDBOX` prints the rendered OpenShell policy when you
  need to see exactly what applies.

## Credentials

**The agent never handles secret values.** Do not ask the user to paste a
key into the chat, and do not write keys into files or `-e` flags. Have the
user store the secret on the host, in their own terminal:

```sh
osbx secret set openai                 # prompts for the key
osbx secret set openai --oauth         # ChatGPT sign-in, for Codex
osbx secret import --all               # take ANTHROPIC_API_KEY, OPENAI_API_KEY, GH_TOKEN, … from the environment
osbx secret ls                         # what is stored (values never shown)
```

Built-in services: `anthropic`, `copilot`, `cursor`, `devin`, `droid`,
`github`, `google`, `groq`, `mistral`, `nebius`, `openai`, `openrouter`,
`xai`. Each knows its hosts and environment variables, so the agent and SDKs
inside the sandbox work unchanged.

For any other API, a custom secret names the host and how the value is sent:

```sh
osbx secret set-custom --name acme --host api.acme.dev --header Authorization --env ACME_API_KEY
```

The user then supplies the value at the prompt (or with `--value-stdin`).
Scope a secret to one sandbox with `--sandbox S`. See
`osbx secret set-custom --help` for placeholders and refresh commands.

Check whether a variable is set without printing it, e.g.
`test -n "$OPENAI_API_KEY"`. Credentials are injected only on HTTPS requests to the service's
hosts (port 443), so a request to another host, or over plain HTTP, carries
the placeholder and fails authentication.

## MCP servers

`osbx mcp add NAME --url URL` registers a remote MCP server and allows its
host; `osbx mcp auth NAME` runs its OAuth sign-in on the host (the user's
browser); `osbx mcp load --sandbox S NAME` configures it for claude, codex
or gemini in that sandbox. Tokens stay on the host like other secrets.
