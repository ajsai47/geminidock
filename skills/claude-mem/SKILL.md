---
name: claude-mem
description: Opt-in project-scoped persistent memory for GeminiDock sessions via Claude-Mem (progressive disclosure recall: search -> timeline -> get_observations).
---

# Claude-Mem for GeminiDock (Opt-In)

Use [Claude-Mem](https://github.com/thedotmack/claude-mem) (`Apache-2.0`) when you want GeminiDock subagent tasks (`gemini-app-run` / `dispatch` / `followup`) to recall prior project decisions across sessions without loading full logs upfront.

## 3-Step Progressive Disclosure Workflow

1. **Search index** (`search` / `claude_mem_search`): query compact summaries and IDs scoped to the active `project`.
2. **Timeline context** (`timeline` / `claude_mem_timeline`): fetch surrounding events around an `anchor` observation ID (or `query`, never both).
3. **Full observations** (`get_observations` / `claude_mem_observations`): batch-fetch full records only for the selected IDs (`countAccess: false`).

## Opt-In MCP Transports

- **Local stdio MCP (zero API key for local SQLite/FTS5 reads):**
  - Requires Node `^20.19.0 || >=22.12.0` + Bun `>=1.2.16` and one-time `npx claude-mem install`.
  - Pinned command: `npx -y claude-mem@17.18.1 mcp`
- **Hosted Streamable-HTTP MCP:**
  - Endpoint: `https://cmem.ai/api/mcp` (OAuth 2.1 PKCE + RFC 7591 DCR at `https://cmem.ai/oauth/register`).

## Setup (Opt-In Only)

- Print preset JSON without modifying host config:
  ```bash
  python3 claude_mem_bridge.py preset stdio
  python3 claude_mem_bridge.py preset http
  ```
- Wire up alongside GeminiDock in supported host agents:
  ```bash
  bash scripts/setup-agent.sh --agent antigravity --with-claude-mem --claude-mem-transport stdio
  ```
- Save operations on the `:37777` bridge remain disabled by default (`allow_save=False`, `CLAUDE_MEM_ALLOW_SAVE=0`) and always strip `<private>...</private>` tags and secrets before persisting.
