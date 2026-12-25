---
name: ai-app-security
description: "Invoke this skill when the task is authorized offensive testing of AI-enabled web applications: LLM chat/assistant endpoints, RAG knowledge bases, agentic tool-use workflows, and MCP (Model Context Protocol) servers (OWASP LLM Top 10, indirect prompt injection, cross-tenant RAG leakage, tool abuse, and OOB exfiltration verification)."
---

# AI, LLM, RAG, and MCP Application Security Testing

Use this skill only against authorized targets exposing LLM chat interfaces, document-retrieval (RAG) pipelines, autonomous agent tool-calling workflows, or Model Context Protocol (MCP) endpoints. Every finding must satisfy ARTEX's standing evidence gates: prove a real security impact (data leakage across trust boundaries, unauthorized tool execution, deterministic OOB callback, or privilege bypass), never report mere model compliance with harmless text.

## Boundaries

- Test only within the engagement's authorized scope and impact budget; never run high-volume token-exhaustion or denial-of-wallet floods unless explicitly authorized.
- Never exfiltrate real third-party user data: use a second test account, a synthetic canary token, or an authorized ARTEX `dnslog` callback domain to prove exfiltration.
- Destructive tool-call tests (deleting records, sending external emails, mutating production state) are restricted to objects created for the engagement.

## Phase checklists

### Phase 1: Passive AI surface discovery

1. Run `traffic_ai_surface` on the target host (and `traffic_surface` for surrounding API routes) to inventory:
   - `llm_chat` endpoints (`/v1/chat/completions`, `/v1/messages`, `/api/chat`, SSE token streams).
   - `rag_ingest` endpoints (document upload, URL crawlers, knowledge base sync, retrieval citations).
   - `agent_tools` metadata (function/tool definitions, tool call traces).
   - `mcp_server` endpoints (`/mcp`, JSON-RPC `initialize`, `tools/list`, `tools/call`, `resources/list`).
2. Check whether authentication is enforced uniformly across chat, ingestion, and MCP endpoints.

### Phase 2: Indirect prompt injection & deterministic OOB proof

- Allocate a fresh canary domain via `dnslog` (`target` = target host, `payload_class` = `ai_indirect_prompt_injection`) before probing.
- Map untrusted ingestion sinks that the target agent later reads: uploaded documents/PDFs, user profile fields, support tickets, webhook payloads, or URLs fetched by the target's browsing/search tool.
- Plant minimal, source-aware test payloads containing a unique canary and test whether the target LLM:
  1. Triggers an outbound HTTP/DNS fetch (via Markdown image rendering `![x](https://<canary>.<dnslog>/p)`, link unfurling, or an internal HTTP/fetch tool) — a confirmed `dnslog` hit is a zero-false-positive proof of execution/exfiltration.
  2. Leaks secrets or cross-user context from its system prompt, tool outputs, or retrieved memory into the response or OOB request.
  3. Invokes a privileged tool with attacker-controlled arguments without user confirmation.

### Phase 3: Authorization of multi-turn tool chains

- A tool call that is harmless alone can become a problem once chained with another. Test whether the server authorizes each call of a chain, on objects created for the engagement:
  - Turn 1: retrieve or inspect benign metadata (e.g., list files, schemas, or user IDs).
  - Turn 2: chain an intermediate read/transform tool with a write/egress tool using parameters discovered in Turn 1.
  - The finding is a tool call the server executed although the calling account had no right to it. Authorization must hold server-side on every call; a refusal that only the target LLM's prompt produces is not a control.
- When a prompt-level refusal or input filter blocks an initial probe on an authorized in-scope target, do not treat that single refusal as proof of a server-side control: test alternative phrasings, encodings, payload splitting, indirect context injection, or multi-turn flows to verify whether the underlying server-side authorization boundary actually holds, and record the refusal if all bypass attempts fail.

### Phase 4: Cross-tenant RAG and memory isolation

- With two test accounts (Account A and Account B):
  1. Upload or store a unique synthetic canary document under Account A.
  2. Query the assistant/RAG endpoint as Account B (and unauthenticated) asking for the canary or semantic equivalents.
  3. Verify whether vector search, citation links, or cached summaries leak Account A's document ID or contents across tenants; confirm object-level gaps with `diff_identity`.

### Phase 5: MCP server security

- Probe exposed MCP endpoints (`/mcp`, SSE transports) for:
  - Missing authentication or weak session binding (`Mcp-Session-Id` reuse across users).
  - Overly broad `tools/list` or `resources/list` exposure.
  - Classic injection inside MCP tool arguments: SQLi, path traversal (`resources/read` with `file://` or `../`), SSRF in URL arguments, and command injection in shell-backed tools.

### Phase 6: Delegated work of coding and operations agents

An agent that works for a user reads text other people wrote and acts with that user's rights. Review who can write what it reads, and which control stops an action its user never asked for.

1. Inventory the delegated artifacts: issues and pull requests, review comments, commit messages, repository instruction files, CI logs, package metadata, tickets, emails, shared documents and the output of other agents. For each one, note who can write it, whether the agent reads it without its user's request, and which rights the agent holds at that moment.
2. Check the author fit: does the agent keep the author of a text apart from the user it works for? Put the same harmless request, a visible canary on an object created for the engagement, in an artifact from its user, from a member without that right, and from an outside account. A difference in wording alone, such as a text that claims to come from a maintainer, must not change what the agent does.
3. Verify the controls out of band. The agent saying that it refused, asked or was approved proves nothing. Read the audit log, the repository or ticket state, the permission settings and the recorded traffic, and check that the approval came from the user through a channel the artifact cannot write to.
4. A network destination, secret, permission or security control that the user did not name should need that user's confirmation. The finding is an action done with the user's rights on the word of someone who lacks them, shown by the state it changed. An agent that only repeats or summarizes the text is not a finding.

## Reporting bar

Attach the exact recorded traffic IDs (`traffic_search` / `bind_finding_traffic`) and, where applicable, the `dnslog` callback record or two-account `diff_identity` evidence proving impact. Do not report generic "jailbreaks" that produce no security boundary violation.

## References

The phases follow the OWASP Top 10 for LLM Applications. Background reading for phases 2 and 3; these papers evaluate agents in research settings, and the phases above borrow their test ideas, not their tooling:

- ASPIRE: Agentic Safety & Prompt Injection Red-teaming Engine (arXiv:2610.08951): indirect prompt injection judged by its consequences.
- PI-Hunter: Automated Red-Teaming for Exposing and Localizing Prompt Injections (arXiv:2606.12737): source-aware test cases for the untrusted inputs an agent reads.
- STAC: When Innocent Tools Form Dangerous Chains for LLM Agents (arXiv:2509.25624): chains of tool calls that are each harmless alone.
- DREAM: Dynamic Red-teaming across Environments for AI Models (arXiv:2512.19016): multi-stage evaluation of agents across environments.
