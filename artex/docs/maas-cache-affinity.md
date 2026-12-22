# Provider cache affinity

The provider layer resolves endpoint-specific cache-routing hints and can recover an expired TokenHub routing binding. The profile and connection-test APIs pass normalized settings through `agent.Config.Options`; the environment fallback retains its existing behavior without enabling affinity. Direct callers that omit the new options retain legacy behavior.

## Configuration contract

A zero `llmpolicy.Options{}` in `agent.Config` preserves the existing provider path: an empty `SessionHeaderKey` sends no header, and a nonempty key carries the logical session ID. It does not add a body cache key or expired-binding recovery. `Config.CachePolicy()` reports the same legacy policy.

A caller can enable endpoint defaults explicitly:

```go
cfg.Options = llmpolicy.Options{
    SessionHeaderMode:   llmpolicy.Auto,
    SessionRecoveryMode: llmpolicy.Auto,
    PromptCacheKeyMode:  llmpolicy.Auto,
}
```

For an explicitly selected policy, omitted modes normalize to `off`, except that a nonempty legacy header name selects `custom` when the header mode is omitted. The supported modes are:

- `SessionHeaderMode`: `auto`, `custom`, or `off`; `SessionHeaderKey` names the custom header.
- `SessionRecoveryMode`: `auto` or `off`; automatic recovery is limited to the TokenHub response below.
- `PromptCacheKeyMode`: `auto`, `session`, or `off`; an explicit session key requires the Chat Completions or Responses wire format.

These controls are independent. Turning off the header disables header-based recovery but does not turn off the body key or the provider's own implicit cache. `llmpolicy.Resolve` and `Config.CachePolicy()` resolve policies without DNS or provider requests. Their results contain no credentials, prompts or session identifier values.

## Profile configuration

Profiles persist `session_header_mode`, `session_recovery_mode` and `prompt_cache_key_mode`. Existing nonempty custom headers migrate to `custom`; empty headers migrate to `off`. Recovery and cache keys default to `off`, including new rows and read fallbacks. Migration is repeatable and preserves explicit modes, including `auto`. The API applies the same normalized policy to active profiles, profile-bound providers and connection tests.

Omitted settings preserve the saved values. Without a saved profile, omitted modes are `off` (a supplied legacy header still selects `custom`); setting only the cache-key mode never enables header routing or recovery. New-profile forms default to `off`, and the environment fallback does not enable affinity. Select modes explicitly in a profile to opt in. An older client explicitly sending an empty `session_header_key` without a mode disables the header; explicitly selecting `auto` enables endpoint defaults. Legacy `POST /api/llm` updates preserve the saved policy and output-token limit, validate compatible protocol changes before saving, and rebuild the runtime from the full saved profile.

## Settings preview

The LLM settings drawer exposes the header, recovery and body-key modes, and previews their resolved policy as the endpoint, API format or options change. It distinguishes disabled hints from unsupported automatic defaults. A recognized platform does not guarantee a cache hit.

The authenticated, read-only `POST /api/llm/policy` endpoint uses the same policy resolver and SDK URL defaults as the runtime. It does not load credentials, access the database, resolve DNS, contact a provider or save a profile. Omitted draft modes normalize to `off`, matching runtime options; the UI submits its selected modes explicitly. The UI debounces requests and ignores responses for outdated inputs; draft changes still require Save.

## Defaults and evidence

Automatic matches require HTTPS, the exact parsed hostname, default port or 443, a matching path segment, and a supported API format. Longer matching paths take precedence. Hostname substrings, DNS aliases, model-name guesses and unrecognized private proxies do not trigger defaults.

| Endpoint / path prefix | API formats | Automatic header | Automatic body key / recovery | Evidence |
| --- | --- | --- | --- | --- |
| `tokenhub.tencentmaas.com/v1` | Chat | `X-Session-ID` | Key; one expired-binding recovery | [Caching](https://cloud.tencent.com/document/product/1823/131410), [Chat fields](https://cloud.tencent.com/document/product/1823/135872), [error codes](https://cloud.tencent.com/document/product/1823/131595) |
| `openrouter.ai/api` | Chat, Responses, Messages | `x-session-id` | Neither | [Sticky routing](https://openrouter.ai/docs/guides/best-practices/prompt-caching), [Messages](https://openrouter.ai/docs/api/api-reference/anthropic-messages/create-a-message) |
| `api.fireworks.ai/inference/v1` | Chat | `x-session-affinity` | Neither | [Prompt caching](https://docs.fireworks.ai/guides/prompt-caching) |
| `api.modelarts-maas.com`, `api-ap-southeast-1.modelarts-maas.com` | Chat, Messages | `X-Session-ID` | Neither | [MaaS caching guide](https://support.huaweicloud.com/bestpractice-maas/bestpractice_maas_0027_02.html) |
| `opencode.ai/inference/openai`, `/inference/go/openai` | Chat, Responses | `x-opencode-session` | Neither | [Harness integration](https://opencode.ai/docs/console/harnesses/) |
| `opencode.ai/inference/anthropic`, `/inference/go/anthropic` | Messages | `x-opencode-session` | Neither | [Harness integration](https://opencode.ai/docs/console/harnesses/) |
| `ark.cn-beijing.volces.com/api/v3` | Chat, Responses | None | Key only | [Context caching](https://console.volcengine.com/ark/region:cn-beijing/docs/context-cache) |
| `api.openai.com/v1` | Chat, Responses | None | Neither; explicit session key available | Conservative default; users can opt in |

Support for a routing field does not prove that every model caches or that a particular request will hit. Model support, prefix length/stability, eviction and load still matter. TokenHub Responses/Anthropic automatic affinity, Ark Messages metadata, Gemini cache resources and unknown gateways are deliberately outside this initial table. OpenRouter can reroute an unavailable provider itself; ARTEX does not invent a generic client-side session reset for other platforms.

## Request and recovery behavior

The existing logical transcript session ID remains stable. Where enabled, the request-level `prompt_cache_key` is its 64-character SHA-256 digest; it does not include prompts, credentials or a freshly generated per-call identifier. The transport adds the key only to eligible Chat and Responses generation requests with a session ID. Other JSON values, including token limits and tool data, are preserved as raw JSON. Anthropic serialization is unchanged.

With an explicitly selected policy, headers are applied only to generation POST requests. TokenHub recovery requires HTTP 410 plus structured code `410001`, the actual `X-Session-ID` header, a replayable body, an active context, and an unused per-invocation recovery budget. It changes only the routing header, retries once with the same body/deadline, and preserves the logical conversation, body cache key and output-token limit. The wrapper forwards `MaxTokens` unchanged, including zero (let the SDK/provider choose); it does not reduce the configured cap or change the selected token-limit field. The budget is shared across SDK HTTP retries. Generic 410 responses, 429/5xx, ordinary network errors and cache misses do not rotate the session.

Rotated bindings are held per provider instance and origin/logical session, synchronized for concurrent callers, limited to 4096 entries and expired after 24 idle hours. A process restart/eviction may cause another recoverable 410. Cross-origin redirects remain blocked and stricter existing redirect policies are preserved. Recovery logs contain only platform/status/code, never header values.

## Integration and dependency

The provider, profile/API and settings UI changes are separate review units. Profile and draft-preview inputs normalize options before constructing or inspecting a provider; older clients retain their omitted-field and explicitly cleared-header semantics.

This uses the same official `github.com/BaaRai/Norma v0.4.13` release as main. Request-scoped cache keys are applied by the ARTEX transport; endpoint fallback mirrors that pinned SDK release and is passed explicitly to the SDK. There is no personal fork or unreleased SDK prerequisite.
