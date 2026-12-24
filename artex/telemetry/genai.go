package telemetry

import (
	"github.com/Autumn-27/norma/llm"
	"go.opentelemetry.io/otel/attribute"
)

// Attribute keys from the OTel GenAI semantic conventions
// (github.com/open-telemetry/semantic-conventions-genai), plus ARTEX's own
// identifiers under the artex.* namespace.
const (
	AttrOperationName         = "gen_ai.operation.name"
	AttrProviderName          = "gen_ai.provider.name"
	AttrRequestModel          = "gen_ai.request.model"
	AttrConversationID        = "gen_ai.conversation.id"
	AttrAgentName             = "gen_ai.agent.name"
	AttrResponseFinishReasons = "gen_ai.response.finish_reasons"
	AttrUsageInputTokens      = "gen_ai.usage.input_tokens"
	AttrUsageOutputTokens     = "gen_ai.usage.output_tokens"
	AttrCacheReadInputTokens  = "gen_ai.usage.cache_read.input_tokens"
	AttrCacheWriteInputTokens = "gen_ai.usage.cache_write.input_tokens"
	AttrOutputMessages        = "gen_ai.output.messages"
	AttrToolName              = "gen_ai.tool.name"
	AttrToolType              = "gen_ai.tool.type"
	AttrToolCallID            = "gen_ai.tool.call.id"
	AttrToolCallArguments     = "gen_ai.tool.call.arguments"
	AttrToolCallResult        = "gen_ai.tool.call.result"
	AttrErrorType             = "error.type"
	AttrExceptionType         = "exception.type"

	AttrTaskID     = "artex.task.id"
	AttrIntentID   = "artex.intent.id"
	AttrLLMProfile = "artex.llm.profile"

	// OperationChat is gen_ai.operation.name for a chat completion.
	OperationChat = "chat"
	// OperationExecuteTool is gen_ai.operation.name for a tool call.
	OperationExecuteTool = "execute_tool"
	// ToolTypeFunction is gen_ai.tool.type for a catalog function tool.
	ToolTypeFunction = "function"
)

// ProviderName maps an LLM profile format to gen_ai.provider.name. Formats
// without a well-known value in the conventions keep their own name.
func ProviderName(f llm.Format) string {
	switch f {
	case llm.FormatAnthropic:
		return "anthropic"
	case llm.FormatOpenAI, llm.FormatOpenAIResponses:
		return "openai"
	case "bedrock-gateway":
		return "aws.bedrock"
	default:
		return string(f)
	}
}

// OutputMessages renders one assistant reply as gen_ai.output.messages: a
// text part and a reasoning part, each left out when empty. The value is
// structured, as the conventions require, not a JSON string, so the SDK's
// attribute length limit cuts each string and the shape survives.
func OutputMessages(text, reasoning, finishReason string) attribute.KeyValue {
	parts := make([]attribute.Value, 0, 2)
	if text != "" {
		parts = append(parts, messagePart("text", text))
	}
	if reasoning != "" {
		parts = append(parts, messagePart("reasoning", reasoning))
	}
	return attribute.Slice(AttrOutputMessages, attribute.MapValue(
		attribute.String("role", "assistant"),
		attribute.Slice("parts", parts...),
		attribute.String("finish_reason", finishReason),
	))
}

func messagePart(typ, content string) attribute.Value {
	return attribute.MapValue(
		attribute.String("type", typ),
		attribute.String("content", content),
	)
}
