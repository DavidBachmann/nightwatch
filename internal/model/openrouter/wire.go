package openrouter

import "encoding/json"

type wireRequest struct {
	Model      string         `json:"model"`
	Messages   []wireMessage  `json:"messages"`
	Tools      []wireTool     `json:"tools,omitempty"`
	ToolChoice string         `json:"tool_choice,omitempty"`
	MaxTokens  int            `json:"max_tokens"`
	Reasoning  *wireReasoning `json:"reasoning,omitempty"`
	Provider   wireProvider   `json:"provider"`
}

type wireProvider struct {
	AllowFallbacks    bool   `json:"allow_fallbacks"`
	DataCollection    string `json:"data_collection"`
	RequireParameters bool   `json:"require_parameters"`
}

type wireReasoning struct {
	Effort string `json:"effort"`
}

type wireMessage struct {
	Role string `json:"role"`
	// Content is null on an assistant turn that only calls tools.
	Content          *string         `json:"content"`
	ToolCalls        []wireToolCall  `json:"tool_calls,omitempty"`
	ToolCallID       string          `json:"tool_call_id,omitempty"`
	ReasoningDetails json.RawMessage `json:"reasoning_details,omitempty"`
}

type wireToolCall struct {
	ID       string           `json:"id"`
	Type     string           `json:"type"`
	Function wireFunctionCall `json:"function"`
}

type wireFunctionCall struct {
	Name string `json:"name"`
	// Arguments is a JSON object encoded as a string.
	Arguments string `json:"arguments"`
}

type wireTool struct {
	Type     string       `json:"type"`
	Function wireFunction `json:"function"`
}

type wireFunction struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters"`
}

type wireResponse struct {
	Model   string       `json:"model"`
	Choices []wireChoice `json:"choices"`
	Usage   *wireUsage   `json:"usage"`
	Error   *wireError   `json:"error"`
}

type wireChoice struct {
	FinishReason       string              `json:"finish_reason"`
	NativeFinishReason string              `json:"native_finish_reason"`
	Message            wireResponseMessage `json:"message"`
	Error              *wireError          `json:"error"`
}

type wireResponseMessage struct {
	Content          *string         `json:"content"`
	Refusal          *string         `json:"refusal"`
	ToolCalls        []wireToolCall  `json:"tool_calls"`
	ReasoningDetails json.RawMessage `json:"reasoning_details"`
}

type wireUsage struct {
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
	// Cost is in OpenRouter credits, which are US dollars.
	Cost *float64 `json:"cost"`
}

type wireError struct {
	// Code is documented as a number. It stays raw so that a string code
	// does not fail the whole decode.
	Code    json.RawMessage `json:"code"`
	Message string          `json:"message"`
}
