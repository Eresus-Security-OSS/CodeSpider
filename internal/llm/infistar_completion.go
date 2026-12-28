package llm

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
)

const infistarFrameLimit = 256 << 10

func (c *Client) readInfistarCompletion(body io.Reader) (ChatResponse, error) {
	var parsed struct {
		Choices []struct {
			Message struct {
				Message
				ReasoningContent string `json:"reasoning_content"`
				Reasoning        string `json:"reasoning"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage reportedUsage    `json:"usage"`
		Error *json.RawMessage `json:"error"`
	}
	if err := readInfistarJSON(body, &parsed); err != nil {
		return ChatResponse{}, err
	}
	if parsed.Error != nil || len(parsed.Choices) == 0 {
		return ChatResponse{}, errInfistarResponse
	}
	choice := parsed.Choices[0]
	return c.completeInfistar(choice.Message.Message, choice.Message.ReasoningContent, choice.Message.Reasoning, choice.FinishReason, parsed.Usage)
}

func (c *Client) completeInfistar(message Message, reasoningContent, reasoning, finish string, usage reportedUsage) (ChatResponse, error) {
	for _, value := range [...]string{message.Role, message.Content, message.ToolCallID, reasoningContent, reasoning} {
		if c.hasCredentialText(value) {
			return ChatResponse{}, errInfistarCredential
		}
	}
	if message.Role != "assistant" || message.ToolCallID != "" {
		return ChatResponse{}, errInfistarResponse
	}
	if len(message.ToolCalls) == 0 {
		if finish != "" && finish != "stop" {
			return ChatResponse{}, errInfistarIncomplete
		}
	} else if finish != "tool_calls" {
		return ChatResponse{}, errInfistarIncomplete
	}
	var ids map[string]struct{}
	if len(message.ToolCalls) > 1 {
		ids = make(map[string]struct{}, len(message.ToolCalls))
	}
	for _, call := range message.ToolCalls {
		args := strings.TrimSpace(call.Function.Arguments)
		if c.reflectsKey(call.ID) || c.reflectsKey(call.Type) || c.reflectsKey(call.Function.Name) || c.hasCredentialText(args) {
			return ChatResponse{}, errInfistarCredential
		}
		if strings.TrimSpace(call.ID) == "" || call.Type != "function" || strings.TrimSpace(call.Function.Name) == "" ||
			len(args) == 0 || args[0] != '{' || !json.Valid([]byte(args)) {
			return ChatResponse{}, errInfistarIncomplete
		}
		if ids != nil {
			if _, exists := ids[call.ID]; exists {
				return ChatResponse{}, errInfistarResponse
			}
			ids[call.ID] = struct{}{}
		}
	}
	response := ChatResponse{Message: message}
	usage.populate(&response)
	if response.Usage.PromptTokens < 0 || response.Usage.CompletionTokens < 0 || response.Usage.TotalTokens < 0 {
		return ChatResponse{}, errInfistarResponse
	}
	if details := response.Usage.PromptTokensDetails; details != nil && details.CachedTokens != nil && *details.CachedTokens < 0 {
		return ChatResponse{}, errInfistarResponse
	}
	return response, nil
}

func (c *Client) hasCredentialText(text string) bool {
	if c.reflectsKey(text) {
		return true
	}
	if !strings.ContainsRune(text, '\\') {
		return false
	}
	// An argument may carry the key in an escaped JSON string rather than as literal bytes.
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	for {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		switch token := token.(type) {
		case string:
			if c.reflectsKey(token) {
				return true
			}
		case json.Number:
			if c.reflectsKey(string(token)) {
				return true
			}
		}
	}
}

type infistarDelta struct {
	Role             string `json:"role"`
	Content          string `json:"content"`
	ReasoningContent string `json:"reasoning_content"`
	Reasoning        string `json:"reasoning"`
	ToolCalls        []struct {
		Index    *int         `json:"index"`
		ID       string       `json:"id"`
		Type     string       `json:"type"`
		Function FunctionCall `json:"function"`
	} `json:"tool_calls"`
}

type infistarToolDelta struct {
	id, name, arguments strings.Builder
	kind                string
}

type infistarStream struct {
	content, reasoningContent, reasoning strings.Builder
	tools                                map[int]*infistarToolDelta
	finish                               string
	done                                 bool
	usage                                reportedUsage
	firstToken                           time.Duration
}

func (c *Client) readInfistarStream(body io.Reader, started time.Time) (ChatResponse, error) {
	limited := &io.LimitedReader{R: body, N: infistarBodyLimit + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 4096), infistarFrameLimit+2)
	scanner.Split(scanSSELine)
	var stream infistarStream
	var data []byte
	var frameBytes, totalBytes int
	firstLine := true
	for scanner.Scan() {
		line := scanner.Bytes()
		frameBytes += len(line)
		totalBytes += len(line)
		if frameBytes > infistarFrameLimit || totalBytes > infistarBodyLimit {
			return ChatResponse{}, errInfistarSize
		}
		line = bytes.TrimRight(line, "\r\n")
		if firstLine {
			firstLine = false
			line = bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
		}
		if len(line) == 0 {
			if payload := bytes.TrimSpace(data); len(payload) != 0 {
				if err := stream.consume(payload, started); err != nil {
					return ChatResponse{}, err
				}
			}
			data = data[:0]
			if stream.done {
				break
			}
			frameBytes = 0
			continue
		}
		field, value, _ := bytes.Cut(line, []byte(":"))
		if bytes.Equal(field, []byte("data")) {
			data = append(data, bytes.TrimPrefix(value, []byte(" "))...)
			data = append(data, '\n')
		}
	}
	if !stream.done && (limited.N == 0 || errors.Is(scanner.Err(), bufio.ErrTooLong)) {
		return ChatResponse{}, errInfistarSize
	}
	if !stream.done || stream.finish == "" {
		return ChatResponse{}, errInfistarIncomplete
	}
	message := Message{Role: "assistant", Content: stream.content.String()}
	if len(stream.tools) != 0 {
		message.ToolCalls = make([]ToolCall, len(stream.tools))
		for i := range message.ToolCalls {
			call := stream.tools[i]
			if call == nil {
				return ChatResponse{}, errInfistarIncomplete
			}
			message.ToolCalls[i] = ToolCall{
				ID:   call.id.String(),
				Type: call.kind,
				Function: FunctionCall{
					Name:      call.name.String(),
					Arguments: call.arguments.String(),
				},
			}
		}
	}
	result, err := c.completeInfistar(message, stream.reasoningContent.String(), stream.reasoning.String(), stream.finish, stream.usage)
	if err != nil {
		return ChatResponse{}, err
	}
	result.TimeToFirstToken = stream.firstToken
	return result, nil
}

func scanSSELine(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexAny(data, "\r\n"); i >= 0 {
		end := i + 1
		if data[i] == '\r' {
			if end == len(data) && !atEOF {
				return 0, nil, nil
			}
			if end < len(data) && data[end] == '\n' {
				end++
			}
		}
		return end, data[:end], nil
	}
	if atEOF && len(data) != 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

func (s *infistarStream) consume(data []byte, started time.Time) error {
	if bytes.Equal(data, []byte("[DONE]")) {
		s.done = true
		return nil
	}
	var chunk struct {
		Choices []struct {
			Index        int           `json:"index"`
			Delta        infistarDelta `json:"delta"`
			FinishReason string        `json:"finish_reason"`
		} `json:"choices"`
		Usage *reportedUsage   `json:"usage"`
		Error *json.RawMessage `json:"error"`
	}
	if json.Unmarshal(data, &chunk) != nil || chunk.Error != nil {
		return errInfistarResponse
	}
	if u := chunk.Usage; u != nil {
		if u.PromptTokens != nil {
			s.usage.PromptTokens = u.PromptTokens
		}
		if u.CompletionTokens != nil {
			s.usage.CompletionTokens = u.CompletionTokens
		}
		if u.TotalTokens != nil {
			s.usage.TotalTokens = u.TotalTokens
		}
		if u.PromptTokensDetails != nil && (u.PromptTokensDetails.CachedTokens != nil || s.usage.PromptTokensDetails == nil) {
			s.usage.PromptTokensDetails = u.PromptTokensDetails
		}
	}
	for _, choice := range chunk.Choices {
		if choice.Index != 0 {
			continue
		}
		delta := choice.Delta
		if s.finish != "" || (delta.Role != "" && delta.Role != "assistant") {
			return errInfistarResponse
		}
		hasToken := delta.Content != "" || delta.ReasoningContent != "" || delta.Reasoning != ""
		s.content.WriteString(delta.Content)
		s.reasoningContent.WriteString(delta.ReasoningContent)
		s.reasoning.WriteString(delta.Reasoning)
		for _, part := range delta.ToolCalls {
			if part.Index == nil || *part.Index < 0 {
				return errInfistarResponse
			}
			if s.tools == nil {
				s.tools = make(map[int]*infistarToolDelta)
			}
			call := s.tools[*part.Index]
			if call == nil {
				call = &infistarToolDelta{}
				s.tools[*part.Index] = call
			}
			if part.Type != "" {
				if call.kind != "" && call.kind != part.Type {
					return errInfistarResponse
				}
				call.kind = part.Type
			}
			hasToken = hasToken || part.Function.Name != "" || part.Function.Arguments != ""
			call.id.WriteString(part.ID)
			call.name.WriteString(part.Function.Name)
			call.arguments.WriteString(part.Function.Arguments)
		}
		if hasToken && s.firstToken == 0 {
			s.firstToken = time.Since(started)
		}
		s.finish = choice.FinishReason
	}
	return nil
}
