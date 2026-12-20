// Package llm is a minimal client for any OpenAI-compatible chat completions
// endpoint (OpenAI, Azure OpenAI, vLLM, Ollama at http://localhost:11434/v1).
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

type Request struct {
	System string
	User   string
}

type Response struct {
	Content          string
	PromptTokens     int
	CompletionTokens int
	Latency          time.Duration
}

type Provider interface {
	Name() string
	Complete(ctx context.Context, req Request) (Response, error)
}

// OpenAICompat talks to /chat/completions with temperature 0 and JSON mode.
type OpenAICompat struct {
	BaseURL string
	Model   string
	APIKey  string
	HTTP    *http.Client
}

func FromEnv() (*OpenAICompat, error) {
	model := os.Getenv("SENTINEL_LLM_MODEL")
	if model == "" {
		return nil, fmt.Errorf("SENTINEL_LLM_MODEL is not set (e.g. llama3.1:8b for Ollama, gpt-4o-mini for OpenAI)")
	}
	base := os.Getenv("SENTINEL_LLM_BASE_URL")
	if base == "" {
		base = "http://localhost:11434/v1"
	}
	return &OpenAICompat{BaseURL: base, Model: model, APIKey: os.Getenv("SENTINEL_LLM_API_KEY"),
		HTTP: &http.Client{Timeout: 120 * time.Second}}, nil
}

func (c *OpenAICompat) Name() string { return c.Model }

func (c *OpenAICompat) Complete(ctx context.Context, req Request) (Response, error) {
	body, _ := json.Marshal(map[string]any{
		"model":           c.Model,
		"temperature":     0,
		"response_format": map[string]string{"type": "json_object"},
		"messages": []map[string]string{
			{"role": "system", "content": req.System},
			{"role": "user", "content": req.User},
		},
	})
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Response{}, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	if c.APIKey != "" {
		hreq.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	start := time.Now()
	resp, err := c.HTTP.Do(hreq)
	if err != nil {
		return Response{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return Response{}, fmt.Errorf("llm http %d: %.300s", resp.StatusCode, raw)
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.Choices) == 0 {
		return Response{}, fmt.Errorf("unexpected llm response: %.300s", raw)
	}
	return Response{Content: parsed.Choices[0].Message.Content, PromptTokens: parsed.Usage.PromptTokens,
		CompletionTokens: parsed.Usage.CompletionTokens, Latency: time.Since(start)}, nil
}

// Func adapts a function into a Provider. Used for deterministic tests.
type Func struct {
	ID string
	F  func(Request) (string, error)
}

func (f Func) Name() string { return f.ID }

func (f Func) Complete(_ context.Context, req Request) (Response, error) {
	out, err := f.F(req)
	return Response{Content: out}, err
}
