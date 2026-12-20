package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOpenAICompatRequestAndResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer k" {
			t.Errorf("bad request %s auth=%q", r.URL.Path, r.Header.Get("Authorization"))
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["temperature"].(float64) != 0 || body["response_format"].(map[string]any)["type"] != "json_object" {
			t.Errorf("expected deterministic JSON mode, got %v", body)
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verdict\":\"benign\"}"}}],
			"usage":{"prompt_tokens":120,"completion_tokens":30}}`))
	}))
	defer srv.Close()
	c := &OpenAICompat{BaseURL: srv.URL + "/v1", Model: "m", APIKey: "k", HTTP: srv.Client()}
	resp, err := c.Complete(context.Background(), Request{System: "s", User: "u"})
	if err != nil || resp.Content != `{"verdict":"benign"}` || resp.PromptTokens+resp.CompletionTokens != 150 {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}
}

func TestOpenAICompatHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c := &OpenAICompat{BaseURL: srv.URL, Model: "m", HTTP: srv.Client()}
	if _, err := c.Complete(context.Background(), Request{}); err == nil {
		t.Fatal("expected error on HTTP 429")
	}
}
