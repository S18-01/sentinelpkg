//go:build js && wasm

// Command wasm exposes the engine to a web worker. Every call takes plain
// values and returns a JSON string: {"ok": ...} or {"error": "..."}.
//
//	GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o engine.wasm ./cmd/wasm
package main

import (
	"encoding/json"
	"fmt"
	"syscall/js"

	"github.com/S18-01/sentinelpkg/internal/live"
)

func main() {
	s := live.NewSession()
	api := js.Global().Get("Object").New()
	api.Set("openArchive", call(3, func(a []js.Value) (any, error) {
		data := make([]byte, a[2].Get("length").Int())
		js.CopyBytesToGo(data, a[2])
		return s.OpenArchive(a[0].String(), a[1].String(), data)
	}))
	api.Set("openText", call(2, func(a []js.Value) (any, error) {
		var files map[string]string
		if err := json.Unmarshal([]byte(a[1].String()), &files); err != nil {
			return nil, err
		}
		return s.OpenText(a[0].String(), files), nil
	}))
	api.Set("read", call(2, func(a []js.Value) (any, error) { return s.Read(a[0].String(), a[1].String()) }))
	api.Set("diff", call(2, func(a []js.Value) (any, error) { return s.Diff(a[0].String(), a[1].String()) }))
	js.Global().Set("sentinelpkg", api)
	select {} // keep the callbacks alive
}

func call(argc int, f func([]js.Value) (any, error)) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) (out any) {
		defer func() {
			if r := recover(); r != nil {
				out = reply(nil, fmt.Errorf("engine error: %v", r))
			}
		}()
		if len(args) != argc {
			return reply(nil, fmt.Errorf("expected %d arguments", argc))
		}
		return reply(f(args))
	})
}

func reply(v any, err error) string {
	m := map[string]any{"ok": v}
	if err != nil {
		m = map[string]any{"error": err.Error()}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return `{"error":"could not encode the result"}`
	}
	return string(b)
}
