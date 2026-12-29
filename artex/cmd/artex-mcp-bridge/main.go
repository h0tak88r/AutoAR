// artex-mcp-bridge runs under Docker's init in a task's dedicated MCP container. Its
// task-private Unix socket carries calls; no TCP listener or Docker access.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/mcp"
	actool "github.com/Autumn-27/norma/tool"
)

var socket = "/tmp/artex-mcp.sock"

// clientGrace lets the server's reply arrive after it enforces TimeoutMS itself;
// the runner's exec timeout is TimeoutMS plus 10s.
const clientGrace = 2 * time.Second

func main() {
	args := os.Args[1:]
	var err error
	switch {
	case len(args) >= 3 && args[0] == "--serve":
		err = serve(args[1], strings.Join(args[2:], ""))
	case len(args) >= 2 && args[0] == "--call":
		err = call(strings.Join(args[1:], ""))
	default:
		err = errors.New("invalid invocation")
	}
	if err != nil {
		// Transport errors/configuration may contain credentials. The runner
		// reports a reset and exit code; never echo configuration or tool input.
		fmt.Fprintln(os.Stderr, "MCP bridge failed")
		os.Exit(1)
	}
}

func decode(encoded string, out any) error {
	b, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func call(encoded string) error {
	var req sandbox.MCPRequest
	if err := decode(encoded, &req); err != nil {
		return err
	}
	if req.TimeoutMS < 1 || req.TimeoutMS > sandbox.MaxTimeoutMS {
		return errors.New("invalid timeout")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(req.TimeoutMS)*time.Millisecond+clientGrace)
	defer cancel()
	path := socket
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		// Startup is bounded by the caller's deadline, not an unbounded daemon retry.
		for {
			c, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
			if err == nil {
				return c, nil
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(40 * time.Millisecond):
			}
		}
	}}
	defer tr.CloseIdleConnections()
	b, _ := json.Marshal(req)
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://mcp/rpc", bytes.NewReader(b))
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Transport: tr}).Do(hr)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err = io.ReadAll(io.LimitReader(resp.Body, sandbox.MCPMaxBytes+1))
	if err != nil || resp.StatusCode != 200 || len(b) > sandbox.MCPMaxBytes {
		return errors.New("invalid MCP response")
	}
	_, err = os.Stdout.Write(b)
	return err
}

func serve(name, encoded string) error {
	var profile sandbox.MCPProfile
	if err := decode(encoded, &profile); err != nil {
		return err
	}
	ctx := context.Background()
	initCtx, initCancel := context.WithTimeout(ctx, 90*time.Second)
	client, err := mcp.NewStdioClient(initCtx, name, profile.Command, profile.Env, profile.Args...)
	initCancel()
	if err != nil {
		return err
	}
	defer client.Close()
	tctx, tcancel := context.WithTimeout(ctx, 30*time.Second)
	tools, err := client.Tools(tctx)
	tcancel()
	if err != nil {
		return err
	}
	lookup := map[string]actool.CoreTool{}
	var descriptors []sandbox.MCPTool
	for _, t := range tools {
		lookup[t.Name()] = t
		descriptors = append(descriptors, sandbox.MCPTool{Name: t.Name(), Description: t.Description(), Schema: t.InputSchema()})
	}
	_ = os.Remove(socket)
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer ln.Close()
	defer os.Remove(socket)
	if err := os.Chmod(socket, 0600); err != nil {
		return err
	}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: bridgeHandler(name, descriptors, lookup, func(ctx context.Context) error { _, err := client.Tools(ctx); return err })}
	return srv.Serve(ln)
}

func bridgeHandler(name string, descriptors []sandbox.MCPTool, lookup map[string]actool.CoreTool, probe func(context.Context) error) http.Handler {
	gate := make(chan struct{}, 1)
	busy := sandbox.MCPResponse{Error: "MCP bridge busy: timed out waiting for session slot"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/rpc" {
			http.NotFound(w, r)
			return
		}
		var req sandbox.MCPRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, sandbox.MCPMaxBytes)).Decode(&req) != nil || req.Server != name || req.TimeoutMS < 1 || req.TimeoutMS > sandbox.MaxTimeoutMS {
			http.Error(w, "invalid request", 400)
			return
		}
		callCtx, callCancel := context.WithTimeout(r.Context(), time.Duration(req.TimeoutMS)*time.Millisecond)
		defer callCancel()
		select {
		case gate <- struct{}{}:
			defer func() { <-gate }()
		case <-callCtx.Done():
			writeMCPResponse(w, busy)
			return
		}
		if callCtx.Err() != nil {
			writeMCPResponse(w, busy)
			return
		}
		var out sandbox.MCPResponse
		switch req.Method {
		case "list":
			out.Tools = descriptors
		case "call":
			t, ok := lookup[req.Name]
			if !ok {
				out.Error = "unknown MCP tool"
				break
			}
			result, err := t.Call(callCtx, req.Input, &actool.ToolContext{WorkingDir: "/workspace", OutputDir: "/workspace/.artex-mcp-output", MaxOutputChars: 30000})
			result.Extra = nil
			// Norma returns transport errors as tool results. Probe the connection
			// before deciding whether to reset; ordinary MCP isError results must
			// not discard an otherwise healthy stateful analysis session.
			if err == nil && result.IsError && callCtx.Err() == nil {
				err = probe(callCtx)
			}
			if err != nil {
				out.Error = "MCP connection or call failed; session was reset"
				out.Reset = true
			} else {
				out.Result, _ = json.Marshal(result)
			}
		default:
			out.Error = "unknown method"
		}
		if callCtx.Err() != nil {
			out = sandbox.MCPResponse{Error: "MCP deadline or cancellation; session was reset", Reset: true}
		}
		writeMCPResponse(w, out)
	})
}

func writeMCPResponse(w http.ResponseWriter, out sandbox.MCPResponse) {
	b, err := json.Marshal(out)
	if err != nil || len(b) > sandbox.MCPMaxBytes {
		http.Error(w, "MCP response exceeds limit", 502)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}
