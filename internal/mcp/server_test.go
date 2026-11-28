package mcp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"tether/internal/auth"
	"tether/internal/bus"
	"tether/internal/env"
	"tether/internal/guard"
	"tether/internal/pty"
)

func TestMCPServer_EndToEndToolsAndResources(t *testing.T) {
	eb := bus.NewEventBus()
	sysInfo := env.Detect()
	authMgr, err := auth.NewManager(eb, 30*time.Minute, auth.WithSystemInfo(sysInfo))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	cmdGuard := guard.NewGuard(eb)
	ptyMgr := pty.NewManager(sysInfo, eb)
	defer ptyMgr.CloseAll()

	mcpSrv := NewServer(authMgr, cmdGuard, ptyMgr, eb, "")
	defer mcpSrv.Close()

	handler := mcpSrv.Handler()

	// 1. Unauthenticated request to /mcp must return 401 with CORS headers
	unauthReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	unauthReq.Header.Set("Origin", "https://mordaft.github.io")
	unauthRec := httptest.NewRecorder()
	handler.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized on unauthenticated /mcp request, got %d", unauthRec.Code)
	}
	if got := unauthRec.Header().Get("Access-Control-Allow-Origin"); got != "https://mordaft.github.io" {
		t.Fatalf("expected CORS Access-Control-Allow-Origin on 401 /mcp response, got %q", got)
	}
	if got := unauthRec.Header().Get("Access-Control-Allow-Private-Network"); got != "true" {
		t.Fatalf("expected Access-Control-Allow-Private-Network=true on /mcp response, got %q", got)
	}

	// 1b. OPTIONS preflight on /, /mcp, /sse, /auth/connect must return 204 No Content with CORS + PNA headers
	for _, p := range []string{"/", "/mcp", "/sse", "/auth/connect"} {
		preReq := httptest.NewRequest(http.MethodOptions, p, nil)
		preReq.Header.Set("Origin", "https://mordaft.github.io")
		preReq.Header.Set("Access-Control-Request-Method", "POST")
		preReq.Header.Set("Access-Control-Request-Private-Network", "true")
		preRec := httptest.NewRecorder()
		handler.ServeHTTP(preRec, preReq)
		if preRec.Code != http.StatusNoContent {
			t.Fatalf("expected 204 No Content on OPTIONS %s, got %d", p, preRec.Code)
		}
		if got := preRec.Header().Get("Access-Control-Allow-Origin"); got != "https://mordaft.github.io" {
			t.Fatalf("expected Access-Control-Allow-Origin on OPTIONS %s, got %q", p, got)
		}
	}

	// 2. Issue token for agent-mcp-01
	wsDir := t.TempDir()
	agentSess, err := authMgr.IssueToken("agent-mcp-01", "MCP Tester", wsDir)
	if err != nil {
		t.Fatalf("IssueToken failed: %v", err)
	}

	callRPC := func(method string, params any) map[string]any {
		t.Helper()
		reqBody, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  method,
			"params":  params,
		})
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(reqBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+agentSess.AccessToken)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("RPC %s returned status %d: %s", method, rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("failed to decode RPC response (%s): %v", rec.Body.String(), err)
		}
		return out
	}

	// 3. Initialize MCP session (both on /mcp and on root /) and verify environment instructions
	initRes := callRPC("initialize", map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "test-client", "version": "1.0.0"},
	})
	initBytes, _ := json.Marshal(initRes)
	if !strings.Contains(string(initBytes), "Available CLI / Shell options") || !strings.Contains(string(initBytes), sysInfo.ShellNames()[0]) {
		t.Fatalf("expected initialize instructions to report detected CLI options, got %s", string(initBytes))
	}

	rootInitReq := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"root-client","version":"1.0.0"}}}`))
	rootInitReq.Header.Set("Content-Type", "application/json")
	rootInitReq.Header.Set("Authorization", "Bearer "+agentSess.AccessToken)
	rootInitReq.Header.Set("Origin", "https://mordaft.github.io")
	rootInitRec := httptest.NewRecorder()
	handler.ServeHTTP(rootInitRec, rootInitReq)
	if rootInitRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on root POST / initialize, got %d: %s", rootInitRec.Code, rootInitRec.Body.String())
	}
	if got := rootInitRec.Header().Get("Access-Control-Allow-Origin"); got != "https://mordaft.github.io" {
		t.Fatalf("expected CORS header on root POST /, got %q", got)
	}

	// 3b. Discover published tools via tools/list and verify required `shell` + dynamic `enum`
	toolsList := callRPC("tools/list", map[string]any{})
	toolsBytes, _ := json.Marshal(toolsList)
	for _, toolName := range []string{ToolSessionOpen, ToolSessionExec, ToolSessionInput, ToolSessionScreen, ToolSessionClose} {
		if !strings.Contains(string(toolsBytes), toolName) {
			t.Fatalf("expected tools/list to publish %s, got %s", toolName, string(toolsBytes))
		}
	}

	var parsedTools struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				InputSchema struct {
					Required   []string `json:"required"`
					Properties map[string]struct {
						Enum []string `json:"enum"`
					} `json:"properties"`
				} `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(toolsBytes, &parsedTools); err != nil {
		t.Fatalf("failed to parse tools/list structure: %v", err)
	}
	expectedShells := sysInfo.ShellNames()
	for _, tool := range parsedTools.Result.Tools {
		if tool.Name == ToolSessionOpen || tool.Name == ToolSessionExec {
			if !slices.Contains(tool.InputSchema.Required, "shell") {
				t.Fatalf("expected %s to mark 'shell' as required, got %v", tool.Name, tool.InputSchema.Required)
			}
			gotEnum := tool.InputSchema.Properties["shell"].Enum
			if !slices.Equal(gotEnum, expectedShells) {
				t.Fatalf("expected %s shell enum %v, got %v", tool.Name, expectedShells, gotEnum)
			}
		}
	}

	resList := callRPC("resources/list", map[string]any{})
	resBytes, _ := json.Marshal(resList)
	for _, resURI := range []string{ResourceSystemURI, ResourceSessionsURI} {
		if !strings.Contains(string(resBytes), resURI) {
			t.Fatalf("expected resources/list to publish %s, got %s", resURI, string(resBytes))
		}
	}

	// 4. Read tether://env/system resource and verify CLI versions and available_shells
	sysRes := callRPC("resources/read", map[string]any{
		"uri": ResourceSystemURI,
	})
	rawSys, _ := json.Marshal(sysRes)
	if !strings.Contains(string(rawSys), "agent-mcp-01") || !strings.Contains(string(rawSys), "available_shells") {
		t.Fatalf("expected tether://env/system to include agent-mcp-01 and available_shells, got %s", string(rawSys))
	}

	// 4b. Calling session_open WITHOUT shell or with unavailable shell MUST fail
	missingShellOpen := callRPC("tools/call", map[string]any{
		"name":      ToolSessionOpen,
		"arguments": map[string]any{"name": "no-shell"},
	})
	missingOpenBytes, _ := json.Marshal(missingShellOpen)
	if !strings.Contains(string(missingOpenBytes), `"isError":true`) || !strings.Contains(string(missingOpenBytes), "shell") {
		t.Fatalf("expected session_open without shell to return error, got %s", string(missingOpenBytes))
	}

	invalidShellOpen := callRPC("tools/call", map[string]any{
		"name":      ToolSessionOpen,
		"arguments": map[string]any{"shell": "nonexistent-cli-999"},
	})
	invalidOpenBytes, _ := json.Marshal(invalidShellOpen)
	if !strings.Contains(string(invalidOpenBytes), `"isError":true`) {
		t.Fatalf("expected session_open with invalid shell to return error, got %s", string(invalidOpenBytes))
	}

	// 5. Open a PTY session via session_open with an explicit available CLI option
	requestedShell := expectedShells[0]
	for _, s := range sysInfo.Shells {
		if s.Name == "cmd.exe" || s.Name == "sh" || s.Name == "bash" {
			requestedShell = s.Name
			break
		}
	}
	openRes := callRPC("tools/call", map[string]any{
		"name": ToolSessionOpen,
		"arguments": map[string]any{
			"shell": requestedShell,
			"name":  "worker",
		},
	})
	openBytes, _ := json.Marshal(openRes)
	if !strings.Contains(string(openBytes), "sess-") || !strings.Contains(string(openBytes), "shell_version") {
		t.Fatalf("expected session_open to return session_id and shell_version, got %s", string(openBytes))
	}

	sessions := ptyMgr.ListSessions("agent-mcp-01")
	if len(sessions) != 1 {
		t.Fatalf("expected 1 active session for agent-mcp-01, got %d", len(sessions))
	}
	sessID := string(sessions[0].ID)

	// 5b. Calling session_exec WITHOUT shell or with unavailable shell MUST fail
	missingShellExec := callRPC("tools/call", map[string]any{
		"name": ToolSessionExec,
		"arguments": map[string]any{
			"session_id": sessID,
			"command":    "echo SHOULD_FAIL",
		},
	})
	missingExecBytes, _ := json.Marshal(missingShellExec)
	if !strings.Contains(string(missingExecBytes), `"isError":true`) || !strings.Contains(string(missingExecBytes), "shell") {
		t.Fatalf("expected session_exec without shell to return error, got %s", string(missingExecBytes))
	}

	// 6. Execute a safe command via session_exec specifying the required shell
	execRes := callRPC("tools/call", map[string]any{
		"name": ToolSessionExec,
		"arguments": map[string]any{
			"session_id": sessID,
			"shell":      requestedShell,
			"command":    "echo MCP_EXEC_SUCCESS",
		},
	})
	execBytes, _ := json.Marshal(execRes)
	if !strings.Contains(string(execBytes), "MCP_EXEC_SUCCESS") || !strings.Contains(string(execBytes), requestedShell) {
		t.Fatalf("expected session_exec output to contain MCP_EXEC_SUCCESS and shell metadata, got %s", string(execBytes))
	}

	// 7. Execute a forbidden path traversal command via session_exec -> must be blocked by Command Guard!
	evilRes := callRPC("tools/call", map[string]any{
		"name": ToolSessionExec,
		"arguments": map[string]any{
			"session_id": sessID,
			"shell":      requestedShell,
			"command":    "cat ../outside.txt",
		},
	})
	evilBytes, _ := json.Marshal(evilRes)
	if !strings.Contains(string(evilBytes), "PATH_TRAVERSAL") || !strings.Contains(string(evilBytes), `"isError":true`) {
		t.Fatalf("expected Command Guard PATH_TRAVERSAL error on '../outside.txt', got %s", string(evilBytes))
	}

	// 8. Sub-agent sharing the same workspace_root must be able to execute commands on the same session
	subAgentSess, err := authMgr.IssueToken("agent-mcp-02", "MCP Sub-Agent", wsDir)
	if err != nil {
		t.Fatalf("IssueToken for sub-agent failed: %v", err)
	}
	subReqBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": ToolSessionExec,
			"arguments": map[string]any{
				"session_id": sessID,
				"shell":      requestedShell,
				"command":    "echo SUBAGENT_SHARED_WS_OK",
			},
		},
	})
	subReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(subReqBody))
	subReq.Header.Set("Content-Type", "application/json")
	subReq.Header.Set("Authorization", "Bearer "+subAgentSess.AccessToken)
	subRec := httptest.NewRecorder()
	handler.ServeHTTP(subRec, subReq)
	if subRec.Code != http.StatusOK || !strings.Contains(subRec.Body.String(), "SUBAGENT_SHARED_WS_OK") {
		t.Fatalf("expected sub-agent in same workspace to execute on %s, got (%d): %s", sessID, subRec.Code, subRec.Body.String())
	}

	// 9. Close session via session_close
	closeRes := callRPC("tools/call", map[string]any{
		"name": ToolSessionClose,
		"arguments": map[string]any{
			"session_id": sessID,
		},
	})
	closeBytes, _ := json.Marshal(closeRes)
	if !strings.Contains(string(closeBytes), `\"closed\": true`) && !strings.Contains(string(closeBytes), `"closed":true`) {
		t.Fatalf("expected session_close to report closed:true, got %s", string(closeBytes))
	}

	// 10. Subsequent session_exec referencing a closed session_id with explicit shell must transparently reopen using that shell
	reopenRes := callRPC("tools/call", map[string]any{
		"name": ToolSessionExec,
		"arguments": map[string]any{
			"session_id": sessID,
			"shell":      requestedShell,
			"command":    "echo AUTO_REOPEN_OK",
		},
	})
	reopenBytes, _ := json.Marshal(reopenRes)
	if !strings.Contains(string(reopenBytes), "AUTO_REOPEN_OK") {
		t.Fatalf("expected session_exec after close to auto-reopen and output AUTO_REOPEN_OK, got %s", string(reopenBytes))
	}
}

func TestMCPServer_ShellMismatchRejected(t *testing.T) {
	realSys := env.Detect()
	if len(realSys.Shells) == 0 {
		t.Skip("no shells available")
	}
	baseShell := realSys.Shells[0]
	for _, s := range realSys.Shells {
		if s.Name == "cmd.exe" || s.Name == "sh" || s.Name == "bash" {
			baseShell = s
			break
		}
	}

	// Synthetic SystemInfo with two distinct CLI options backed by valid binaries so mismatch is tested deterministically on every OS.
	altShell := baseShell
	altShell.Name = "alt-" + baseShell.Name
	customSys := env.SystemInfo{
		OS:              realSys.OS,
		OSVersion:       realSys.OSVersion,
		Arch:            realSys.Arch,
		DefaultShell:    baseShell.Name,
		AvailableShells: []string{baseShell.Name, altShell.Name},
		Shells:          []env.ShellInfo{baseShell, altShell},
	}

	eb := bus.NewEventBus()
	authMgr, err := auth.NewManager(eb, 30*time.Minute, auth.WithSystemInfo(customSys))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	ptyMgr := pty.NewManager(customSys, eb)
	defer ptyMgr.CloseAll()

	mcpSrv := NewServer(authMgr, guard.NewGuard(eb), ptyMgr, eb, "")
	defer mcpSrv.Close()

	wsDir := t.TempDir()
	agentSess, err := authMgr.IssueToken("agent-mismatch", "Mismatch Tester", wsDir)
	if err != nil {
		t.Fatalf("IssueToken failed: %v", err)
	}

	opened, err := ptyMgr.OpenSession(agentSess.AgentID, agentSess.AgentName, wsDir, baseShell.Name, "primary")
	if err != nil {
		t.Fatalf("OpenSession failed: %v", err)
	}

	reqBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": ToolSessionExec,
			"arguments": map[string]any{
				"session_id": opened.ID,
				"shell":      altShell.Name,
				"command":    "echo MISMATCH",
			},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+agentSess.AccessToken)
	rec := httptest.NewRecorder()
	mcpSrv.Handler().ServeHTTP(rec, req)

	if !strings.Contains(rec.Body.String(), `"isError":true`) || !strings.Contains(rec.Body.String(), "shell mismatch") {
		t.Fatalf("expected shell mismatch error when targeting %s with %s, got: %s", opened.ID, altShell.Name, rec.Body.String())
	}
}
