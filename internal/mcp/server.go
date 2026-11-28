package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"

	"tether/internal/auth"
	"tether/internal/bus"
	"tether/internal/env"
	"tether/internal/guard"
	"tether/internal/pty"
)

const (
	ResourceSystemURI   = "tether://env/system"
	ResourceSessionsURI = "tether://sessions"

	ToolSessionOpen   = "session_open"
	ToolSessionExec   = "session_exec"
	ToolSessionInput  = "session_input"
	ToolSessionScreen = "session_screen"
	ToolSessionClose  = "session_close"
)

// Server wraps the MCP protocol server and HTTP/SSE + Streamable HTTP transports,
// completely decoupled from os.Stdin/os.Stdout so the Bubbletea TUI owns the console.
type Server struct {
	authMgr          *auth.Manager
	cmdGuard         *guard.Guard
	ptyMgr           *pty.Manager
	eventBus         *bus.EventBus
	mcpServer        *mcpserver.MCPServer
	sseServer        *mcpserver.SSEServer
	streamableServer *mcpserver.StreamableHTTPServer
	mux              *http.ServeMux
}

// NewServer constructs and wires the MCP server with auth, guard, and pty managers,
// publishing the analyzed host execution environment and available CLI options in its interface.
func NewServer(
	authMgr *auth.Manager,
	cmdGuard *guard.Guard,
	ptyMgr *pty.Manager,
	eventBus *bus.EventBus,
	baseURL string,
) *Server {
	discardLogger := slog.New(slog.NewTextHandler(io.Discard, nil))
	sysInfo := ptyMgr.SystemInfo()

	mcpSrv := mcpserver.NewMCPServer(
		"tether",
		"1.0.0",
		mcpserver.WithInstructions(sysInfo.MCPInstructions()),
		mcpserver.WithResourceCapabilities(false, false),
		mcpserver.WithToolCapabilities(false),
	)

	s := &Server{
		authMgr:   authMgr,
		cmdGuard:  cmdGuard,
		ptyMgr:    ptyMgr,
		eventBus:  eventBus,
		mcpServer: mcpSrv,
	}

	s.registerResources()
	s.registerTools()

	sseOpts := []mcpserver.SSEOption{
		mcpserver.WithSSEEndpoint("/sse"),
		mcpserver.WithMessageEndpoint("/message"),
		mcpserver.WithUseFullURLForMessageEndpoint(false),
		mcpserver.WithSSEDisableLocalhostProtection(true),
		mcpserver.WithSSEContextFunc(func(ctx context.Context, r *http.Request) context.Context {
			if sess, ok := auth.SessionFromContext(r.Context()); ok {
				return auth.WithSession(ctx, sess)
			}
			return ctx
		}),
	}
	if baseURL != "" {
		sseOpts = append(sseOpts, mcpserver.WithBaseURL(baseURL))
	}
	s.sseServer = mcpserver.NewSSEServer(mcpSrv, sseOpts...)

	s.streamableServer = mcpserver.NewStreamableHTTPServer(
		mcpSrv,
		mcpserver.WithEndpointPath("/mcp"),
		mcpserver.WithStateLess(true),
		mcpserver.WithDisableLocalhostProtection(true),
		mcpserver.WithStreamableHTTPLogger(discardLogger),
		mcpserver.WithHTTPContextFunc(func(ctx context.Context, r *http.Request) context.Context {
			if sess, ok := auth.SessionFromContext(r.Context()); ok {
				return auth.WithSession(ctx, sess)
			}
			return ctx
		}),
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/auth/connect", authMgr.HandleConnect)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	})

	authedSSE := authMgr.Middleware(s.sseServer)
	authedStreamable := authMgr.Middleware(s.streamableServer)

	mux.Handle("/sse", authedSSE)
	mux.Handle("/message", authedSSE)
	mux.Handle("/mcp", authedStreamable)
	mux.Handle("/mcp/", authedStreamable)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		authedStreamable.ServeHTTP(w, r)
	})

	s.mux = mux
	return s
}

// Handler returns the root HTTP handler serving /auth/connect, /sse, /message, and /mcp,
// wrapped with CORS and Private Network Access middleware for browser/HTTPS origins.
func (s *Server) Handler() http.Handler {
	return auth.CORSMiddleware(s.mux)
}

// MCPServer returns the underlying mark3labs MCPServer instance.
func (s *Server) MCPServer() *mcpserver.MCPServer {
	return s.mcpServer
}

// Close terminates active SSE connections.
func (s *Server) Close() {
	if s.sseServer != nil {
		s.sseServer.CloseSessions()
	}
}

func (s *Server) registerResources() {
	sysInfo := s.ptyMgr.SystemInfo()
	sysRes := mcp.NewResource(
		ResourceSystemURI,
		"Host System & Agent Workspace Context",
		mcp.WithResourceDescription(fmt.Sprintf(
			"Host OS (%s %s), CPU architecture (%s), detected CLI shells with exact versions [%s], and the authenticated agent's assigned workspace_root",
			sysInfo.OS, sysInfo.OSVersion, sysInfo.Arch, sysInfo.FormatShellOptionsCompact(),
		)),
		mcp.WithMIMEType("application/json"),
	)
	s.mcpServer.AddResource(sysRes, s.handleResourceSystem)

	sessRes := mcp.NewResource(
		ResourceSessionsURI,
		"Active Agent PTY Sessions",
		mcp.WithResourceDescription("List of active PTY terminal sessions belonging to the authenticated agent, active CLI shell + version, relative CWD, and state"),
		mcp.WithMIMEType("application/json"),
	)
	s.mcpServer.AddResource(sessRes, s.handleResourceSessions)
}

func (s *Server) handleResourceSystem(ctx context.Context, req mcp.ReadResourceRequest) ([]mcp.ResourceContents, error) {
	agentSess, ok := auth.SessionFromContext(ctx)
	if !ok {
		return nil, fmt.Errorf("unauthorized: missing authenticated agent session in context")
	}

	sysInfo := s.ptyMgr.SystemInfo()
	payload := struct {
		OS              string          `json:"os"`
		OSVersion       string          `json:"os_version,omitempty"`
		Arch            string          `json:"arch"`
		DefaultShell    string          `json:"default_shell"`
		AvailableShells []string        `json:"available_shells"`
		Shells          []env.ShellInfo `json:"shells"`
		AgentID         bus.AgentID     `json:"agent_id"`
		AgentName       string          `json:"agent_name"`
		WorkspaceRoot   string          `json:"workspace_root"`
	}{
		OS:              sysInfo.OS,
		OSVersion:       sysInfo.OSVersion,
		Arch:            sysInfo.Arch,
		DefaultShell:    sysInfo.DefaultShell,
		AvailableShells: sysInfo.ShellNames(),
		Shells:          sysInfo.Shells,
		AgentID:         agentSess.AgentID,
		AgentName:       agentSess.AgentName,
		WorkspaceRoot:   agentSess.WorkspaceRoot,
	}

	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}

	return []mcp.ResourceContents{
		mcp.TextResourceContents{
			URI:      ResourceSystemURI,
			MIMEType: "application/json",
			Text:     string(data),
		},
	}, nil
}

func (s *Server) handleResourceSessions(ctx context.Context, req mcp.ReadResourceRequest) ([]mcp.ResourceContents, error) {
	agentSess, ok := auth.SessionFromContext(ctx)
	if !ok {
		return nil, fmt.Errorf("unauthorized: missing authenticated agent session in context")
	}

	s.ptyMgr.BindAgentWorkspace(agentSess.AgentID, agentSess.WorkspaceRoot)
	sessions := s.ptyMgr.ListSessions(agentSess.AgentID)
	if sessions == nil {
		sessions = []bus.TerminalSession{}
	}

	payload := struct {
		AgentID         bus.AgentID           `json:"agent_id"`
		WorkspaceRoot   string                `json:"workspace_root"`
		AvailableShells []string              `json:"available_shells"`
		Sessions        []bus.TerminalSession `json:"sessions"`
	}{
		AgentID:         agentSess.AgentID,
		WorkspaceRoot:   agentSess.WorkspaceRoot,
		AvailableShells: s.ptyMgr.SystemInfo().ShellNames(),
		Sessions:        sessions,
	}

	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}

	return []mcp.ResourceContents{
		mcp.TextResourceContents{
			URI:      ResourceSessionsURI,
			MIMEType: "application/json",
			Text:     string(data),
		},
	}, nil
}

func (s *Server) buildShellPropertyOptions(purpose string) []mcp.PropertyOption {
	sysInfo := s.ptyMgr.SystemInfo()
	shellNames := sysInfo.ShellNames()

	var syntaxNotes []string
	for _, sh := range sysInfo.Shells {
		if sh.SyntaxHint != "" {
			syntaxNotes = append(syntaxNotes, fmt.Sprintf("%s (%s: %s)", sh.Name, sh.Version, sh.SyntaxHint))
		} else {
			syntaxNotes = append(syntaxNotes, fmt.Sprintf("%s (%s)", sh.Name, sh.Version))
		}
	}

	desc := fmt.Sprintf(
		"%s Must be one of the detected host CLI options [%s]. Details: %s",
		purpose,
		strings.Join(shellNames, ", "),
		strings.Join(syntaxNotes, " | "),
	)

	opts := []mcp.PropertyOption{
		mcp.Required(),
		mcp.Description(desc),
	}
	if len(shellNames) > 0 {
		opts = append(opts, mcp.Enum(shellNames...))
	}
	return opts
}

func (s *Server) hostSummaryBanner() string {
	sysInfo := s.ptyMgr.SystemInfo()
	osLabel := sysInfo.OS
	if sysInfo.OSVersion != "" {
		osLabel = fmt.Sprintf("%s (%s)", sysInfo.OS, sysInfo.OSVersion)
	}
	return fmt.Sprintf("Host environment: %s [%s]. Available CLI options: %s.", osLabel, sysInfo.Arch, sysInfo.FormatShellOptionsCompact())
}

func (s *Server) registerTools() {
	banner := s.hostSummaryBanner()

	// 1. session_open(shell, name?)
	openTool := mcp.NewTool(
		ToolSessionOpen,
		mcp.WithDescription("Open a new isolated PTY terminal tab in the agent's authorized workspace_root using a mandatory available CLI option and return its session_id. "+banner),
		mcp.WithString("shell", s.buildShellPropertyOptions("Mandatory CLI/shell interpreter for the new PTY session.")...),
		mcp.WithString("name", mcp.Description("Optional descriptive label for the terminal tab")),
	)
	s.mcpServer.AddTool(openTool, s.handleToolSessionOpen)

	// 2. session_exec(session_id, shell, command, timeout_ms?)
	execTool := mcp.NewTool(
		ToolSessionExec,
		mcp.WithDescription("Validate command via Command Guard AST, request human consent if required, execute in the PTY session using the mandatory selected CLI option, and return clean ANSI-stripped output + exit code. "+banner),
		mcp.WithString("session_id", mcp.Required(), mcp.Description("Target PTY session_id")),
		mcp.WithString("shell", s.buildShellPropertyOptions("Mandatory CLI/shell interpreter that matches the command syntax and target session.")...),
		mcp.WithString("command", mcp.Required(), mcp.Description("Relative-path command written specifically for the selected 'shell' CLI and version within workspace_root")),
		mcp.WithNumber("timeout_ms", mcp.Description("Optional execution timeout in milliseconds (default 30000)")),
	)
	s.mcpServer.AddTool(execTool, s.handleToolSessionExec)

	// 3. session_input(session_id, text, press_enter?)
	inputTool := mcp.NewTool(
		ToolSessionInput,
		mcp.WithDescription("Send interactive text input or control signals (e.g. 'Ctrl+C') to an active PTY session. "+banner),
		mcp.WithString("session_id", mcp.Required(), mcp.Description("Target PTY session_id")),
		mcp.WithString("text", mcp.Required(), mcp.Description("Text or signal ('Ctrl+C', 'Ctrl+D') to send")),
		mcp.WithBoolean("press_enter", mcp.Description("Whether to append Enter/newline after text (default true)")),
	)
	s.mcpServer.AddTool(inputTool, s.handleToolSessionInput)

	// 4. session_screen(session_id, lines?)
	screenTool := mcp.NewTool(
		ToolSessionScreen,
		mcp.WithDescription("Return the last N ANSI-sanitized lines from the PTY terminal ring buffer."),
		mcp.WithString("session_id", mcp.Required(), mcp.Description("Target PTY session_id")),
		mcp.WithNumber("lines", mcp.Description("Number of recent lines to return (default 50)")),
	)
	s.mcpServer.AddTool(screenTool, s.handleToolSessionScreen)

	// 5. session_close(session_id)
	closeTool := mcp.NewTool(
		ToolSessionClose,
		mcp.WithDescription("Terminate the entire process tree of the PTY session and close its tab."),
		mcp.WithString("session_id", mcp.Required(), mcp.Description("Target PTY session_id")),
	)
	s.mcpServer.AddTool(closeTool, s.handleToolSessionClose)
}

func (s *Server) resolveExistingSession(agentSess *auth.AgentSession, requestedID bus.SessionID) (bus.TerminalSession, error) {
	s.ptyMgr.BindAgentWorkspace(agentSess.AgentID, agentSess.WorkspaceRoot)

	if requestedID != "" {
		if termSess, err := s.ptyMgr.GetSession(agentSess.AgentID, requestedID); err == nil && termSess.State != bus.StateClosed {
			return termSess, nil
		}
	}

	var latestActive *bus.TerminalSession
	for _, candidate := range s.ptyMgr.ListSessions(agentSess.AgentID) {
		if candidate.State == bus.StateClosed {
			continue
		}
		c := candidate
		if latestActive == nil || c.LastOutputAt.After(latestActive.LastOutputAt) {
			latestActive = &c
		}
	}
	if latestActive != nil {
		return *latestActive, nil
	}

	return bus.TerminalSession{}, pty.ErrSessionNotFound
}

func (s *Server) resolveOrOpenSessionForShell(
	agentSess *auth.AgentSession,
	requestedID bus.SessionID,
	resolvedShell env.ShellInfo,
	autoOpen bool,
) (bus.TerminalSession, error) {
	s.ptyMgr.BindAgentWorkspace(agentSess.AgentID, agentSess.WorkspaceRoot)

	if requestedID != "" {
		if termSess, err := s.ptyMgr.GetSession(agentSess.AgentID, requestedID); err == nil && termSess.State != bus.StateClosed {
			if !strings.EqualFold(termSess.Shell, resolvedShell.Name) {
				return bus.TerminalSession{}, fmt.Errorf(
					"shell mismatch: session %q runs %q (%s), but shell %q (%s) was specified; pass shell=%q for session %q or open a new session with shell=%q",
					termSess.ID,
					termSess.Shell,
					termSess.ShellVersion,
					resolvedShell.Name,
					resolvedShell.Version,
					termSess.Shell,
					termSess.ID,
					resolvedShell.Name,
				)
			}
			return termSess, nil
		}
	}

	// Fallback 1: check if there is an active non-closed session in this agent's authorized workspace
	// running the exact requested shell CLI.
	var latestMatching *bus.TerminalSession
	for _, candidate := range s.ptyMgr.ListSessions(agentSess.AgentID) {
		if candidate.State == bus.StateClosed {
			continue
		}
		if !strings.EqualFold(candidate.Shell, resolvedShell.Name) {
			continue
		}
		c := candidate
		if latestMatching == nil || c.LastOutputAt.After(latestMatching.LastOutputAt) {
			latestMatching = &c
		}
	}
	if latestMatching != nil {
		return *latestMatching, nil
	}

	// Fallback 2: transparently open a session in the agent's authorized workspace_root
	// using the explicitly validated shell option.
	if autoOpen {
		return s.ptyMgr.OpenSessionWithID(
			agentSess.AgentID,
			agentSess.AgentName,
			agentSess.WorkspaceRoot,
			resolvedShell.Name,
			"",
			requestedID,
		)
	}

	return bus.TerminalSession{}, pty.ErrSessionNotFound
}

func (s *Server) handleToolSessionOpen(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	agentSess, ok := auth.SessionFromContext(ctx)
	if !ok {
		return mcp.NewToolResultError("401 Unauthorized: missing authenticated agent session"), nil
	}

	s.ptyMgr.BindAgentWorkspace(agentSess.AgentID, agentSess.WorkspaceRoot)

	var args struct {
		Shell string `json:"shell"`
		Name  string `json:"name"`
	}
	if err := req.BindArguments(&args); err != nil {
		return mcp.NewToolResultError("invalid arguments: " + err.Error()), nil
	}

	resolvedShell, err := s.ptyMgr.SystemInfo().ResolveStrictShell(args.Shell)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	sess, err := s.ptyMgr.OpenSession(
		agentSess.AgentID,
		agentSess.AgentName,
		agentSess.WorkspaceRoot,
		resolvedShell.Name,
		args.Name,
	)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("failed to open PTY session: %v", err)), nil
	}

	return jsonToolResult(sess, false)
}

func (s *Server) handleToolSessionExec(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	agentSess, ok := auth.SessionFromContext(ctx)
	if !ok {
		return mcp.NewToolResultError("401 Unauthorized: missing authenticated agent session"), nil
	}

	var args struct {
		SessionID string `json:"session_id"`
		Shell     string `json:"shell"`
		Command   string `json:"command"`
		TimeoutMs int    `json:"timeout_ms"`
	}
	if err := req.BindArguments(&args); err != nil {
		return mcp.NewToolResultError("invalid arguments: " + err.Error()), nil
	}

	resolvedShell, err := s.ptyMgr.SystemInfo().ResolveStrictShell(args.Shell)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	requestedID := bus.SessionID(strings.TrimSpace(args.SessionID))
	termSess, err := s.resolveOrOpenSessionForShell(agentSess, requestedID, resolvedShell, true)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	sessID := termSess.ID

	// Pass command through Command Guard AST (with CLI-specific syntax rules) & human consent queue
	verdict, err := s.cmdGuard.AuthorizeForShell(ctx, agentSess, sessID, termSess.Shell, termSess.RelCWD, args.Command)
	if err != nil {
		return jsonToolResult(map[string]any{
			"error":         err.Error(),
			"http_status":   verdict.HTTPStatus,
			"violation":     verdict.Violation,
			"reason":        verdict.Reason,
			"shell":         termSess.Shell,
			"shell_version": termSess.ShellVersion,
		}, true)
	}

	if !verdict.Allowed() {
		return jsonToolResult(map[string]any{
			"error":         "403 Forbidden: command rejected by Command Guard",
			"http_status":   verdict.HTTPStatus,
			"violation":     verdict.Violation,
			"reason":        verdict.Reason,
			"shell":         termSess.Shell,
			"shell_version": termSess.ShellVersion,
		}, true)
	}

	timeout := pty.DefaultExecTimeout
	if args.TimeoutMs > 0 {
		timeout = time.Duration(args.TimeoutMs) * time.Millisecond
	}

	execRes, execErr := s.ptyMgr.Exec(ctx, agentSess.AgentID, sessID, args.Command, verdict.NextRelCWD, timeout)
	if execErr != nil && !execRes.TimedOut {
		return mcp.NewToolResultError(fmt.Sprintf("execution failed: %v", execErr)), nil
	}

	return jsonToolResult(execRes, execRes.TimedOut)
}

func (s *Server) handleToolSessionInput(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	agentSess, ok := auth.SessionFromContext(ctx)
	if !ok {
		return mcp.NewToolResultError("401 Unauthorized: missing authenticated agent session"), nil
	}

	rawArgs := req.GetArguments()
	pressEnter := true
	if rawArgs != nil {
		if v, exists := rawArgs["press_enter"]; exists {
			if b, ok := v.(bool); ok {
				pressEnter = b
			}
		}
	}

	requestedID := bus.SessionID(strings.TrimSpace(req.GetString("session_id", "")))
	text := req.GetString("text", "")
	termSess, err := s.resolveExistingSession(agentSess, requestedID)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("session_input failed: %v", err)), nil
	}

	out, snap, err := s.ptyMgr.SendInput(agentSess.AgentID, termSess.ID, text, pressEnter)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("session_input failed: %v", err)), nil
	}

	return jsonToolResult(map[string]any{
		"session_id":    snap.ID,
		"shell":         snap.Shell,
		"shell_version": snap.ShellVersion,
		"output":        out,
		"state":         snap.State,
		"rel_cwd":       snap.RelCWD,
	}, false)
}

func (s *Server) handleToolSessionScreen(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	agentSess, ok := auth.SessionFromContext(ctx)
	if !ok {
		return mcp.NewToolResultError("401 Unauthorized: missing authenticated agent session"), nil
	}

	var args struct {
		SessionID string `json:"session_id"`
		Lines     int    `json:"lines"`
	}
	_ = req.BindArguments(&args)

	requestedID := bus.SessionID(strings.TrimSpace(args.SessionID))
	if args.Lines <= 0 {
		args.Lines = 50
	}

	termSess, err := s.resolveExistingSession(agentSess, requestedID)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("session_screen failed: %v", err)), nil
	}

	lines, snap, err := s.ptyMgr.Screen(agentSess.AgentID, termSess.ID, args.Lines)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("session_screen failed: %v", err)), nil
	}

	return jsonToolResult(map[string]any{
		"session_id":    snap.ID,
		"shell":         snap.Shell,
		"shell_version": snap.ShellVersion,
		"state":         snap.State,
		"rel_cwd":       snap.RelCWD,
		"lines":         lines,
		"screen":        strings.Join(lines, "\n"),
	}, false)
}

func (s *Server) handleToolSessionClose(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	agentSess, ok := auth.SessionFromContext(ctx)
	if !ok {
		return mcp.NewToolResultError("401 Unauthorized: missing authenticated agent session"), nil
	}

	s.ptyMgr.BindAgentWorkspace(agentSess.AgentID, agentSess.WorkspaceRoot)

	sessionID := bus.SessionID(strings.TrimSpace(req.GetString("session_id", "")))
	if sessionID == "" {
		return mcp.NewToolResultError("session_id is required"), nil
	}

	if err := s.ptyMgr.CloseSession(agentSess.AgentID, sessionID); err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("session_close failed: %v", err)), nil
	}

	return jsonToolResult(map[string]any{
		"session_id": sessionID,
		"closed":     true,
		"state":      bus.StateClosed,
	}, false)
}

func jsonToolResult(payload any, isError bool) (*mcp.CallToolResult, error) {
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return mcp.NewToolResultError("failed to serialize result: " + err.Error()), nil
	}
	if isError {
		return mcp.NewToolResultError(string(data)), nil
	}
	return mcp.NewToolResultText(string(data)), nil
}
