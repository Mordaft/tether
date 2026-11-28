package env

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const probeTimeout = 2 * time.Second

// ShellInfo describes a CLI/shell interpreter discovered on the host system,
// including its detected version and syntax guidance for LLM agents.
type ShellInfo struct {
	Name       string   `json:"name"`
	Version    string   `json:"version"`
	Path       string   `json:"path"`
	Args       []string `json:"args,omitempty"`
	SyntaxHint string   `json:"syntax_hint,omitempty"`
}

// SystemInfo captures the host OS, OS version, CPU architecture, and available CLI interpreters.
type SystemInfo struct {
	OS              string      `json:"os"`
	OSVersion       string      `json:"os_version,omitempty"`
	Arch            string      `json:"arch"`
	DefaultShell    string      `json:"default_shell"`
	AvailableShells []string    `json:"available_shells"`
	Shells          []ShellInfo `json:"shells"`
}

// Detect inspects the current host execution environment (OS, OS version, GOARCH) and probes
// PATH and standard installation directories for available CLI shells and their exact versions.
func Detect() SystemInfo {
	info := SystemInfo{
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		AvailableShells: make([]string, 0),
		Shells:          make([]ShellInfo, 0),
	}

	seenPaths := make(map[string]bool)
	seenNames := make(map[string]bool)
	addShell := func(name, binPath string, args ...string) {
		if binPath == "" {
			return
		}
		clean := filepath.Clean(binPath)
		pathKey := strings.ToLower(clean)
		nameKey := strings.ToLower(name)
		if seenPaths[pathKey] || seenNames[nameKey] {
			return
		}
		seenPaths[pathKey] = true
		seenNames[nameKey] = true
		info.Shells = append(info.Shells, ShellInfo{
			Name: name,
			Path: clean,
			Args: args,
		})
	}

	if runtime.GOOS == "windows" {
		if p, err := exec.LookPath("pwsh.exe"); err == nil {
			addShell("pwsh", p, "-NoLogo")
		} else if p, err := exec.LookPath("pwsh"); err == nil {
			addShell("pwsh", p, "-NoLogo")
		}

		if p, err := exec.LookPath("powershell.exe"); err == nil {
			addShell("powershell.exe", p, "-NoLogo")
		}

		if p, err := exec.LookPath("cmd.exe"); err == nil {
			addShell("cmd.exe", p)
		}

		if gitBash := detectWindowsGitBash(); gitBash != "" {
			addShell("git-bash", gitBash, "--login", "-i")
		}

		if p, err := exec.LookPath("bash.exe"); err == nil {
			// Avoid the Windows System32 WSL launcher stub if Git Bash or another real bash is used
			if !strings.Contains(strings.ToLower(p), `\windows\system32\bash.exe`) {
				addShell("bash", p)
			}
		}
	} else {
		candidates := []string{"zsh", "bash", "sh", "pwsh"}
		for _, c := range candidates {
			if p, err := exec.LookPath(c); err == nil {
				addShell(c, p)
			}
		}
	}

	// Probe OS version and all discovered shell versions concurrently to keep startup fast.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		info.OSVersion = detectOSVersion()
	}()

	for i := range info.Shells {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			sh := &info.Shells[idx]
			sh.Version = probeShellVersion(sh.Name, sh.Path)
			sh.SyntaxHint = syntaxHintForShell(sh.Name, sh.Version)
		}()
	}
	wg.Wait()

	for _, sh := range info.Shells {
		info.AvailableShells = append(info.AvailableShells, sh.Name)
	}

	// Determine DefaultShell
	if runtime.GOOS != "windows" {
		if envShell := os.Getenv("SHELL"); envShell != "" {
			base := filepath.Base(envShell)
			for _, s := range info.Shells {
				if s.Name == base {
					info.DefaultShell = s.Name
					break
				}
			}
		}
	}
	if info.DefaultShell == "" && len(info.Shells) > 0 {
		info.DefaultShell = info.Shells[0].Name
	}

	return info
}

// ShellNames returns the canonical names of all available CLI options detected on the host.
func (s SystemInfo) ShellNames() []string {
	if len(s.AvailableShells) > 0 {
		out := make([]string, len(s.AvailableShells))
		copy(out, s.AvailableShells)
		return out
	}
	out := make([]string, 0, len(s.Shells))
	for _, sh := range s.Shells {
		out = append(out, sh.Name)
	}
	return out
}

// FormatShellOptionsCompact returns a concise human- and LLM-readable summary of each option and version.
func (s SystemInfo) FormatShellOptionsCompact() string {
	if len(s.Shells) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(s.Shells))
	for _, sh := range s.Shells {
		if sh.Version != "" {
			parts = append(parts, fmt.Sprintf("%s (%s)", sh.Name, sh.Version))
		} else {
			parts = append(parts, sh.Name)
		}
	}
	return strings.Join(parts, ", ")
}

// MCPInstructions generates the MCP server instructions describing the analyzed runtime
// environment, available CLI versions, syntax rules, and mandatory shell selection contract.
func (s SystemInfo) MCPInstructions() string {
	var sb strings.Builder
	osDesc := s.OS
	if s.OSVersion != "" {
		osDesc = fmt.Sprintf("%s (%s)", s.OS, s.OSVersion)
	}
	sb.WriteString(fmt.Sprintf("Tether Execution Environment: OS=%s, Arch=%s.\n", osDesc, s.Arch))
	sb.WriteString("Available CLI / Shell options on this host (you MUST pass one of these exact values in the required `shell` parameter when calling `session_open` or `session_exec`):\n")
	for _, sh := range s.Shells {
		ver := sh.Version
		if ver == "" {
			ver = "version unknown"
		}
		if sh.SyntaxHint != "" {
			sb.WriteString(fmt.Sprintf("- %q: %s — %s\n", sh.Name, ver, sh.SyntaxHint))
		} else {
			sb.WriteString(fmt.Sprintf("- %q: %s\n", sh.Name, ver))
		}
	}
	sb.WriteString("All file paths in commands MUST be relative to the authorized workspace_root (never use absolute paths, drive letters, '~', or '..' escaping workspace_root). Always match your command syntax to the exact CLI option and version selected.")
	return sb.String()
}

// SummaryLines returns formatted human-readable lines describing the detected execution
// environment and CLI options for the TUI startup screen and headless CLI log.
func (s SystemInfo) SummaryLines() []string {
	osLine := fmt.Sprintf("Entorno Host : %s/%s", s.OS, s.Arch)
	if s.OSVersion != "" {
		osLine = fmt.Sprintf("Entorno Host : %s/%s — %s", s.OS, s.Arch, s.OSVersion)
	}
	lines := []string{osLine}
	if len(s.Shells) == 0 {
		lines = append(lines, "CLIs detectados: (ninguno)")
		return lines
	}
	lines = append(lines, fmt.Sprintf("CLIs disponibles (%d opciones obligatorias vía MCP `shell`):", len(s.Shells)))
	for _, sh := range s.Shells {
		defBadge := " "
		if strings.EqualFold(sh.Name, s.DefaultShell) {
			defBadge = "*"
		}
		ver := sh.Version
		if ver == "" {
			ver = "sin versión"
		}
		lines = append(lines, fmt.Sprintf("  [%s] %-15s │ %s (%s)", defBadge, sh.Name, ver, sh.Path))
	}
	return lines
}

// ResolveStrictShell validates that requested is non-empty and matches one of the
// exact available shell options discovered on the host (used by MCP tools).
func (s SystemInfo) ResolveStrictShell(requested string) (ShellInfo, error) {
	if len(s.Shells) == 0 {
		return ShellInfo{}, errors.New("no supported shells detected on host")
	}

	req := strings.TrimSpace(requested)
	if req == "" {
		return ShellInfo{}, fmt.Errorf(
			"missing required parameter \"shell\": you must explicitly choose one of the available CLI options [%s] — details: %s",
			strings.Join(s.ShellNames(), ", "),
			s.FormatShellOptionsCompact(),
		)
	}

	for _, sh := range s.Shells {
		if strings.EqualFold(req, sh.Name) {
			return sh, nil
		}
	}

	return ShellInfo{}, fmt.Errorf(
		"invalid shell %q: not available in this execution environment (%s/%s); must be one of [%s] — details: %s",
		requested,
		s.OS,
		s.Arch,
		strings.Join(s.ShellNames(), ", "),
		s.FormatShellOptionsCompact(),
	)
}

// ResolveShell matches a requested shell identifier (or empty string for default)
// against the detected host shells.
func (s SystemInfo) ResolveShell(requested string) (ShellInfo, error) {
	if len(s.Shells) == 0 {
		return ShellInfo{}, errors.New("no supported shells detected on host")
	}

	req := strings.TrimSpace(strings.ToLower(requested))
	if req == "" {
		for _, sh := range s.Shells {
			if strings.EqualFold(sh.Name, s.DefaultShell) {
				return sh, nil
			}
		}
		return s.Shells[0], nil
	}

	// Normalize aliases (e.g. "powershell" <-> "powershell.exe", "cmd" <-> "cmd.exe", "bash" <-> "git-bash")
	for _, sh := range s.Shells {
		nameLower := strings.ToLower(sh.Name)
		baseLower := strings.ToLower(filepath.Base(sh.Path))
		baseNoExt := strings.TrimSuffix(baseLower, ".exe")
		reqNoExt := strings.TrimSuffix(req, ".exe")

		if req == nameLower || req == baseLower || reqNoExt == baseNoExt || reqNoExt == strings.TrimSuffix(nameLower, ".exe") {
			return sh, nil
		}
		if (req == "bash" || req == "sh") && nameLower == "git-bash" {
			return sh, nil
		}
	}

	return ShellInfo{}, fmt.Errorf("requested shell %q is not installed or available on host (available: %s)", requested, strings.Join(s.ShellNames(), ", "))
}

func detectOSVersion() string {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()

	switch runtime.GOOS {
	case "windows":
		if out, err := exec.CommandContext(ctx, "cmd.exe", "/d", "/c", "ver").CombinedOutput(); err == nil {
			if line := firstCleanLine(string(out)); line != "" {
				return line
			}
		}
		return "Windows"
	case "darwin":
		if out, err := exec.CommandContext(ctx, "sw_vers", "-productVersion").CombinedOutput(); err == nil {
			if line := firstCleanLine(string(out)); line != "" {
				return "macOS " + line
			}
		}
		if out, err := exec.CommandContext(ctx, "uname", "-sr").CombinedOutput(); err == nil {
			if line := firstCleanLine(string(out)); line != "" {
				return line
			}
		}
	default:
		if data, err := os.ReadFile("/etc/os-release"); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "PRETTY_NAME=") {
					val := strings.TrimPrefix(line, "PRETTY_NAME=")
					val = strings.Trim(val, `"'`)
					if val != "" {
						return val
					}
				}
			}
		}
		if out, err := exec.CommandContext(ctx, "uname", "-sr").CombinedOutput(); err == nil {
			if line := firstCleanLine(string(out)); line != "" {
				return line
			}
		}
	}
	return runtime.GOOS
}

func probeShellVersion(name, binPath string) string {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()

	lower := strings.ToLower(name)
	switch lower {
	case "pwsh", "pwsh.exe":
		if out, err := exec.CommandContext(ctx, binPath, "--version").CombinedOutput(); err == nil {
			if line := firstCleanLine(string(out)); line != "" {
				return line
			}
		}
		if out, err := exec.CommandContext(ctx, binPath, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "$PSVersionTable.PSVersion.ToString()").CombinedOutput(); err == nil {
			if line := firstCleanLine(string(out)); line != "" {
				return "PowerShell " + line
			}
		}
		return "PowerShell 7+"

	case "powershell.exe", "powershell":
		if out, err := exec.CommandContext(ctx, binPath, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "$PSVersionTable.PSVersion.ToString()").CombinedOutput(); err == nil {
			if line := firstCleanLine(string(out)); line != "" {
				return "Windows PowerShell " + line
			}
		}
		return "Windows PowerShell 5.x"

	case "cmd.exe", "cmd":
		if out, err := exec.CommandContext(ctx, binPath, "/d", "/c", "ver").CombinedOutput(); err == nil {
			if line := firstCleanLine(string(out)); line != "" {
				return line
			}
		}
		return "Windows Command Prompt"

	case "git-bash", "bash", "bash.exe":
		if out, err := exec.CommandContext(ctx, binPath, "--version").CombinedOutput(); err == nil {
			if line := firstCleanLine(string(out)); line != "" {
				return line
			}
		}
		return "GNU bash"

	case "zsh":
		if out, err := exec.CommandContext(ctx, binPath, "--version").CombinedOutput(); err == nil {
			if line := firstCleanLine(string(out)); line != "" {
				return line
			}
		}
		return "zsh"

	case "sh":
		if out, err := exec.CommandContext(ctx, binPath, "--version").CombinedOutput(); err == nil {
			if line := firstCleanLine(string(out)); line != "" {
				return line
			}
		}
		return "POSIX sh"
	}

	if out, err := exec.CommandContext(ctx, binPath, "--version").CombinedOutput(); err == nil {
		if line := firstCleanLine(string(out)); line != "" {
			return line
		}
	}
	return name
}

func syntaxHintForShell(name, version string) string {
	lower := strings.ToLower(name)
	switch lower {
	case "powershell.exe", "powershell":
		return "Windows PowerShell 5.x: use ';' to chain commands ('&&' and '||' are NOT supported in 5.x), '$env:VAR' for env vars, PowerShell cmdlets or binaries"
	case "pwsh", "pwsh.exe":
		return "PowerShell 7+: supports '&&', '||', ';', '$env:VAR' for env vars, PowerShell cmdlets and binaries"
	case "cmd.exe", "cmd":
		return "Windows CMD: use '&' or '&&' to chain, '%VAR%' for env vars, CMD builtins (dir, type, copy, move, del)"
	case "git-bash", "bash", "bash.exe", "zsh":
		return "POSIX/Bash CLI: supports '&&', '||', ';', pipes, '$VAR' for env vars, forward-slash relative paths"
	case "sh":
		return "POSIX sh CLI: standard Bourne syntax ('&&', '||', ';', '$VAR'), avoid bashisms"
	default:
		if strings.Contains(strings.ToLower(version), "powershell") {
			return "PowerShell CLI: use '$env:VAR' for env vars"
		}
		return "Match command syntax to this CLI interpreter"
	}
}

func firstCleanLine(raw string) string {
	cleaned := strings.ReplaceAll(raw, "\x00", "")
	cleaned = strings.ReplaceAll(cleaned, "\r\n", "\n")
	cleaned = strings.ReplaceAll(cleaned, "\r", "\n")
	for _, line := range strings.Split(cleaned, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func detectWindowsGitBash() string {
	candidates := []string{
		`C:\Program Files\Git\bin\bash.exe`,
		`C:\Program Files\Git\usr\bin\bash.exe`,
		`C:\Program Files (x86)\Git\bin\bash.exe`,
	}
	if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
		candidates = append(candidates, filepath.Join(localAppData, "Programs", "Git", "bin", "bash.exe"))
	}
	if progFiles := os.Getenv("ProgramFiles"); progFiles != "" {
		candidates = append(candidates, filepath.Join(progFiles, "Git", "bin", "bash.exe"))
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

// ResolveSafeSubpath joins workspaceRoot and relPath and verifies that the resulting
// canonical path remains strictly inside workspaceRoot.
func ResolveSafeSubpath(workspaceRoot string, relPath string) (string, error) {
	wsAbs, err := filepath.Abs(filepath.Clean(workspaceRoot))
	if err != nil {
		return "", fmt.Errorf("resolving workspace root: %w", err)
	}

	if strings.TrimSpace(relPath) == "" || relPath == "." {
		return wsAbs, nil
	}

	if filepath.IsAbs(relPath) || strings.HasPrefix(relPath, "/") || strings.HasPrefix(relPath, `\`) {
		return "", fmt.Errorf("path %q must be relative to workspace root", relPath)
	}

	targetAbs, err := filepath.Abs(filepath.Join(wsAbs, filepath.FromSlash(relPath)))
	if err != nil {
		return "", fmt.Errorf("resolving target path: %w", err)
	}

	relCheck, err := filepath.Rel(wsAbs, targetAbs)
	if err != nil {
		return "", fmt.Errorf("verifying workspace containment: %w", err)
	}

	if relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes workspace root %q", relPath, wsAbs)
	}

	return targetAbs, nil
}
