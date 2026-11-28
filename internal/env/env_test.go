package env

import (
	"runtime"
	"strings"
	"testing"
)

func TestDetectAndResolveShell(t *testing.T) {
	info := Detect()
	if info.OS != runtime.GOOS {
		t.Fatalf("expected OS %s, got %s", runtime.GOOS, info.OS)
	}
	if info.OSVersion == "" {
		t.Fatalf("expected non-empty OSVersion")
	}
	if info.Arch != runtime.GOARCH {
		t.Fatalf("expected Arch %s, got %s", runtime.GOARCH, info.Arch)
	}
	if len(info.Shells) == 0 {
		t.Fatalf("expected at least 1 detected shell on host")
	}
	if len(info.AvailableShells) != len(info.Shells) {
		t.Fatalf("expected AvailableShells len %d to match Shells len %d", len(info.AvailableShells), len(info.Shells))
	}
	if info.DefaultShell == "" {
		t.Fatalf("expected non-empty DefaultShell")
	}

	for _, sh := range info.Shells {
		if sh.Version == "" {
			t.Fatalf("expected non-empty Version for detected shell %q", sh.Name)
		}
		if sh.SyntaxHint == "" {
			t.Fatalf("expected non-empty SyntaxHint for detected shell %q", sh.Name)
		}
	}

	// ResolveStrictShell must reject empty shell and unknown shells, while accepting exact available options
	if _, err := info.ResolveStrictShell(""); err == nil {
		t.Fatalf("expected ResolveStrictShell('') to fail when shell is omitted")
	}
	if _, err := info.ResolveStrictShell("nonexistent-shell-xyz"); err == nil {
		t.Fatalf("expected ResolveStrictShell to fail for nonexistent shell")
	}
	strictSh, err := info.ResolveStrictShell(info.AvailableShells[0])
	if err != nil {
		t.Fatalf("ResolveStrictShell(%q) failed: %v", info.AvailableShells[0], err)
	}
	if strictSh.Name != info.AvailableShells[0] || strictSh.Version == "" {
		t.Fatalf("unexpected ShellInfo from ResolveStrictShell: %+v", strictSh)
	}

	instructions := info.MCPInstructions()
	if !strings.Contains(instructions, info.AvailableShells[0]) || !strings.Contains(instructions, strictSh.Version) {
		t.Fatalf("expected MCPInstructions to contain available shell and version, got:\n%s", instructions)
	}

	summary := strings.Join(info.SummaryLines(), "\n")
	if !strings.Contains(summary, info.AvailableShells[0]) {
		t.Fatalf("expected SummaryLines to list available shells, got:\n%s", summary)
	}

	def, err := info.ResolveShell("")
	if err != nil {
		t.Fatalf("ResolveShell('') failed: %v", err)
	}
	if def.Path == "" {
		t.Fatalf("expected non-empty path for default shell")
	}

	if _, err := info.ResolveShell("nonexistent-shell-xyz"); err == nil {
		t.Fatalf("expected error resolving nonexistent shell")
	}
}

func TestResolveSafeSubpath(t *testing.T) {
	root := t.TempDir()

	p1, err := ResolveSafeSubpath(root, ".")
	if err != nil || p1 != root {
		t.Fatalf("expected %q, got %q (err=%v)", root, p1, err)
	}

	if _, err := ResolveSafeSubpath(root, "../outside"); err == nil {
		t.Fatalf("expected error for '../outside' escape")
	}

	if _, err := ResolveSafeSubpath(root, "/etc/passwd"); err == nil {
		t.Fatalf("expected error for '/etc/passwd' absolute path")
	}
}
