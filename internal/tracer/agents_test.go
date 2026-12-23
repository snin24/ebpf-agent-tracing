package tracer

import "testing"

func TestMatchProcessInfo(t *testing.T) {
	cases := []struct {
		name    string
		agent   string
		comm    string
		exe     string
		args    []string
		wantHit bool
	}{
		{
			name:    "claude versioned binary",
			agent:   "claude",
			comm:    "2.1.331",
			exe:     "/home/snin/.local/share/claude/versions/2.1.331",
			args:    []string{"claude"},
			wantHit: true,
		},
		{
			name:    "codex musl standalone",
			agent:   "codex",
			comm:    "codex",
			exe:     "/home/snin/.codex/packages/standalone/releases/0.172.0-x86_64-unknown-linux-musl/bin/codex",
			args:    []string{"/home/snin/.local/bin/codex"},
			wantHit: true,
		},
		{
			name:    "dsh via node @deepseek-ai",
			agent:   "dsh",
			comm:    "node",
			exe:     "/usr/bin/node",
			args:    []string{"node", "/home/snin/.local/lib/node_modules/@deepseek-ai/dsh/lib/bin.js"},
			wantHit: true,
		},
		{
			name:    "gemini via node @google/gemini-cli",
			agent:   "gemini",
			comm:    "node",
			exe:     "/usr/bin/node",
			args:    []string{"node", "/usr/lib/node_modules/@google/gemini-cli/bin/gemini.js"},
			wantHit: true,
		},
		{
			name:    "aider via python3",
			agent:   "aider",
			comm:    "python3",
			exe:     "/usr/bin/python3.12",
			args:    []string{"python3", "/home/snin/.local/bin/aider", "--model", "sonnet"},
			wantHit: true,
		},
		{
			name:    "kimi-code alias",
			agent:   "kimi-code",
			comm:    "kimi",
			exe:     "/home/snin/.kimi-code/bin/kimi",
			args:    []string{"kimi"},
			wantHit: true,
		},
		{
			name:    "cursor agent under .cursor dir",
			agent:   "cursor",
			comm:    "agent",
			exe:     "/home/snin/.cursor/bin/agent",
			args:    []string{"/home/snin/.cursor/bin/agent"},
			wantHit: true,
		},
		{
			name:    "qwen-code via node",
			agent:   "qwen-code",
			comm:    "node",
			exe:     "/usr/bin/node",
			args:    []string{"node", "/home/snin/.npm-global/lib/node_modules/@qwen-code/qwen-code/dist/cli.js"},
			wantHit: true,
		},
		{
			name:    "multi-agent comma separated",
			agent:   "codex,agy",
			comm:    "agy",
			exe:     "/home/snin/.local/bin/agy",
			args:    []string{"/home/snin/.local/bin/agy"},
			wantHit: true,
		},
		{
			name:    "do not match vim editing claude.md",
			agent:   "claude",
			comm:    "vim",
			exe:     "/usr/bin/vim.basic",
			args:    []string{"vim", "/home/snin/claude.md"},
			wantHit: false,
		},
		{
			name:    "do not match grep codex",
			agent:   "codex",
			comm:    "grep",
			exe:     "/usr/bin/grep",
			args:    []string{"grep", "-rn", "codex", "."},
			wantHit: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			targets := expandAgentTargets(tc.agent)
			got := matchProcessInfo(tc.comm, tc.exe, tc.args, targets)
			if got != tc.wantHit {
				t.Fatalf("matchProcessInfo(%q) = %v, want %v (targets=%v)", tc.agent, got, tc.wantHit, targets)
			}
		})
	}
}
