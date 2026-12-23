package tracer

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// agentProfile 描述一类主流 CLI Agent 的别名与进程识别特征。
type agentProfile struct {
	canonical string   // 标准名称
	aliases   []string // 用户可输入的别名
	tokens    []string // 匹配 comm / exe 路径段 / cmdline 脚本路径段的关键词
}

// builtinAgentProfiles 内置主流 AI Coding Agent 的进程名与路径特征库。
var builtinAgentProfiles = []agentProfile{
	{
		canonical: "claude",
		aliases:   []string{"claude", "claude-code", "claudecode"},
		tokens:    []string{"claude", "claude-code"},
	},
	{
		canonical: "codex",
		aliases:   []string{"codex", "openai-codex"},
		tokens:    []string{"codex"},
	},
	{
		canonical: "agy",
		aliases:   []string{"agy", "antigravity", "antigravity-cli"},
		tokens:    []string{"agy", "antigravity"},
	},
	{
		canonical: "dsh",
		aliases:   []string{"dsh", "deepseek", "deepseek-cli"},
		tokens:    []string{"dsh", "deepseek-ai"},
	},
	{
		canonical: "kimi",
		aliases:   []string{"kimi", "kimi-code", "kimi-cli"},
		tokens:    []string{"kimi", "kimi-code"},
	},
	{
		canonical: "gemini",
		aliases:   []string{"gemini", "gemini-cli"},
		tokens:    []string{"gemini", "gemini-cli"},
	},
	{
		canonical: "aider",
		aliases:   []string{"aider"},
		tokens:    []string{"aider"},
	},
	{
		canonical: "opencode",
		aliases:   []string{"opencode", "open-code"},
		tokens:    []string{"opencode"},
	},
	{
		canonical: "cursor",
		aliases:   []string{"cursor", "cursor-agent"},
		tokens:    []string{"cursor-agent", "cursor"},
	},
	{
		canonical: "qwen",
		aliases:   []string{"qwen", "qwen-code"},
		tokens:    []string{"qwen", "qwen-code"},
	},
	{
		canonical: "goose",
		aliases:   []string{"goose", "block-goose"},
		tokens:    []string{"goose", "block-goose-cli"},
	},
	{
		canonical: "cline",
		aliases:   []string{"cline"},
		tokens:    []string{"cline"},
	},
	{
		canonical: "amp",
		aliases:   []string{"amp", "ampcode"},
		tokens:    []string{"amp", "ampcode"},
	},
	{
		canonical: "auggie",
		aliases:   []string{"auggie", "augment"},
		tokens:    []string{"auggie", "augment"},
	},
	{
		canonical: "copilot",
		aliases:   []string{"copilot", "github-copilot"},
		tokens:    []string{"copilot", "github-copilot"},
	},
}

// agentSpec 表示单个待追踪的 Agent 及其对应的内核 agentID 与匹配 token。
type agentSpec struct {
	id     uint8
	label  string
	tokens []string
}

// parseAgentSpecs 将逗号分隔的 Agent 名称列表解析为带唯一 agentID (1..255) 的规格表。
func parseAgentSpecs(agentNames string) []agentSpec {
	var specs []agentSpec
	seenLabel := make(map[string]bool)
	var nextID uint8 = 1

	for _, raw := range strings.Split(agentNames, ",") {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}

		label := name
		tokens := []string{name}
		for _, p := range builtinAgentProfiles {
			matched := false
			for _, alias := range p.aliases {
				if alias == name {
					label = p.canonical
					tokens = p.tokens
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}

		if seenLabel[label] {
			continue
		}
		seenLabel[label] = true

		if nextID == 0 {
			break // 最多支持 255 个并发 Agent ID
		}
		specs = append(specs, agentSpec{
			id:     nextID,
			label:  label,
			tokens: tokens,
		})
		nextID++
	}
	return specs
}

// expandAgentTargets 将用户输入的逗号分隔 Agent 名称展开为底层匹配 token 列表。
// 对内置主流 Agent 自动展开已知别名与包名特征；未知名称保留原值按通用规则匹配。
func expandAgentTargets(agentNames string) []string {
	seen := make(map[string]bool)
	var result []string
	add := func(tok string) {
		tok = strings.ToLower(strings.TrimSpace(tok))
		if tok != "" && !seen[tok] {
			seen[tok] = true
			result = append(result, tok)
		}
	}

	for _, raw := range strings.Split(agentNames, ",") {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		matchedProfile := false
		for _, p := range builtinAgentProfiles {
			for _, alias := range p.aliases {
				if alias == name {
					for _, tok := range p.tokens {
						add(tok)
					}
					matchedProfile = true
					break
				}
			}
			if matchedProfile {
				break
			}
		}
		if !matchedProfile {
			add(name)
		}
	}
	return result
}

func nameMatchesTarget(name, targetLower string) bool {
	if name == targetLower {
		return true
	}
	// 兼容带平台或子命令后缀的名称（如 codex-x86_64-unknown-linux-musl、claude-code）
	return strings.HasPrefix(name, targetLower+"-") ||
		strings.HasPrefix(name, targetLower+"_") ||
		strings.HasPrefix(name, targetLower+".")
}

func pathHasAgentSegment(fullPath, targetLower string) bool {
	if fullPath == "" {
		return false
	}
	for _, seg := range strings.Split(strings.ToLower(fullPath), "/") {
		seg = strings.TrimLeft(seg, ".@")
		if seg == "" {
			continue
		}
		if nameMatchesTarget(seg, targetLower) {
			return true
		}
	}
	return false
}

func matchProcessInfo(comm, exePath string, args []string, targets []string) bool {
	commLower := strings.ToLower(strings.TrimSpace(comm))
	for _, target := range targets {
		if commLower != "" && nameMatchesTarget(commLower, target) {
			return true
		}
		if exePath != "" && pathHasAgentSegment(exePath, target) {
			return true
		}
	}

	if len(args) == 0 {
		return false
	}

	arg0Base := strings.ToLower(filepath.Base(args[0]))
	for _, target := range targets {
		if nameMatchesTarget(arg0Base, target) || pathHasAgentSegment(args[0], target) {
			return true
		}
	}

	// 若 argv[0] 为脚本运行时，进一步检查首个非 flag 参数的路径段（如 node .../@deepseek-ai/dsh/lib/bin.js）
	if isRuntimeInterpreter(arg0Base) {
		for _, a := range args[1:] {
			if strings.HasPrefix(a, "-") {
				continue
			}
			base := strings.ToLower(filepath.Base(a))
			baseNoExt := strings.TrimSuffix(base, filepath.Ext(base))
			for _, target := range targets {
				if nameMatchesTarget(base, target) || nameMatchesTarget(baseNoExt, target) || pathHasAgentSegment(a, target) {
					return true
				}
			}
			break
		}
	}

	return false
}

func processMatchesTargets(pid uint32, targets []string) bool {
	var comm string
	if commBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
		comm = string(commBytes)
	}

	exePath, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))

	var args []string
	if cmdlineBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil && len(cmdlineBytes) > 0 {
		for _, a := range bytes.Split(cmdlineBytes, []byte{0}) {
			if len(a) > 0 {
				args = append(args, string(a))
			}
		}
	}

	return matchProcessInfo(comm, exePath, args, targets)
}

func isRuntimeInterpreter(name string) bool {
	switch name {
	case "node", "nodejs", "bun", "deno", "python", "python3", "ruby", "perl", "sh", "bash", "zsh":
		return true
	}
	return strings.HasPrefix(name, "python3.")
}
