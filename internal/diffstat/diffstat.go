package diffstat

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"agent-fstrace/internal/model"
)

const (
	maxSnapshotFileSize = 2 * 1024 * 1024 // 单文件最大 2MB，避免大文件占满内存
	maxExactLCSCells    = 4_000_000       // DP 矩阵超过此规模时降级为多重集合行统计
)

// Snapshot 在追踪启动前缓存工作区文本文件的行基线，用于退出时计算每个文件的 +新增/-删除 行数。
type Snapshot struct {
	baseline       map[string][]string
	binaryBaseline map[string]bool
}

// Capture 对 rootDir 下未被忽略的常规文件建立基线快照。
func Capture(rootDir string, isIgnored func(string) bool) *Snapshot {
	s := &Snapshot{
		baseline:       make(map[string][]string),
		binaryBaseline: make(map[string]bool),
	}
	if rootDir == "" {
		return s
	}

	_ = filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		clean := filepath.Clean(path)
		if clean != rootDir && isIgnored != nil && isIgnored(clean) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > maxSnapshotFileSize {
			return nil
		}
		lines, isBin, ok := readFileLines(clean)
		if !ok {
			return nil
		}
		if isBin {
			s.binaryBaseline[clean] = true
		} else {
			s.baseline[clean] = lines
		}
		return nil
	})

	return s
}

// Compute 结合启动基线与当前磁盘文件状态，按事件出现时间顺序计算每个受影响文件的修改行数。
func (s *Snapshot) Compute(events []model.TraceEvent) ([]model.FileLineStat, int, int) {
	if s == nil {
		return nil, 0, 0
	}

	// 按首次变更时间收集所有涉及的文件路径及其对应的 Agent 列表
	seen := make(map[string]bool)
	var orderedPaths []string
	pathAgents := make(map[string][]string)
	pathAgentSeen := make(map[string]map[string]bool)

	addPath := func(p, agent string) {
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if !seen[clean] {
			seen[clean] = true
			orderedPaths = append(orderedPaths, clean)
		}
		if agent != "" {
			if pathAgentSeen[clean] == nil {
				pathAgentSeen[clean] = make(map[string]bool)
			}
			if !pathAgentSeen[clean][agent] {
				pathAgentSeen[clean][agent] = true
				pathAgents[clean] = append(pathAgents[clean], agent)
			}
		}
	}

	for _, ev := range events {
		switch ev.Type {
		case model.EventFileCreate, model.EventFileModify, model.EventFileDelete:
			addPath(ev.Path, ev.Agent)
		case model.EventRename:
			addPath(ev.Path, ev.Agent)
			addPath(ev.NewPath, ev.Agent)
		}
	}

	stats := make([]model.FileLineStat, 0, len(orderedPaths))
	totalAdded := 0
	totalDeleted := 0

	for _, path := range orderedPaths {
		oldLines, hadText := s.baseline[path]
		hadBin := s.binaryBaseline[path]
		existedBefore := hadText || hadBin

		info, err := os.Stat(path)
		existsNow := err == nil && info.Mode().IsRegular()

		switch {
		case !existedBefore && !existsNow:
			// 新建后被删除的临时文件或目录，不计入最终净行变更
			continue

		case !existedBefore && existsNow:
			if info.Size() > maxSnapshotFileSize {
				stats = append(stats, model.FileLineStat{Path: path, Status: "added", Agents: pathAgents[path], Binary: true})
				continue
			}
			newLines, isBin, ok := readFileLines(path)
			if !ok {
				continue
			}
			if isBin {
				stats = append(stats, model.FileLineStat{Path: path, Status: "added", Agents: pathAgents[path], Binary: true})
				continue
			}
			added := len(newLines)
			stats = append(stats, model.FileLineStat{
				Path:       path,
				Status:     "added",
				Agents:     pathAgents[path],
				LinesAdded: added,
			})
			totalAdded += added

		case existedBefore && !existsNow:
			if hadBin {
				stats = append(stats, model.FileLineStat{Path: path, Status: "deleted", Agents: pathAgents[path], Binary: true})
				continue
			}
			deleted := len(oldLines)
			stats = append(stats, model.FileLineStat{
				Path:         path,
				Status:       "deleted",
				Agents:       pathAgents[path],
				LinesDeleted: deleted,
			})
			totalDeleted += deleted

		default: // existedBefore && existsNow
			if hadBin || info.Size() > maxSnapshotFileSize {
				stats = append(stats, model.FileLineStat{Path: path, Status: "modified", Agents: pathAgents[path], Binary: true})
				continue
			}
			newLines, isBin, ok := readFileLines(path)
			if !ok {
				continue
			}
			if isBin {
				stats = append(stats, model.FileLineStat{Path: path, Status: "modified", Agents: pathAgents[path], Binary: true})
				continue
			}
			added, deleted := ComputeLineDiff(oldLines, newLines)
			if added == 0 && deleted == 0 {
				continue
			}
			stats = append(stats, model.FileLineStat{
				Path:         path,
				Status:       "modified",
				Agents:       pathAgents[path],
				LinesAdded:   added,
				LinesDeleted: deleted,
			})
			totalAdded += added
			totalDeleted += deleted
		}
	}

	return stats, totalAdded, totalDeleted
}

// ComputeLineDiff 计算两个文本行序列之间的新增行数与删除行数。
func ComputeLineDiff(oldLines, newLines []string) (added, deleted int) {
	// 1. 剥离公共前缀
	start := 0
	for start < len(oldLines) && start < len(newLines) && oldLines[start] == newLines[start] {
		start++
	}

	// 2. 剥离公共后缀
	oldEnd := len(oldLines)
	newEnd := len(newLines)
	for oldEnd > start && newEnd > start && oldLines[oldEnd-1] == newLines[newEnd-1] {
		oldEnd--
		newEnd--
	}

	a := oldLines[start:oldEnd]
	b := newLines[start:newEnd]
	if len(a) == 0 {
		return len(b), 0
	}
	if len(b) == 0 {
		return 0, len(a)
	}

	// 3. 规模可控时采用 O(N*M) 滚动数组 LCS 精确计算
	if len(a)*len(b) <= maxExactLCSCells {
		lcs := lcsLength(a, b)
		return len(b) - lcs, len(a) - lcs
	}

	// 4. 超大差异区降级为 O(N+M) 行多重集合差集统计
	counts := make(map[string]int, len(a))
	for _, line := range a {
		counts[line]++
	}
	common := 0
	for _, line := range b {
		if counts[line] > 0 {
			counts[line]--
			common++
		}
	}
	return len(b) - common, len(a) - common
}

func lcsLength(a, b []string) int {
	if len(a) < len(b) {
		a, b = b, a
	}
	prev := make([]int, len(b)+1)
	curr := make([]int, len(b)+1)
	for i := 1; i <= len(a); i++ {
		ai := a[i-1]
		for j := 1; j <= len(b); j++ {
			if ai == b[j-1] {
				curr[j] = prev[j-1] + 1
			} else if prev[j] >= curr[j-1] {
				curr[j] = prev[j]
			} else {
				curr[j] = curr[j-1]
			}
		}
		prev, curr = curr, prev
		for k := range curr {
			curr[k] = 0
		}
	}
	return prev[len(b)]
}

func readFileLines(path string) ([]string, bool, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, false
	}
	if isBinaryData(data) {
		return nil, true, true
	}
	if len(data) == 0 {
		return nil, false, true
	}
	text := string(data)
	text = strings.TrimSuffix(text, "\n")
	return strings.Split(text, "\n"), false, true
}

func isBinaryData(data []byte) bool {
	checkLen := len(data)
	if checkLen > 512 {
		checkLen = 512
	}
	return bytes.IndexByte(data[:checkLen], 0) >= 0
}
