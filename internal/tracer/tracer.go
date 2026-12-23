package tracer

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"agent-fstrace/internal/model"
)

const maxPathLen = 256

// rawFSEvent 对应 bpf/common.h 中的 struct fs_event（按小端序严格对齐）。
type rawFSEvent struct {
	TimestampNs uint64
	PID         uint32
	EventType   uint32
	DirFD       int32
	NewDirFD    int32
	Flags       uint32
	Ret         int32
	AgentID     uint32
	Reserved    uint32
	Path        [maxPathLen]byte
	NewPath     [maxPathLen]byte
}

// filterConfig 对应 bpf/common.h 中的 struct filter_config。
type filterConfig struct {
	FilterByPID    uint32
	FilterByCgroup uint32
	TargetCgroupID uint64
}

// RawEvent 是解码后传给上层处理的事件。
type RawEvent struct {
	TimestampNs uint64
	PID         uint32
	Agent       string
	Type        model.EventType
	DirFD       int32
	NewDirFD    int32
	Flags       uint32
	Path        string
	NewPath     string
}

type Config struct {
	TargetPID       uint32 // >0 时追踪指定 PID 及其后代
	EnablePIDFilter bool   // 为 true 时开启按 PID 过滤
	TargetCgroupID  uint64 // >0 时优先开启 cgroup v2 零竞态过滤
}

type Tracer struct {
	objs       fstraceObjects
	links      []link.Link
	reader     *ringbuf.Reader
	mu         sync.RWMutex
	agentNames map[uint8]string
}

// Start 加载 eBPF 程序、初始化过滤 Map 并挂载所有 Tracepoints。
func Start(cfg Config) (*Tracer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	useCgroup := cfg.TargetCgroupID > 0
	enablePIDFilter := !useCgroup && (cfg.EnablePIDFilter || cfg.TargetPID > 0)

	t := &Tracer{
		agentNames: make(map[uint8]string),
	}
	if err := loadFstraceObjects(&t.objs, nil); err != nil {
		return nil, fmt.Errorf("load eBPF objects: %w", err)
	}

	if err := t.configureFilter(cfg.TargetPID, enablePIDFilter, cfg.TargetCgroupID); err != nil {
		t.Close()
		return nil, err
	}

	if err := t.attachTracepoints(enablePIDFilter); err != nil {
		t.Close()
		return nil, err
	}

	rd, err := ringbuf.NewReader(t.objs.Events)
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("open ringbuf reader: %w", err)
	}
	t.reader = rd

	return t, nil
}

// AddPID 将目标 Agent 进程（及其当前子进程）加入内核追踪集合。
func (t *Tracer) AddPID(pid uint32) error {
	if pid == 0 {
		return nil
	}
	pids := collectProcessTree(pid)
	var val uint8 = 1
	for _, p := range pids {
		if err := t.objs.TrackedPids.Put(p, val); err != nil {
			return fmt.Errorf("add pid %d to tracked_pids: %w", p, err)
		}
	}
	return nil
}

func (t *Tracer) configureFilter(targetPID uint32, enablePIDFilter bool, targetCgroupID uint64) error {
	var key uint32 = 0
	var cfg filterConfig
	if targetCgroupID > 0 {
		cfg.FilterByCgroup = 1
		cfg.TargetCgroupID = targetCgroupID
	} else if enablePIDFilter {
		cfg.FilterByPID = 1
	}
	if err := t.objs.ConfigMap.Put(key, cfg); err != nil {
		return fmt.Errorf("update config_map: %w", err)
	}

	if targetCgroupID == 0 && targetPID > 0 {
		if err := t.AddPID(targetPID); err != nil {
			return err
		}
	}
	return nil
}

func (t *Tracer) attachTracepoints(enableProcTree bool) error {
	type tpSpec struct {
		group    string
		name     string
		prog     *ebpf.Program
		optional bool
	}

	specs := []tpSpec{
		// 文件创建/修改（兼容 musl/旧程序调用的 open/creat 与 glibc 的 openat/openat2）
		{"syscalls", "sys_enter_open", t.objs.TpEnterOpen, true},
		{"syscalls", "sys_exit_open", t.objs.TpExitOpen, true},
		{"syscalls", "sys_enter_creat", t.objs.TpEnterCreat, true},
		{"syscalls", "sys_exit_creat", t.objs.TpExitCreat, true},
		{"syscalls", "sys_enter_openat", t.objs.TpEnterOpenat, false},
		{"syscalls", "sys_exit_openat", t.objs.TpExitOpenat, false},
		{"syscalls", "sys_enter_openat2", t.objs.TpEnterOpenat2, true},
		{"syscalls", "sys_exit_openat2", t.objs.TpExitOpenat2, true},
		// 目录创建
		{"syscalls", "sys_enter_mkdir", t.objs.TpEnterMkdir, true},
		{"syscalls", "sys_exit_mkdir", t.objs.TpExitMkdir, true},
		{"syscalls", "sys_enter_mkdirat", t.objs.TpEnterMkdirat, false},
		{"syscalls", "sys_exit_mkdirat", t.objs.TpExitMkdirat, false},
		// 删除文件/目录
		{"syscalls", "sys_enter_unlink", t.objs.TpEnterUnlink, true},
		{"syscalls", "sys_exit_unlink", t.objs.TpExitUnlink, true},
		{"syscalls", "sys_enter_rmdir", t.objs.TpEnterRmdir, true},
		{"syscalls", "sys_exit_rmdir", t.objs.TpExitRmdir, true},
		{"syscalls", "sys_enter_unlinkat", t.objs.TpEnterUnlinkat, false},
		{"syscalls", "sys_exit_unlinkat", t.objs.TpExitUnlinkat, false},
		// 重命名/移动
		{"syscalls", "sys_enter_rename", t.objs.TpEnterRename, true},
		{"syscalls", "sys_exit_rename", t.objs.TpExitRename, true},
		{"syscalls", "sys_enter_renameat", t.objs.TpEnterRenameat, true},
		{"syscalls", "sys_exit_renameat", t.objs.TpExitRenameat, true},
		{"syscalls", "sys_enter_renameat2", t.objs.TpEnterRenameat2, false},
		{"syscalls", "sys_exit_renameat2", t.objs.TpExitRenameat2, false},
	}

	if enableProcTree {
		specs = append(specs,
			// 优先通过 syscalls/sys_exit_clone* 在内核态零延迟追踪所有子进程（绕过部分内核对 sched/* 的 EACCES 限制）
			tpSpec{"syscalls", "sys_exit_clone", t.objs.TpExitClone, true},
			tpSpec{"syscalls", "sys_exit_clone3", t.objs.TpExitClone3, true},
			tpSpec{"syscalls", "sys_exit_fork", t.objs.TpExitFork, true},
			tpSpec{"syscalls", "sys_exit_vfork", t.objs.TpExitVfork, true},
			tpSpec{"sched", "sched_process_fork", t.objs.TpSchedProcessFork, true},
			tpSpec{"sched", "sched_process_exit", t.objs.TpSchedProcessExit, true},
		)
	}

	for _, s := range specs {
		l, err := link.Tracepoint(s.group, s.name, s.prog, nil)
		if err != nil {
			if s.optional {
				continue
			}
			return fmt.Errorf("attach tracepoint %s/%s: %w", s.group, s.name, err)
		}
		t.links = append(t.links, l)
	}
	return nil
}

// Run 持续从 RingBuffer 消费事件，直到 ctx 被取消或 RingBuffer 关闭。
func (t *Tracer) Run(ctx context.Context, handler func(RawEvent)) error {
	go func() {
		<-ctx.Done()
		if t.reader != nil {
			_ = t.reader.Close()
		}
	}()

	for {
		rec, err := t.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read ringbuf: %w", err)
		}

		var raw rawFSEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
			continue
		}

		evType := mapEventType(raw.EventType)
		if evType == "" {
			continue
		}

		handler(RawEvent{
			TimestampNs: raw.TimestampNs,
			PID:         raw.PID,
			Agent:       t.lookupAgentName(uint8(raw.AgentID)),
			Type:        evType,
			DirFD:       raw.DirFD,
			NewDirFD:    raw.NewDirFD,
			Flags:       raw.Flags,
			Path:        cString(raw.Path[:]),
			NewPath:     cString(raw.NewPath[:]),
		})
	}
}

func (t *Tracer) Close() {
	if t.reader != nil {
		_ = t.reader.Close()
	}
	for _, l := range t.links {
		_ = l.Close()
	}
	_ = t.objs.Close()
}

func mapEventType(code uint32) model.EventType {
	switch code {
	case 1:
		return model.EventFileCreate
	case 2:
		return model.EventFileModify
	case 3:
		return model.EventFileDelete
	case 4:
		return model.EventDirCreate
	case 5:
		return model.EventDirDelete
	case 6:
		return model.EventRename
	default:
		return ""
	}
}

func cString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}

// collectProcessTree 扫描 /proc，返回 rootPID 及其所有当前存活的后代进程 PID。
func collectProcessTree(rootPID uint32) []uint32 {
	children := make(map[uint32][]uint32)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return []uint32{rootPID}
	}

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid64, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		ppid, ok := readPPID(uint32(pid64))
		if ok {
			children[ppid] = append(children[ppid], uint32(pid64))
		}
	}

	result := []uint32{rootPID}
	queue := []uint32{rootPID}
	seen := map[uint32]bool{rootPID: true}

	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		for _, child := range children[curr] {
			if !seen[child] {
				seen[child] = true
				result = append(result, child)
				queue = append(queue, child)
			}
		}
	}
	return result
}

func (t *Tracer) lookupAgentName(id uint8) string {
	if id == 0 {
		return ""
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.agentNames[id]
}

// WatchAgentByName 立即查找并持续发现指定名称的 Agent 进程，按不同 Agent 分配独立 agentID 写入内核追踪。
// 返回首次扫描时是否已找到运行中的 Agent。
func (t *Tracer) WatchAgentByName(ctx context.Context, agentNames string) bool {
	specs := parseAgentSpecs(agentNames)
	t.mu.Lock()
	for _, s := range specs {
		t.agentNames[s.id] = s.label
	}
	t.mu.Unlock()

	seen := make(map[uint32]uint8)
	scan := func() int {
		matches := findPIDAgentsBySpecs(specs)
		added := 0
		for pid, agentID := range matches {
			for _, descPID := range collectProcessTree(pid) {
				if seen[descPID] == agentID {
					continue
				}
				if err := t.objs.TrackedPids.Put(descPID, agentID); err == nil {
					seen[descPID] = agentID
					added++
				}
			}
		}
		return added
	}

	foundInitially := scan() > 0

	go func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				scan()
			}
		}
	}()

	return foundInitially
}

func findPIDAgentsBySpecs(specs []agentSpec) map[uint32]uint8 {
	result := make(map[uint32]uint8)
	if len(specs) == 0 {
		return result
	}

	selfPID := uint32(os.Getpid())
	parentPID := uint32(os.Getppid())

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return result
	}

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid64, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		pid := uint32(pid64)
		if pid == selfPID || pid == parentPID {
			continue
		}
		for _, spec := range specs {
			if processMatchesTargets(pid, spec.tokens) {
				result[pid] = spec.id
				break
			}
		}
	}
	return result
}

// FindPIDsByAgentName 按 Agent 名称（支持逗号分隔多个名称与内置别名，如 claude,codex,agy,gemini）匹配运行中的进程。
// 自动排除当前追踪器自身及其父进程（如 sudo）。
func FindPIDsByAgentName(agentNames string) []uint32 {
	targets := expandAgentTargets(agentNames)
	if len(targets) == 0 {
		return nil
	}

	selfPID := uint32(os.Getpid())
	parentPID := uint32(os.Getppid())

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}

	var matched []uint32
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid64, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		pid := uint32(pid64)
		if pid == selfPID || pid == parentPID {
			continue
		}
		if processMatchesTargets(pid, targets) {
			matched = append(matched, pid)
		}
	}
	return matched
}

func readPPID(pid uint32) (uint32, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PPid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				ppid64, err := strconv.ParseUint(fields[1], 10, 32)
				if err == nil {
					return uint32(ppid64), true
				}
			}
			break
		}
	}
	return 0, false
}
