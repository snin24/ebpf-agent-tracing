package resolver

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"agent-fstrace/internal/model"
)

const atFDCWD = -100

// BootTime 计算系统单调时钟对应的墙上时间原点，用于将 bpf_ktime_get_ns 转换为本地时间。
func BootTime() (time.Time, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return time.Time{}, fmt.Errorf("clock_gettime(CLOCK_MONOTONIC): %w", err)
	}
	now := time.Now()
	mono := time.Duration(ts.Sec)*time.Second + time.Duration(ts.Nsec)*time.Nanosecond
	return now.Add(-mono), nil
}

// Resolver 负责路径补全、作用域过滤、噪音忽略以及初始文件快照维护。
type Resolver struct {
	mu             sync.Mutex
	rootDir        string
	ignorePatterns []string
	// 记录已知存在的文件和目录（包含启动前快照与运行中新建的路径），用于区分 O_CREAT 是否真正新建
	knownFiles map[string]bool
	knownDirs  map[string]bool
	// 记录启动前就已存在的路径，供状态机判断覆盖/重写语义
	initialPaths map[string]bool
}

// New 创建一个新的路径解析与过滤器。如果指定了 rootDir，会对目录执行一次轻量初始快照。
func New(rootDir string, ignorePatterns []string) (*Resolver, error) {
	r := &Resolver{
		ignorePatterns: ignorePatterns,
		knownFiles:     make(map[string]bool),
		knownDirs:      make(map[string]bool),
		initialPaths:   make(map[string]bool),
	}

	if rootDir != "" {
		absRoot, err := filepath.Abs(rootDir)
		if err != nil {
			return nil, fmt.Errorf("resolve root dir: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(absRoot); err == nil {
			absRoot = resolved
		}
		r.rootDir = filepath.Clean(absRoot)
		r.snapshotRoot()
	}

	return r, nil
}

func (r *Resolver) RootDir() string {
	return r.rootDir
}

func (r *Resolver) snapshotRoot() {
	_ = filepath.WalkDir(r.rootDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		clean := filepath.Clean(path)
		if clean != r.rootDir && r.isIgnored(clean) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		r.initialPaths[clean] = true
		if d.IsDir() {
			r.knownDirs[clean] = true
		} else {
			r.knownFiles[clean] = true
		}
		return nil
	})
}

// ResolvePath 将内核上报的 dirfd + 原始路径还原为归一化后的绝对路径。
func (r *Resolver) ResolvePath(pid uint32, dirfd int32, rawPath string) string {
	if rawPath == "" {
		return ""
	}
	if filepath.IsAbs(rawPath) {
		return filepath.Clean(rawPath)
	}

	var base string
	if dirfd == atFDCWD {
		if cwd, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid)); err == nil {
			base = cwd
		}
	} else if dirfd >= 0 {
		if fdPath, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, dirfd)); err == nil {
			base = fdPath
		}
	}

	if base == "" {
		return filepath.Clean(rawPath)
	}
	return filepath.Clean(filepath.Join(base, rawPath))
}

// InScope 判断路径是否位于 --root 作用域内且未被忽略规则过滤。
func (r *Resolver) InScope(path string) bool {
	if path == "" {
		return false
	}
	clean := filepath.Clean(path)

	if r.rootDir != "" {
		if clean != r.rootDir && !strings.HasPrefix(clean, r.rootDir+string(os.PathSeparator)) {
			return false
		}
	}

	return !r.isIgnored(clean)
}

// IsIgnored 判断路径是否命中 --ignore 忽略规则。
func (r *Resolver) IsIgnored(path string) bool {
	return r.isIgnored(filepath.Clean(path))
}

func (r *Resolver) isIgnored(path string) bool {
	rel := path
	if r.rootDir != "" {
		if trimmed, err := filepath.Rel(r.rootDir, path); err == nil {
			rel = trimmed
		}
	}
	parts := strings.Split(rel, string(os.PathSeparator))
	base := filepath.Base(path)

	for _, pat := range r.ignorePatterns {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		if matched, _ := filepath.Match(pat, base); matched {
			return true
		}
		if matched, _ := filepath.Match(pat, rel); matched {
			return true
		}
		for _, part := range parts {
			if part == pat {
				return true
			}
			if matched, _ := filepath.Match(pat, part); matched {
				return true
			}
		}
	}
	return false
}

// RefineEventType 结合已知文件快照，修正 openat(O_CREAT) 打开已有文件时的事件类型，并更新快照。
func (r *Resolver) RefineEventType(evType model.EventType, path, newPath string) (model.EventType, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	switch evType {
	case model.EventFileCreate:
		// 若路径在追踪前或此前已存在，则 openat(O_CREAT) 实际是打开已有文件做修改
		if r.knownFiles[path] {
			return model.EventFileModify, false
		}
		// 忽略对目录本身执行 openat
		if r.knownDirs[path] {
			return "", false
		}
		r.knownFiles[path] = true
		return model.EventFileCreate, false

	case model.EventFileModify:
		if r.knownDirs[path] {
			return "", false
		}
		r.knownFiles[path] = true
		return model.EventFileModify, false

	case model.EventFileDelete:
		delete(r.knownFiles, path)
		return model.EventFileDelete, false

	case model.EventDirCreate:
		r.knownDirs[path] = true
		return model.EventDirCreate, true

	case model.EventDirDelete:
		delete(r.knownDirs, path)
		return model.EventDirDelete, true

	case model.EventRename:
		isDir := r.knownDirs[path]
		if !isDir && newPath != "" {
			if info, err := os.Stat(newPath); err == nil && info.IsDir() {
				isDir = true
			}
		}
		if isDir {
			delete(r.knownDirs, path)
			if newPath != "" {
				r.knownDirs[newPath] = true
			}
		} else {
			delete(r.knownFiles, path)
			if newPath != "" {
				r.knownFiles[newPath] = true
			}
		}
		return model.EventRename, isDir
	}

	return evType, false
}

// WasInitiallyPresent 返回某个路径在追踪启动时是否就已经存在。
func (r *Resolver) WasInitiallyPresent(path string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.initialPaths[filepath.Clean(path)]
}
