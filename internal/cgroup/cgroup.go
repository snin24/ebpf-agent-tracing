package cgroup

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

const defaultRoot = "/sys/fs/cgroup"

// IsV2Mounted 检查指定目录是否为 cgroup v2 (cgroup2fs)。
func IsV2Mounted(path string) bool {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return false
	}
	return uint64(st.Type) == uint64(unix.CGROUP2_SUPER_MAGIC)
}

// IDFromPath 获取已有 cgroup v2 目录对应的内核 cgroup ID (inode 号)。
func IDFromPath(path string) (uint64, error) {
	clean := filepath.Clean(path)
	if !IsV2Mounted(clean) {
		return 0, fmt.Errorf("%s is not a cgroup v2 filesystem", clean)
	}
	var st unix.Stat_t
	if err := unix.Stat(clean, &st); err != nil {
		return 0, fmt.Errorf("stat cgroup path %s: %w", clean, err)
	}
	return st.Ino, nil
}

// Scope 表示一个由本程序创建的临时 cgroup v2 隔离作用域。
type Scope struct {
	Path string
	ID   uint64
	fd   int
}

// CreateTransient 在 /sys/fs/cgroup 下创建临时 cgroup v2 目录并打开目录 FD（用于 CLONE_INTO_CGROUP）。
func CreateTransient(prefix string) (*Scope, error) {
	if !IsV2Mounted(defaultRoot) {
		return nil, fmt.Errorf("%s is not mounted as cgroup v2", defaultRoot)
	}

	name := fmt.Sprintf("%s-%d-%d", prefix, os.Getpid(), time.Now().UnixNano())
	dirPath := filepath.Join(defaultRoot, name)
	if err := os.Mkdir(dirPath, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir transient cgroup %s: %w", dirPath, err)
	}

	id, err := IDFromPath(dirPath)
	if err != nil {
		_ = os.Remove(dirPath)
		return nil, err
	}

	fd, err := unix.Open(dirPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = os.Remove(dirPath)
		return nil, fmt.Errorf("open cgroup dir fd: %w", err)
	}

	return &Scope{
		Path: dirPath,
		ID:   id,
		fd:   fd,
	}, nil
}

// FD 返回供 syscall.SysProcAttr.CgroupFD 使用的目录文件描述符。
func (s *Scope) FD() int {
	if s == nil {
		return -1
	}
	return s.fd
}

// AddPID 将指定进程迁入该 cgroup（作为 CLONE_INTO_CGROUP 不可用时的备选手段）。
func (s *Scope) AddPID(pid int) error {
	if s == nil {
		return nil
	}
	procsPath := filepath.Join(s.Path, "cgroup.procs")
	return os.WriteFile(procsPath, []byte(strconv.Itoa(pid)), 0o644)
}

// Close 关闭目录描述符并清理临时 cgroup 目录。
func (s *Scope) Close() error {
	if s == nil {
		return nil
	}
	if s.fd >= 0 {
		_ = unix.Close(s.fd)
		s.fd = -1
	}
	var lastErr error
	for i := 0; i < 10; i++ {
		if err := os.Remove(s.Path); err == nil || os.IsNotExist(err) {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(30 * time.Millisecond)
	}
	return lastErr
}
