# agent-fstrace 技术设计文档

## 1. 概述与技术选型

`agent-fstrace` 是基于 Linux eBPF 与 Go (`cilium/ebpf`) 实现的文件系统变更追踪程序，用于在内核态捕获目标进程集合的文件与目录修改操作（创建、修改、删除、重命名），经用户态路径还原、作用域过滤与时钟校准后，按单调时间戳升序输出并按需导出 JSON 审计日志。

### 1.1 Hook 机制选型

在 Linux 文件系统追踪场景中，常见 eBPF 挂载点对比如下：

| 机制 | BTF 依赖 | ABI 稳定性 | 路径获取方式 | 失败调用过滤 |
| :--- | :--- | :--- | :--- | :--- |
| **Syscall Tracepoints**（当前方案） | **无** | 极高（POSIX/Linux syscall ABI） | 内核读取用户态字符串 + 用户态 `dirfd`/`/proc` 解析 | `sys_enter` + `sys_exit` 配对校验 `ret >= 0` |
| **VFS `kprobe` / `kretprobe`** | CO-RE 需 BTF | 低（内核内部函数签名随版本变化） | 回溯 `dentry->d_parent` | `kretprobe` 检查返回值 |
| **VFS `fentry` / `fexit`** | 强依赖 BTF | 低 | `fexit` 可同时访问入参与返回值 | 原生支持 |
| **BPF LSM (`lsm/path_*`)** | 强依赖 BTF + `CONFIG_BPF_LSM` | 中 | 可调用 `bpf_d_path` | 仅前置钩子，无法获知 VFS 执行结果 |

目标运行内核（`7.2.10-oslab1`）未导出 `/sys/kernel/btf/vmlinux`，因此采用**零 BTF 依赖的 Syscall Tracepoints**，在 BPF C 源码中直接声明与内核 `tracefs` 格式一致的 ABI 结构体，并通过 `bpf2go` 将编译产物静态嵌入单一 Go 二进制。

---

## 2. 系统总体架构

```mermaid
flowchart TB
    subgraph Kernel["Kernel Space (bpf/fstrace.c)"]
        CFG["config_map<br/>(BPF_MAP_TYPE_ARRAY, 1)"]
        PIDS["tracked_pids<br/>(BPF_MAP_TYPE_HASH, 65536)"]
        SCRATCH["scratch_ctx<br/>(BPF_MAP_TYPE_PERCPU_ARRAY, 1)"]
        INFLIGHT["inflight_ops<br/>(BPF_MAP_TYPE_HASH, 16384)"]
        RB["events<br/>(BPF_MAP_TYPE_RINGBUF, 8MB)"]

        SCHED["sched_process_fork / exit<br/>(Optional)"] -->|"动态增删 tgid"| PIDS
        ENTER["syscalls/sys_enter_*"] -->|"查表过滤"| CFG & PIDS
        ENTER -->|"零栈拷贝暂存"| SCRATCH -->|"key = pid_tgid"| INFLIGHT
        EXIT["syscalls/sys_exit_*"] -->|"lookup & delete<br/>ret >= 0"| INFLIGHT
        EXIT -->|"bpf_ringbuf_reserve / submit"| RB
    end

    subgraph User["User Space (Go + cilium/ebpf)"]
        DISC["Agent 发现 / cgroup v2 包装启动<br/>(/proc 匹配 + CLONE_INTO_CGROUP + SUDO 降权)"] -->|"Put(pid/cgroup_id)"| CFG & PIDS
        READ["ringbuf.Reader"] -->|"小端反序列化 rawFSEvent"| RES["Resolver<br/>(CLOCK_MONOTONIC 校准 + dirfd/cwd 还原 + 快照修正)"]
        RES -->|"--root & --ignore 过滤"| AGG["Aggregator<br/>(稳定时间戳排序)"]
        DIFF["DiffStat Snapshot<br/>(基线行快照 + 滚动数组 LCS)"] --> AGG
        AGG --> TERM["Terminal Reporter"]
        AGG --> JSON["JSON Reporter (--save-json)"]
    end

    RB -->|"epoll 事件驱动"| READ
```

---

## 3. 内核态实现细节

内核态代码位于 [common.h](file:///home/snin/agent-fstrace/bpf/common.h) 与 [fstrace.c](file:///home/snin/agent-fstrace/bpf/fstrace.c)。

### 3.1 无 BTF 的 Tracepoint ABI 布局

所有静态 Tracepoint 上下文前 8 字节为 `struct trace_entry`（`common_type` 2B + `common_flags` 1B + `common_preempt_count` 1B + `common_pid` 4B）。x86_64 架构下定义如下：

```c
struct tp_sys_enter {
    __u64 pad;          // offset 0..7:  struct trace_entry
    __s32 syscall_nr;   // offset 8..11: __syscall_nr
    __u32 pad2;         // offset 12..15: alignment padding
    __u64 args[6];      // offset 16..63: syscall registers (rdi, rsi, rdx, r10, r8, r9)
};

struct tp_sys_exit {
    __u64 pad;          // offset 0..7
    __s32 syscall_nr;   // offset 8..11
    __u32 pad2;         // offset 12..15
    __s64 ret;          // offset 16..23: syscall return value
};

struct tp_sched_process_fork {
    __u64 pad;          // offset 0..7
    char  parent_comm[16]; // offset 8..23
    __s32 parent_pid;      // offset 24..27
    char  child_comm[16];  // offset 28..43
    __s32 child_pid;       // offset 44..47
};
```

### 3.2 BPF Maps 与内存/并发设计

| Map 名称 | 类型 | Key / Value | 容量 | 作用与设计考量 |
| :--- | :--- | :--- | :--- | :--- |
| `config_map` | `ARRAY` | `__u32` / `struct filter_config` | 1 | 控制过滤模式：`filter_by_cgroup`（优先，配合 `target_cgroup_id` 做 `bpf_get_current_cgroup_id()` O(1) 比对）或 `filter_by_pid`（按 `tracked_pids` 过滤）。 |
| `tracked_pids` | `HASH` | `__u32 (tgid)` / `__u8` | 65536 | 维护目标进程组集合；按 `tgid`（`pid_tgid >> 32`）索引以天然覆盖同一进程内的全部线程。 |
| `scratch_ctx` | `PERCPU_ARRAY` | `__u32` / `struct op_ctx` | 1 | 规避 eBPF 512 字节栈帧上限。`struct op_ctx` 含两条 256B 路径（总计 528B），无法在栈上分配；利用 Per-CPU 数组在禁用抢占的 BPF 执行上下文中实现无锁零竞争暂存。 |
| `inflight_ops` | `HASH` | `__u64 (pid_tgid)` / `struct op_ctx` | 16384 | 以线程唯一标识 `pid_tgid` 为键，衔接 `sys_enter` 与 `sys_exit`，避免多线程并发 syscall 互相覆盖上下文。 |
| `events` | `RINGBUF` | 无 | 8 MB (`1 << 23`) | 相比 `PERF_EVENT_ARRAY`，共享单缓冲区减少内存占用，支持 `bpf_ringbuf_reserve` 零额外拷贝写入，并保证跨核事件按提交顺序全局有序。 |

### 3.3 RingBuffer 事件结构布局（`struct fs_event`）

`struct fs_event` 采用自然 8 字节对齐，总大小 **544 字节**，Go 侧通过 `encoding/binary.LittleEndian` 按字段严格映射：

```c
struct fs_event {
    __u64 timestamp_ns;        // offset 0:   bpf_ktime_get_ns() 单调时钟
    __u32 pid;                 // offset 8:   tgid（仅用于用户态 /proc 路径解析，不对外展示）
    __u32 event_type;          // offset 12:  enum event_type (1..6)
    __s32 dirfd;               // offset 16:  基准目录 fd（AT_FDCWD = -100）
    __s32 new_dirfd;           // offset 20:  rename 目标基准 fd
    __u32 flags;               // offset 24:  syscall flags
    __s32 ret;                 // offset 28:  syscall 返回值
    char  path[256];           // offset 32:  主路径 / rename old_path
    char  new_path[256];       // offset 288: rename new_path
};
```

### 3.4 系统调用拦截与早期剪枝

内核层覆盖 12 组文件系统调用（24 个 Tracepoints）及 4 组进程派生系统调用：

- **创建 / 修改**：`open`、`creat`、`openat`、`openat2`
  - 同时挂载 `open`/`creat` 与 `openat`/`openat2`，兼容 `musl` 静态链接二进制（如 Codex standalone）在 x86_64 上直接调用 `SYS_open` 而非 `SYS_openat` 的场景。
  - 在 `sys_enter` 阶段执行早期剪枝：若 `!(flags & (O_CREAT | O_TRUNC | O_WRONLY | O_RDWR))` 直接返回 `0`，避免大量只读打开（动态库加载、配置文件读取等）进入 Map 写入与 RingBuffer。
  - `openat2` 的 `args[2]` 为用户态 `struct open_how *`，通过 `bpf_probe_read_user` 读取首字段 `__u64 flags`。
  - 含 `O_CREAT` 标记为 `EVT_FILE_CREATE`，其余写模式标记为 `EVT_FILE_MODIFY`（最终语义由用户态结合快照二次修正）。
- **目录创建**：`mkdir`、`mkdirat` -> `EVT_DIR_CREATE`。
- **删除**：`unlink` -> `EVT_FILE_DELETE`；`rmdir` -> `EVT_DIR_DELETE`；`unlinkat` 根据 `flags & AT_REMOVEDIR` 区分目录/文件删除。
- **重命名 / 移动**：`rename`、`renameat`、`renameat2` -> `EVT_RENAME`（同时读取 `old_path`、`new_path` 与对应 `dirfd`）。
- **返回值过滤**：在 `handle_sys_exit` 中仅当 `ret >= 0` 时提交 RingBuffer，随后无条件从 `inflight_ops` 删除条目防止 Map 泄漏。

### 3.5 进程树追踪与受限内核绕过机制

- **`syscalls/sys_exit_clone` / `clone3` / `fork` / `vfork`（核心机制）**：实机环境中部分内核策略会对 `sched/sched_process_fork` 的 `BPF_LINK_CREATE (BPF_LINK_TYPE_PERF_EVENT)` 返回 `EACCES`，但放行 `syscalls/*` Tracepoints。因此在父进程侧直接挂载 `sys_exit_clone*`/`fork`/`vfork`，在系统调用返回瞬间读取 `ctx->ret`（新子进程 PID > 0），若当前 `tgid` 在 `tracked_pids` 中则立刻写入 `child_pid`，微秒级零延迟捕获 0.5ms 级别的短命子进程（如 `sed`/`bash`/`apply_patch`）。
- **`sched_process_fork` / `sched_process_exit`（可选增强）**：保留作为可选挂载项；`sched_process_exit` 仅在主线程退出（`tgid == tid`）时从 `tracked_pids` 删除 `tgid`，并清理残留的 `inflight_ops[pid_tgid]`。

---

## 4. 用户态实现细节

### 4.1 进程发现与包装启动（`internal/tracer/tracer.go` & `cmd/agent-fstrace/main.go`）

1. **按名称自动发现与主流 Agent 特征库（`--agent <name[,name2...]>`，`internal/tracer/agents.go`）**：
   - 支持逗号分隔多 Agent 同时追踪，并内置 15 类主流 CLI Agent 别名与路径特征（`claude`/`claude-code`、`codex`、`agy`/`antigravity`、`dsh`/`deepseek`、`kimi`/`kimi-code`、`gemini`/`gemini-cli`、`aider`、`opencode`、`cursor`/`cursor-agent`、`qwen`/`qwen-code`、`goose`、`cline`、`amp`、`auggie`/`augment`、`copilot`）。
   - 遍历 `/proc/<pid>`，排除追踪器自身与父进程（`sudo`），联合比对三类特征：
     1. `/proc/<pid>/comm`（前缀/精确匹配，兼容带平台后缀的二进制名）；
     2. `/proc/<pid>/exe` 软链接真实路径各目录段（解决 `claude -> ~/.local/share/claude/versions/2.1.331`、`cursor -> ~/.cursor/bin/agent` 等可执行文件名非 Agent 本名的场景）；
     3. `/proc/<pid>/cmdline` 的 `argv[0]` 及解释器（`node`/`python*`/`bun`/`deno` 等）首个脚本参数的路径段（解决 `node .../@deepseek-ai/dsh/lib/bin.js`、`node .../@google/gemini-cli/bin/gemini.js` 等脚本型 Agent）。
   - 命中根进程后，通过 `/proc/<pid>/status` 中的 `PPid` 执行 BFS 将现有进程树写入 `tracked_pids`，后台以 100ms 周期持续发现新启动的 Agent 实例。
2. **包装启动模式（`-- <cmd> [args...]`）与 cgroup v2 零竞态隔离**：
   - 优先通过 `internal/cgroup` 在 `/sys/fs/cgroup` 下创建临时 cgroup v2 目录并读取其 inode 号作为 `target_cgroup_id`，写入内核 `config_map` 开启 `filter_by_cgroup = 1`（无需挂载 `sched_process_fork/exit`）。
   - 通过 `syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}` 走内核 `CLONE_INTO_CGROUP` 路径，在进程诞生瞬间即进入目标 cgroup，实现零竞态 100% 覆盖全部后代子进程；若内核不支持则回退为写入 `cgroup.procs` 或 PID 模式。
   - 若进程以 `euid == 0` 运行且存在有效 `SUDO_UID`/`SUDO_GID`，自动通过 `Credential` 降权回普通用户，并在退出时清理临时 cgroup 目录。
   - 亦支持 `--cgroup <path>` 直接按已有 cgroup v2 路径（如 systemd scope / 容器 cgroup）追踪。

### 4.2 路径解析、初始快照与作用域过滤（`internal/resolver/path.go`）

- **时钟校准**：启动时调用 `unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)` 与 `time.Now()` 计算系统启动墙上时间原点 `bootTime = now - mono`，每个事件的墙上时间为 `bootTime.Add(time.Duration(raw.TimestampNs))`。
- **相对路径还原**：
  - 绝对路径直接 `filepath.Clean`。
  - `dirfd == AT_FDCWD (-100)` 时读取 `/proc/<pid>/cwd` 软链接并与相对路径拼接；`dirfd >= 0` 时读取 `/proc/<pid>/fd/<dirfd>` 拼接。
- **作用域与忽略规则**：`--root` 先经 `filepath.Abs` 与 `filepath.EvalSymlinks` 归一化，避免符号链接路径失配；`rename` 事件只要 `path` 或 `new_path` 任一位于作用域内即保留。`--ignore` 对路径 basename、相对路径及各级路径段分别执行 `filepath.Match`。
- **事件语义修正**：
  - 启动时对 `--root` 执行一次 `filepath.WalkDir` 建立 `knownFiles` / `knownDirs` 快照。
  - 收到 `file_create`（来自 `openat(O_CREAT)`）时：若路径已在 `knownFiles` 中，修正为 `file_modify`；若在 `knownDirs` 中则丢弃；否则保留为 `file_create` 并更新 `knownFiles`。
  - 删除、创建目录及重命名同步更新内存集合，确保连续操作的语义一致。

### 4.3 文件修改行数统计（`internal/diffstat/diffstat.go`）

- 启用 `--diff-stat`（默认 `true`）时，启动前对 `--root` 下不超过 2MB 且非二进制（前 512B 无 `\x00`）的文件建立行切片基线快照，复用 `Resolver.IsIgnored` 过滤规则。
- 追踪结束时结合事件中涉及的文件路径与磁盘终态计算每个文件的 `added` / `modified` / `deleted` 行数：
  - 剥离公共前后缀后，对规模不超过 `4,000,000` 单元格的差异区采用滚动数组 LCS 精确计算；
  - 超大差异区自动降级为 O(N+M) 行多重集合差集统计；
  - 仅以 `O_RDWR` 打开但未改变任何内容的文件以及新建后又删除的临时文件自动过滤不计入最终统计。

### 4.4 时间序聚合与报告模型（`internal/aggregator/state.go` & `internal/model/event.go`）

- 所有过滤后的事件封装为 `model.TraceEvent`（仅含 `timestamp`、`type`、`path`、`new_path`，不暴露内部 `pid`）。
- 退出生成报告时执行 `sort.SliceStable` 按 `Timestamp` 严格升序排列，并附加 `file_stats` 与 `metadata.total_lines_added` / `total_lines_deleted` / `cgroup_v2`。
- JSON 输出受 `--save-json` 显式控制（默认关闭），通过 `json.MarshalIndent` 写入指定 `-o` 路径或自动生成的 `agent-fstrace-<YYYYMMDD-HHMMSS>.json`。

---

## 5. 已知边界、竞态窗口与局限性

1. **短命进程路径解析 TOCTOU 窗口**：
   RingBuffer 为异步消费。若进程以相对路径发起 syscall 后在数毫秒内迅速退出，用户态消费事件时 `/proc/<pid>/cwd` 或 `/proc/<pid>/fd/<dirfd>` 可能已销毁，此时会退回保留内核捕获的原始相对路径。
2. **路径长度截断（`MAX_PATH_LEN = 256`）**：
   出于 RingBuffer 吞吐与 Per-CPU Map 内存占用权衡，当前单条路径上限设为 256 字节（小于 Linux `PATH_MAX = 4096`），超深嵌套目录路径会被 `bpf_probe_read_user_str` 截断。
3. **降级模式下的子进程漏检窗口**：
   当目标内核拒绝挂载 `sched/sched_process_fork` 而降级至 100ms 用户态轮询时，存活时间小于 100ms 且不在 `--root` 全局模式下的孙子进程可能无法在退出前被写入 `tracked_pids`。
4. **回退模式下的启动竞态**：
   包装模式在 cgroup v2 可用时通过 `CLONE_INTO_CGROUP` 已彻底消除启动竞态；仅当宿主环境不支持 cgroup v2 而回退至 `cmd.Start()` + `tr.AddPID` 时存在微秒级时间窗。
5. **写打开未写入的保守判定**：
   事件流层面 `openat(O_WRONLY | O_RDWR)` 仅表明以可写模式打开文件句柄（在 `--diff-stat` 统计层面会自动剔除内容无变化的文件），内核态暂未进一步追踪 `write`/`pwrite64`/`mmap` 脏页回写字节数。
6. **未覆盖的边缘路径**：
   当前未拦截硬链接（`link`/`linkat`）、符号链接（`symlink`/`symlinkat`）、属性变更（`chmod`/`chown`/`truncate`）以及绕过传统 syscall 入口的 `io_uring` 异步文件操作。

---

## 6. 后续演进方向

- **迁移至 BTF + VFS `fexit` / `bpf_d_path`**：在开启 `CONFIG_DEBUG_INFO_BTF` 的内核上，直接于 VFS 层（`vfs_create`/`vfs_unlink`/`vfs_rename` 等）通过 `dentry` 链或 `bpf_d_path` 在内核态还原完整路径，彻底消除 `/proc` TOCTOU 竞态并覆盖 `io_uring`。
- **扩展 Agent 行为全景审计（`execve` / `connect`）**：挂载 `sys_enter_execve` 与 `sys_enter_connect` Tracepoints，同步记录 Agent 执行的外部命令参数与网络外联目标。
- **基于 BPF LSM 的主动安全护栏**：挂载 `lsm/path_unlink` 与 `lsm/path_rmdir`，对超出 `--root` 作用域或命中保护清单（如 `.git`）的删除操作直接返回 `-EPERM` 拦截。
