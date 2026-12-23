# ebpf-agent-tracing (`agent-fstrace`)

> **东南大学《Linux 内核技术》课程项目**

一个基于 **eBPF (Syscall Tracepoints)** 与 **Go (`cilium/ebpf`)** 开发的轻量级文件系统追踪工具，专门用于无侵入地追踪 AI Agent（如 `claude`、`codex`、`agy`、`dsh` 等）对工作区文件和目录所作的全部修改，并按时间戳顺序清晰展示与按需导出 JSON 报告。

---

## 核心特性

- **免手动查 PID，按名称直接追踪**：只需传入 `--agent <名称>`，工具会自动发现正在运行或稍后启动的目标 Agent（兼容原生二进制及 `node`/`python`/`bun` 等运行时启动的 CLI Agent），完整捕获其触发的所有文件变更。
- **支持直接启动包装模式**：通过 `-- <agent命令> [参数...]` 直接拉起并追踪目标 Agent；在 `sudo` 环境下会自动根据 `SUDO_UID`/`SUDO_GID` 将 Agent 降权回原普通用户执行，避免产生 `root` 属主文件。
- **极简清晰，按时间戳统一排序**：隐藏 PID 等底层实现细节，终端实时输出、退出汇总与 JSON 报告均按时间戳升序排列，聚焦**时间、操作类型、文件/目录路径**。
- **覆盖完整文件生命周期**：
  - 文件新增（`file_create`）、修改（`file_modify`）、删除（`file_delete`）
  - 目录新增（`dir_create`）、删除（`dir_delete`）
  - 重命名 / 移动（`rename`，覆盖编辑器与 Agent 常见的“先写临时文件再覆盖”的原子写入模式）
  - 结合启动时工作区初始快照，准确区分 `openat(O_CREAT)` 究竟是新建文件还是修改已有文件。
- **不依赖内核 BTF**：内核层采用稳定的 Syscall Tracepoints（`sys_enter_*` + `sys_exit_*` 配对并校验 `ret >= 0`，仅记录成功操作）与 `BPF_MAP_TYPE_RINGBUF`，无需 `/sys/kernel/btf/vmlinux`，兼容大多数 Linux >= 5.8 内核。
- **cgroup v2 零竞态追踪**：包装启动模式（`-- <cmd>`）自动创建临时 cgroup v2 并通过 `CLONE_INTO_CGROUP` 启动目标进程，内核通过 `bpf_get_current_cgroup_id()` 实现 O(1) 隔离追踪，100% 覆盖全部后代子进程；亦支持 `--cgroup <路径>` 直接追踪已有 cgroup v2。
- **文件修改行数统计**：启动时建立工作区轻量基线快照，退出时自动计算并展示每个受影响文件的 `+新增 / -删除` 行数（可通过 `--diff-stat=false` 关闭），并同步写入 JSON 报告的 `file_stats`。
- **按需保存 JSON 报告**：默认不落盘；需要留档审计时指定 `--save-json` 即可导出（支持 `-o` 自定义路径或自动按时间戳命名）。
- **作用域与噪音过滤**：支持 `--root` 限定工作目录，默认忽略 `.git`、`__pycache__`、`node_modules`、`*.swp` 等高频噪音路径。

---

## 工作原理

```text
+-------------------------------------------------------------------+
|                        User Space (Go)                            |
|  Agent 自动发现 / 包装启动  <-- RingBuffer -->  时钟校准 & 路径补全   |
|  (dirfd/cwd 还原 -> --root/--ignore 过滤 -> 时间排序输出 & JSON)    |
+---------------------------------^---------------------------------+
                                  | BPF_MAP_TYPE_RINGBUF (8MB)
+---------------------------------|---------------------------------+
|                      Kernel Space (eBPF C)                        |
|  1. Syscall Tracepoints (sys_enter_* / sys_exit_*):               |
|     openat / openat2 / mkdir / mkdirat / unlink / unlinkat /      |
|     rmdir / rename / renameat / renameat2                         |
|     -> 仅在 ret >= 0 时通过 RingBuffer 上报                        |
|  2. 可选内核加速: sched_process_fork / sched_process_exit          |
|     (若当前内核受限则自动静默降级为用户态高频同步)                     |
+-------------------------------------------------------------------+
```

---

## 环境要求

- **操作系统**：Linux，内核版本 `>= 5.8`（支持 `BPF_MAP_TYPE_RINGBUF` 与 tracefs）
- **权限**：`root` 或具备 `CAP_BPF` + `CAP_PERFMON` 权限
- **构建依赖**：
  - Go `>= 1.22`
  - `clang` & `llvm-strip`
  - `libbpf-dev`（提供 `/usr/include/bpf/bpf_helpers.h` 等内核头文件）

在 Ubuntu / Debian 上安装基础构建依赖：

```bash
sudo apt update
sudo apt install -y clang llvm libbpf-dev make
```

---

## 构建

```bash
git clone git@github.com:snin24/ebpf-agent-tracing.git
cd ebpf-agent-tracing

# 拉取 Go 依赖
go mod tidy

# 通过 bpf2go 编译 eBPF 字节码、生成 Go 绑定并构建单二进制可执行文件
make all
```

构建完成后会生成 `./bin/agent-fstrace`。常用 Makefile 目标：

- `make all`：执行 `go generate` 生成 BPF 绑定并构建二进制
- `make bpf`：单独用 `clang` 验证编译 `bpf/fstrace.c`
- `make build`：仅重新编译 Go 二进制
- `make clean`：清理构建产物与生成文件

---

## 使用方法

### 1. 按 Agent 名称追踪（推荐）

支持追踪**已在运行**或**稍后启动**的 Agent（支持逗号分隔同时追踪多个），按 `Ctrl+C` 停止并输出完整变更记录与修改行数统计：

```bash
# 追踪 claude 对指定工作区的修改（默认不保存 JSON）
sudo ./bin/agent-fstrace --agent claude --root /path/to/workspace

# 同时追踪多个 Agent，并在退出时自动保存 JSON 报告
sudo ./bin/agent-fstrace --agent codex,claude --root /path/to/workspace --save-json

# 追踪 agy，并指定 JSON 保存路径
sudo ./bin/agent-fstrace --agent agy --root /path/to/workspace --save-json -o report.json
```

#### 内置支持的主流 Agent 列表

工具内置了常见 AI Coding Agent 的进程名、别名及运行时路径特征（兼容原生二进制、版本号命名二进制、以及 `node`/`python`/`bun` 等脚本启动方式）；未在表中的自定义 Agent 也可直接传入进程名进行通用匹配：

| Agent | `--agent` 可用名称 / 别名 | 常见 Linux 进程 / 路径特征 |
| :--- | :--- | :--- |
| **Claude Code** | `claude`, `claude-code` | `~/.local/share/claude/versions/<ver>` 或 `node .../claude` |
| **OpenAI Codex CLI** | `codex`, `openai-codex` | `~/.codex/.../bin/codex` (`musl` 静态二进制) 或 `node .../@openai/codex` |
| **Antigravity CLI** | `agy`, `antigravity` | `agy` / `antigravity` |
| **DeepSeek CLI** | `dsh`, `deepseek` | `node .../@deepseek-ai/dsh/lib/bin.js` |
| **Kimi Code CLI** | `kimi`, `kimi-code` | `~/.kimi-code/bin/kimi` |
| **Gemini CLI** | `gemini`, `gemini-cli` | `node .../@google/gemini-cli/bin/gemini.js` |
| **Aider** | `aider` | `python3 .../aider` |
| **OpenCode** | `opencode`, `open-code` | `opencode` 或 `node .../@opencode/cli` |
| **Cursor Agent** | `cursor`, `cursor-agent` | `~/.cursor/bin/agent` / `cursor-agent` |
| **Qwen Code** | `qwen`, `qwen-code` | `node .../@qwen-code/qwen-code/...` |
| **Goose** | `goose`, `block-goose` | `goose` / `block-goose-cli` |
| **Cline / Amp / Augment / Copilot** | `cline`, `amp`, `auggie`/`augment`, `copilot` | 原生二进制或对应 npm/Node 包路径 |

### 2. 直接启动并追踪 Agent（包装模式）

无需另开终端，直接用 `--` 接 Agent 命令启动，Agent 退出后自动结束追踪并展示变更记录：

```bash
sudo ./bin/agent-fstrace --root /path/to/workspace --save-json -- claude
```

### 3. 仅按目录监控

不指定 `--agent` 时，默认追踪指定 `--root` 目录（默认为当前目录 `.`）下的全部文件与目录变更：

```bash
sudo ./bin/agent-fstrace --root /path/to/workspace
```

---

## CLI 参数说明

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--agent <name>` | `""` | 要追踪的 Agent 名称（如 `claude`、`codex`、`agy`、`dsh`） |
| `--cgroup <path>` | `""` | 指定已有 cgroup v2 路径进行内核级隔离追踪 |
| `--root <dir>` | `""` (未指定 `--agent`/`--cgroup` 时为 `.`) | 限定追踪的工作区目录路径 |
| `--diff-stat` | `true` | 退出时统计每个受影响文件的修改行数（`+新增 / -删除行`） |
| `--save-json` | `false` | 本次运行是否将报告保存为 JSON 文件（默认不保存） |
| `-o`, `--output <path>` | 自动按时间命名 | JSON 报告保存路径（配合 `--save-json` 使用） |
| `--ignore <patterns>` | `.git,__pycache__,node_modules,*.swp` | 逗号分隔的忽略路径/文件名模式 |
| `--quiet` | `false` | 静默模式：不打印实时变更记录，仅在退出时输出汇总 |
| `--live` | `false` | 包装启动模式下也实时打印变更记录（默认在 Agent 退出后统一展示） |

---

## JSON 报告格式示例

当开启 `--save-json` 时，导出的报告包含会话元信息 `metadata`、**按时间戳升序排列**的 `events` 数组（每条事件精确标注作出修改的 `agent`），以及 `file_stats`（每个文件的修改行数与涉及的 Agent）：

```json
{
  "metadata": {
    "tool": "agent-fstrace",
    "agent": "codex,claude",
    "start_time": "2026-12-23T16:10:00.123456+08:00",
    "end_time": "2026-12-23T16:11:10.654321+08:00",
    "duration_ms": 70531,
    "root_dir": "/home/snin/my-project",
    "total_events": 3,
    "total_lines_added": 12,
    "total_lines_deleted": 3
  },
  "events": [
    {
      "timestamp": "2026-12-23T16:10:10.000123+08:00",
      "agent": "codex",
      "type": "dir_create",
      "path": "/home/snin/my-project/sub"
    },
    {
      "timestamp": "2026-12-23T16:10:12.100456+08:00",
      "agent": "codex",
      "type": "file_create",
      "path": "/home/snin/my-project/sub/new.txt"
    },
    {
      "timestamp": "2026-12-23T16:10:45.800789+08:00",
      "agent": "claude",
      "type": "file_modify",
      "path": "/home/snin/my-project/README.md"
    }
  ],
  "file_stats": [
    {
      "path": "/home/snin/my-project/sub/new.txt",
      "status": "added",
      "agents": ["codex"],
      "lines_added": 8,
      "lines_deleted": 0
    },
    {
      "path": "/home/snin/my-project/README.md",
      "status": "modified",
      "agents": ["claude"],
      "lines_added": 4,
      "lines_deleted": 3
    }
  ]
}
```

---

## 项目结构

```text
.
├── Makefile
├── go.mod
├── go.sum
├── bpf/
│   ├── common.h                 # 内核与用户态共享的数据结构及常量
│   └── fstrace.c                # eBPF C 程序 (Syscall Tracepoints + RingBuffer)
├── cmd/
│   └── agent-fstrace/
│       └── main.go              # CLI 入口、参数解析、包装模式与主流程
└── internal/
    ├── aggregator/
    │   └── state.go             # 事件收集与时间戳排序
    ├── model/
    │   └── event.go             # 标准化事件与 JSON 报告结构定义
    ├── reporter/
    │   ├── json.go              # JSON 报告导出
    │   └── terminal.go          # 终端实时与退出汇总展示
    ├── resolver/
    │   └── path.go              # 单调时钟校准、dirfd/cwd 路径还原、初始快照与过滤
    └── tracer/
        ├── gen.go               # bpf2go 代码生成指令
        └── tracer.go            # eBPF 加载、Tracepoint 挂载、Agent 发现与 RingBuffer 读取
```

---

## 注意事项

1. **权限要求**：加载 eBPF 程序与挂载 Tracepoints 需要 `sudo` 或为二进制赋予 `cap_bpf,cap_perfmon,cap_dac_read_search` 能力。
2. **相对路径还原**：当系统调用传入相对路径且触发进程在用户态消费 RingBuffer 前已经退出时，`/proc/<pid>/cwd` 可能已失效，此时会保留原始路径。
3. **内核兼容性**：若目标内核对 `sched/sched_process_fork` tracepoint 存在安全策略限制，程序会自动静默降级为用户态定时同步，不影响正常追踪。
