//go:build ignore

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include "common.h"

char __license[] SEC("license") = "Dual MIT/GPL";

/* Tracepoint 稳定 ABI 结构定义（不依赖 BTF / vmlinux.h） */
struct tp_sys_enter {
	__u64 pad;
	__s32 syscall_nr;
	__u32 pad2;
	__u64 args[6];
};

struct tp_sys_exit {
	__u64 pad;
	__s32 syscall_nr;
	__u32 pad2;
	__s64 ret;
};

struct tp_sched_process_fork {
	__u64 pad;
	char  parent_comm[16];
	__s32 parent_pid;
	char  child_comm[16];
	__s32 child_pid;
};

/* ---- BPF Maps ---- */

/* 全局过滤配置：index 0 存放 struct filter_config */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct filter_config);
} config_map SEC(".maps");

/* 被追踪的进程树 PID (tgid) 集合 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u8);
} tracked_pids SEC(".maps");

/* Per-CPU 临时缓冲区，避免 struct op_ctx 超过 eBPF 512 字节栈限制 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct op_ctx);
} scratch_ctx SEC(".maps");

/* 正在执行中的系统调用上下文，key = pid_tgid */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, struct op_ctx);
} inflight_ops SEC(".maps");

/* 事件上报 RingBuffer (8MB) */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 23);
} events SEC(".maps");

/* ---- 内部辅助函数 ---- */

/* 返回值：0 表示不追踪；>0 表示允许追踪（1..255 为对应 agent_id，0xFFFFFFFF 表示通用放行无特定 agent_id） */
static __always_inline __u32 match_trace_agent(__u32 tgid)
{
	__u32 key = 0;
	struct filter_config *cfg = bpf_map_lookup_elem(&config_map, &key);
	if (!cfg) {
		return 0xFFFFFFFF;
	}
	if (cfg->filter_by_cgroup != 0) {
		return (bpf_get_current_cgroup_id() == cfg->target_cgroup_id) ? 0xFFFFFFFF : 0;
	}
	if (cfg->filter_by_pid == 0) {
		return 0xFFFFFFFF;
	}
	__u8 *agent_id = bpf_map_lookup_elem(&tracked_pids, &tgid);
	if (!agent_id || *agent_id == 0) {
		return 0;
	}
	return (__u32)(*agent_id);
}

static __always_inline struct op_ctx *get_scratch_ctx(void)
{
	__u32 key = 0;
	struct op_ctx *ctx = bpf_map_lookup_elem(&scratch_ctx, &key);
	if (!ctx) {
		return 0;
	}
	ctx->event_type = EVT_UNKNOWN;
	ctx->dirfd = AT_FDCWD;
	ctx->new_dirfd = AT_FDCWD;
	ctx->flags = 0;
	ctx->agent_id = 0;
	ctx->reserved = 0;
	ctx->path[0] = '\0';
	ctx->new_path[0] = '\0';
	return ctx;
}

static __always_inline int record_single_path(__u32 event_type, __s32 dirfd,
					      const char *user_path, __u32 flags)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32;

	__u32 agent_id = match_trace_agent(tgid);
	if (agent_id == 0) {
		return 0;
	}

	struct op_ctx *op = get_scratch_ctx();
	if (!op) {
		return 0;
	}

	op->event_type = event_type;
	op->dirfd = dirfd;
	op->flags = flags;
	op->agent_id = (agent_id == 0xFFFFFFFF) ? 0 : agent_id;

	if (bpf_probe_read_user_str(op->path, sizeof(op->path), user_path) <= 0) {
		return 0;
	}

	bpf_map_update_elem(&inflight_ops, &pid_tgid, op, BPF_ANY);
	return 0;
}

static __always_inline int record_rename(__s32 old_dfd, const char *old_path,
					 __s32 new_dfd, const char *new_path, __u32 flags)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32;

	__u32 agent_id = match_trace_agent(tgid);
	if (agent_id == 0) {
		return 0;
	}

	struct op_ctx *op = get_scratch_ctx();
	if (!op) {
		return 0;
	}

	op->event_type = EVT_RENAME;
	op->dirfd = old_dfd;
	op->new_dirfd = new_dfd;
	op->flags = flags;
	op->agent_id = (agent_id == 0xFFFFFFFF) ? 0 : agent_id;

	if (bpf_probe_read_user_str(op->path, sizeof(op->path), old_path) <= 0) {
		return 0;
	}
	if (bpf_probe_read_user_str(op->new_path, sizeof(op->new_path), new_path) <= 0) {
		return 0;
	}

	bpf_map_update_elem(&inflight_ops, &pid_tgid, op, BPF_ANY);
	return 0;
}

static __always_inline int handle_sys_exit(__s64 ret)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct op_ctx *op = bpf_map_lookup_elem(&inflight_ops, &pid_tgid);
	if (!op) {
		return 0;
	}

	/* 仅记录执行成功的系统调用 */
	if (ret >= 0) {
		struct fs_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
		if (ev) {
			ev->timestamp_ns = bpf_ktime_get_ns();
			ev->pid = pid_tgid >> 32;
			ev->event_type = op->event_type;
			ev->dirfd = op->dirfd;
			ev->new_dirfd = op->new_dirfd;
			ev->flags = op->flags;
			ev->ret = (__s32)ret;
			ev->agent_id = op->agent_id;
			ev->reserved = 0;
			__builtin_memcpy(ev->path, op->path, sizeof(ev->path));
			__builtin_memcpy(ev->new_path, op->new_path, sizeof(ev->new_path));
			bpf_ringbuf_submit(ev, 0);
		}
	}

	bpf_map_delete_elem(&inflight_ops, &pid_tgid);
	return 0;
}

/* ---- 进程树追踪 Tracepoints ---- */

static __always_inline int handle_fork_exit(__s64 ret)
{
	if (ret <= 0) {
		return 0;
	}
	__u32 parent_tgid = bpf_get_current_pid_tgid() >> 32;
	__u8 *agent_id = bpf_map_lookup_elem(&tracked_pids, &parent_tgid);
	if (!agent_id || *agent_id == 0) {
		return 0;
	}
	__u32 child_pid = (__u32)ret;
	__u8 val = *agent_id;
	bpf_map_update_elem(&tracked_pids, &child_pid, &val, BPF_ANY);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_clone")
int tp_exit_clone(struct tp_sys_exit *ctx)
{
	return handle_fork_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_exit_clone3")
int tp_exit_clone3(struct tp_sys_exit *ctx)
{
	return handle_fork_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_exit_fork")
int tp_exit_fork(struct tp_sys_exit *ctx)
{
	return handle_fork_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_exit_vfork")
int tp_exit_vfork(struct tp_sys_exit *ctx)
{
	return handle_fork_exit(ctx->ret);
}

SEC("tracepoint/sched/sched_process_fork")
int tp_sched_process_fork(struct tp_sched_process_fork *ctx)
{
	__u32 parent_tgid = bpf_get_current_pid_tgid() >> 32;
	__u8 *agent_id = bpf_map_lookup_elem(&tracked_pids, &parent_tgid);
	if (!agent_id || *agent_id == 0) {
		return 0;
	}

	__u32 child_pid = (__u32)ctx->child_pid;
	__u8 val = *agent_id;
	bpf_map_update_elem(&tracked_pids, &child_pid, &val, BPF_ANY);
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int tp_sched_process_exit(void *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32;
	__u32 tid = (__u32)pid_tgid;

	/* 仅在主线程退出时从追踪集合中移除，防止多线程进程误删 */
	if (tgid == tid) {
		bpf_map_delete_elem(&tracked_pids, &tgid);
	}
	bpf_map_delete_elem(&inflight_ops, &pid_tgid);
	return 0;
}

/* ---- 文件创建 / 修改 ---- */

SEC("tracepoint/syscalls/sys_enter_open")
int tp_enter_open(struct tp_sys_enter *ctx)
{
	__u32 flags = (__u32)ctx->args[1];
	if (!(flags & (O_CREAT | O_TRUNC | O_WRONLY | O_RDWR))) {
		return 0;
	}

	__u32 ev_type = (flags & O_CREAT) ? EVT_FILE_CREATE : EVT_FILE_MODIFY;
	return record_single_path(ev_type, AT_FDCWD,
				  (const char *)ctx->args[0], flags);
}

SEC("tracepoint/syscalls/sys_exit_open")
int tp_exit_open(struct tp_sys_exit *ctx)
{
	return handle_sys_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_enter_creat")
int tp_enter_creat(struct tp_sys_enter *ctx)
{
	return record_single_path(EVT_FILE_CREATE, AT_FDCWD,
				  (const char *)ctx->args[0],
				  O_CREAT | O_WRONLY | O_TRUNC);
}

SEC("tracepoint/syscalls/sys_exit_creat")
int tp_exit_creat(struct tp_sys_exit *ctx)
{
	return handle_sys_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_enter_openat")
int tp_enter_openat(struct tp_sys_enter *ctx)
{
	__u32 flags = (__u32)ctx->args[2];
	if (!(flags & (O_CREAT | O_TRUNC | O_WRONLY | O_RDWR))) {
		return 0;
	}

	__u32 ev_type = (flags & O_CREAT) ? EVT_FILE_CREATE : EVT_FILE_MODIFY;
	return record_single_path(ev_type, (__s32)ctx->args[0],
				  (const char *)ctx->args[1], flags);
}

SEC("tracepoint/syscalls/sys_exit_openat")
int tp_exit_openat(struct tp_sys_exit *ctx)
{
	return handle_sys_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_enter_openat2")
int tp_enter_openat2(struct tp_sys_enter *ctx)
{
	/* struct open_how 的首个字段为 __u64 flags */
	__u64 how_flags = 0;
	if (bpf_probe_read_user(&how_flags, sizeof(how_flags), (void *)ctx->args[2]) < 0) {
		return 0;
	}

	__u32 flags = (__u32)how_flags;
	if (!(flags & (O_CREAT | O_TRUNC | O_WRONLY | O_RDWR))) {
		return 0;
	}

	__u32 ev_type = (flags & O_CREAT) ? EVT_FILE_CREATE : EVT_FILE_MODIFY;
	return record_single_path(ev_type, (__s32)ctx->args[0],
				  (const char *)ctx->args[1], flags);
}

SEC("tracepoint/syscalls/sys_exit_openat2")
int tp_exit_openat2(struct tp_sys_exit *ctx)
{
	return handle_sys_exit(ctx->ret);
}

/* ---- 目录创建 ---- */

SEC("tracepoint/syscalls/sys_enter_mkdir")
int tp_enter_mkdir(struct tp_sys_enter *ctx)
{
	return record_single_path(EVT_DIR_CREATE, AT_FDCWD,
				  (const char *)ctx->args[0], 0);
}

SEC("tracepoint/syscalls/sys_exit_mkdir")
int tp_exit_mkdir(struct tp_sys_exit *ctx)
{
	return handle_sys_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_enter_mkdirat")
int tp_enter_mkdirat(struct tp_sys_enter *ctx)
{
	return record_single_path(EVT_DIR_CREATE, (__s32)ctx->args[0],
				  (const char *)ctx->args[1], 0);
}

SEC("tracepoint/syscalls/sys_exit_mkdirat")
int tp_exit_mkdirat(struct tp_sys_exit *ctx)
{
	return handle_sys_exit(ctx->ret);
}

/* ---- 文件 / 目录删除 ---- */

SEC("tracepoint/syscalls/sys_enter_unlink")
int tp_enter_unlink(struct tp_sys_enter *ctx)
{
	return record_single_path(EVT_FILE_DELETE, AT_FDCWD,
				  (const char *)ctx->args[0], 0);
}

SEC("tracepoint/syscalls/sys_exit_unlink")
int tp_exit_unlink(struct tp_sys_exit *ctx)
{
	return handle_sys_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_enter_rmdir")
int tp_enter_rmdir(struct tp_sys_enter *ctx)
{
	return record_single_path(EVT_DIR_DELETE, AT_FDCWD,
				  (const char *)ctx->args[0], 0);
}

SEC("tracepoint/syscalls/sys_exit_rmdir")
int tp_exit_rmdir(struct tp_sys_exit *ctx)
{
	return handle_sys_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int tp_enter_unlinkat(struct tp_sys_enter *ctx)
{
	__u32 flags = (__u32)ctx->args[2];
	__u32 ev_type = (flags & AT_REMOVEDIR) ? EVT_DIR_DELETE : EVT_FILE_DELETE;
	return record_single_path(ev_type, (__s32)ctx->args[0],
				  (const char *)ctx->args[1], flags);
}

SEC("tracepoint/syscalls/sys_exit_unlinkat")
int tp_exit_unlinkat(struct tp_sys_exit *ctx)
{
	return handle_sys_exit(ctx->ret);
}

/* ---- 重命名 / 移动 ---- */

SEC("tracepoint/syscalls/sys_enter_rename")
int tp_enter_rename(struct tp_sys_enter *ctx)
{
	return record_rename(AT_FDCWD, (const char *)ctx->args[0],
			     AT_FDCWD, (const char *)ctx->args[1], 0);
}

SEC("tracepoint/syscalls/sys_exit_rename")
int tp_exit_rename(struct tp_sys_exit *ctx)
{
	return handle_sys_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_enter_renameat")
int tp_enter_renameat(struct tp_sys_enter *ctx)
{
	return record_rename((__s32)ctx->args[0], (const char *)ctx->args[1],
			     (__s32)ctx->args[2], (const char *)ctx->args[3], 0);
}

SEC("tracepoint/syscalls/sys_exit_renameat")
int tp_exit_renameat(struct tp_sys_exit *ctx)
{
	return handle_sys_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_enter_renameat2")
int tp_enter_renameat2(struct tp_sys_enter *ctx)
{
	return record_rename((__s32)ctx->args[0], (const char *)ctx->args[1],
			     (__s32)ctx->args[2], (const char *)ctx->args[3],
			     (__u32)ctx->args[4]);
}

SEC("tracepoint/syscalls/sys_exit_renameat2")
int tp_exit_renameat2(struct tp_sys_exit *ctx)
{
	return handle_sys_exit(ctx->ret);
}
