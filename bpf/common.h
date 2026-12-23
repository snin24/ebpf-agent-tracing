#ifndef __FSTRACE_COMMON_H__
#define __FSTRACE_COMMON_H__

#define MAX_PATH_LEN 256

#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif

#ifndef AT_REMOVEDIR
#define AT_REMOVEDIR 0x200
#endif

#ifndef O_WRONLY
#define O_WRONLY 00000001
#endif

#ifndef O_RDWR
#define O_RDWR 00000002
#endif

#ifndef O_CREAT
#define O_CREAT 00000100
#endif

#ifndef O_TRUNC
#define O_TRUNC 00001000
#endif

enum event_type {
	EVT_UNKNOWN     = 0,
	EVT_FILE_CREATE = 1,
	EVT_FILE_MODIFY = 2,
	EVT_FILE_DELETE = 3,
	EVT_DIR_CREATE  = 4,
	EVT_DIR_DELETE  = 5,
	EVT_RENAME      = 6,
};

struct filter_config {
	__u32 filter_by_pid;    /* 1 = 仅追踪 tracked_pids 集合 */
	__u32 filter_by_cgroup; /* 1 = 仅追踪 target_cgroup_id (cgroup v2，优先级高于 pid) */
	__u64 target_cgroup_id; /* 目标 cgroup v2 的 inode ID */
};

struct op_ctx {
	__u32 event_type;
	__s32 dirfd;
	__s32 new_dirfd;
	__u32 flags;
	__u32 agent_id;
	__u32 reserved;
	char  path[MAX_PATH_LEN];
	char  new_path[MAX_PATH_LEN];
};

/*
 * RingBuffer 上报给用户态的事件结构（8 字节对齐）。
 * 注意：pid 仅用于用户态解析 /proc/<pid>/cwd 或 fd 还原绝对路径，不向最终用户展示。
 */
struct fs_event {
	__u64 timestamp_ns;
	__u32 pid;
	__u32 event_type;
	__s32 dirfd;
	__s32 new_dirfd;
	__u32 flags;
	__s32 ret;
	__u32 agent_id;
	__u32 reserved;
	char  path[MAX_PATH_LEN];
	char  new_path[MAX_PATH_LEN];
};

#endif /* __FSTRACE_COMMON_H__ */
