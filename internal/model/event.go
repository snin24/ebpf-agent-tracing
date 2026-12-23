package model

import "time"

type EventType string

const (
	EventFileCreate EventType = "file_create"
	EventFileModify EventType = "file_modify"
	EventFileDelete EventType = "file_delete"
	EventDirCreate  EventType = "dir_create"
	EventDirDelete  EventType = "dir_delete"
	EventRename     EventType = "rename"
)

// TraceEvent 是向用户展示和导出到 JSON 的标准化事件结构（不含 PID 等进程细节）。
type TraceEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Agent     string    `json:"agent,omitempty"`
	Type      EventType `json:"type"`
	Path      string    `json:"path"`
	NewPath   string    `json:"new_path,omitempty"`
}

// FileLineStat 记录单个文件的最终修改行数统计。
type FileLineStat struct {
	Path         string   `json:"path"`
	Status       string   `json:"status"` // added | modified | deleted
	Agents       []string `json:"agents,omitempty"`
	LinesAdded   int      `json:"lines_added"`
	LinesDeleted int      `json:"lines_deleted"`
	Binary       bool     `json:"binary,omitempty"`
}

// ReportMetadata 记录本次追踪会话的元信息。
type ReportMetadata struct {
	Tool              string    `json:"tool"`
	Agent             string    `json:"agent,omitempty"`
	CgroupV2          bool      `json:"cgroup_v2,omitempty"`
	StartTime         time.Time `json:"start_time"`
	EndTime           time.Time `json:"end_time"`
	DurationMs        int64     `json:"duration_ms"`
	RootDir           string    `json:"root_dir,omitempty"`
	TotalEvents       int       `json:"total_events"`
	TotalLinesAdded   int       `json:"total_lines_added,omitempty"`
	TotalLinesDeleted int       `json:"total_lines_deleted,omitempty"`
}

// Report 是最终导出的完整 JSON 报告结构（事件统一按时间戳升序排列）。
type Report struct {
	Metadata  ReportMetadata `json:"metadata"`
	Events    []TraceEvent   `json:"events"`
	FileStats []FileLineStat `json:"file_stats,omitempty"`
}
