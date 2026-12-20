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
	Type      EventType `json:"type"`
	Path      string    `json:"path"`
	NewPath   string    `json:"new_path,omitempty"`
}

// ReportMetadata 记录本次追踪会话的元信息。
type ReportMetadata struct {
	Tool        string    `json:"tool"`
	Agent       string    `json:"agent,omitempty"`
	StartTime   time.Time `json:"start_time"`
	EndTime     time.Time `json:"end_time"`
	DurationMs  int64     `json:"duration_ms"`
	RootDir     string    `json:"root_dir,omitempty"`
	TotalEvents int       `json:"total_events"`
}

// Report 是最终导出的完整 JSON 报告结构（事件统一按时间戳升序排列）。
type Report struct {
	Metadata ReportMetadata `json:"metadata"`
	Events   []TraceEvent   `json:"events"`
}
