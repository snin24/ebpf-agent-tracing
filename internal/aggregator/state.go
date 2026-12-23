package aggregator

import (
	"sort"
	"sync"
	"time"

	"agent-fstrace/internal/model"
)

// Aggregator 收集并按时间戳排序保存所有变更事件。
type Aggregator struct {
	mu     sync.Mutex
	events []model.TraceEvent
}

func New() *Aggregator {
	return &Aggregator{
		events: make([]model.TraceEvent, 0),
	}
}

// Record 记录单条变更事件。
func (a *Aggregator) Record(ev model.TraceEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, ev)
}

// BuildReport 生成按时间戳升序排列的完整报告。
func (a *Aggregator) BuildReport(agent, rootDir string, cgroupV2 bool, startTime, endTime time.Time) model.Report {
	a.mu.Lock()
	defer a.mu.Unlock()

	eventsCopy := make([]model.TraceEvent, len(a.events))
	copy(eventsCopy, a.events)

	sort.SliceStable(eventsCopy, func(i, j int) bool {
		return eventsCopy[i].Timestamp.Before(eventsCopy[j].Timestamp)
	})

	return model.Report{
		Metadata: model.ReportMetadata{
			Tool:        "agent-fstrace",
			Agent:       agent,
			CgroupV2:    cgroupV2,
			StartTime:   startTime,
			EndTime:     endTime,
			DurationMs:  endTime.Sub(startTime).Milliseconds(),
			RootDir:     rootDir,
			TotalEvents: len(eventsCopy),
		},
		Events: eventsCopy,
	}
}
