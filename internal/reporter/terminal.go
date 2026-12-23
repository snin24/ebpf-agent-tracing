package reporter

import (
	"fmt"
	"io"

	"agent-fstrace/internal/model"
)

const (
	colorReset  = "\033[0m"
	colorGreen  = "\033[32m"
	colorRed    = "\033[31m"
	colorYellow = "\033[33m"
	colorCyan   = "\033[36m"
	colorGray   = "\033[90m"
	colorBold   = "\033[1m"
)

const timeFormat = "2006-01-02 15:04:05.000"

// PrintEvent 在终端输出单条变更记录（不展示 PID，若有 Agent 归因则展示 Agent 名）。
func PrintEvent(w io.Writer, ev model.TraceEvent) {
	ts := ev.Timestamp.Format(timeFormat)
	tag, color := formatTag(ev.Type)
	agentPrefix := ""
	if ev.Agent != "" {
		agentPrefix = fmt.Sprintf("%s[%-7s]%s  ", colorCyan, ev.Agent, colorReset)
	}

	if ev.Type == model.EventRename {
		fmt.Fprintf(w, "%s%s%s  %s%s%-8s%s  %s -> %s\n",
			colorGray, ts, colorReset,
			agentPrefix,
			color, tag, colorReset,
			ev.Path, ev.NewPath,
		)
		return
	}

	fmt.Fprintf(w, "%s%s%s  %s%s%-8s%s  %s\n",
		colorGray, ts, colorReset,
		agentPrefix,
		color, tag, colorReset,
		ev.Path,
	)
}

// PrintSummary 在追踪结束时按时间戳顺序输出全部变更记录与文件修改行数统计。
func PrintSummary(w io.Writer, rep model.Report) {
	fmt.Fprintf(w, "\n%s================ Agent 变更记录 ================%s\n", colorBold, colorReset)
	if rep.Metadata.Agent != "" {
		fmt.Fprintf(w, "追踪目标: %s\n", rep.Metadata.Agent)
	}
	if rep.Metadata.CgroupV2 {
		fmt.Fprintf(w, "隔离模式: cgroup v2\n")
	}
	fmt.Fprintf(w, "时间范围: %s ~ %s (耗时 %dms, 共 %d 条记录)\n",
		rep.Metadata.StartTime.Format(timeFormat),
		rep.Metadata.EndTime.Format(timeFormat),
		rep.Metadata.DurationMs,
		rep.Metadata.TotalEvents,
	)
	if rep.Metadata.RootDir != "" {
		fmt.Fprintf(w, "工作目录: %s\n", rep.Metadata.RootDir)
	}

	if len(rep.Events) == 0 {
		fmt.Fprintf(w, "\n%s(未检测到文件或目录变更)%s\n", colorGray, colorReset)
	} else {
		fmt.Fprintln(w)
		for _, ev := range rep.Events {
			PrintEvent(w, ev)
		}
	}

	if len(rep.FileStats) > 0 {
		fmt.Fprintf(w, "\n%s文件修改行数统计 (共 %s+%d%s / %s-%d%s 行):%s\n",
			colorBold,
			colorGreen, rep.Metadata.TotalLinesAdded, colorReset+colorBold,
			colorRed, rep.Metadata.TotalLinesDeleted, colorReset+colorBold,
			colorReset,
		)
		for _, st := range rep.FileStats {
			tag, tagColor := formatStatStatus(st.Status)
			if st.Binary {
				fmt.Fprintf(w, "  %s%-6s%s  %s  %s(binary)%s\n",
					tagColor, tag, colorReset, st.Path, colorGray, colorReset)
				continue
			}
			fmt.Fprintf(w, "  %s%-6s%s  %-50s  %s+%d%s  %s-%d%s\n",
				tagColor, tag, colorReset,
				st.Path,
				colorGreen, st.LinesAdded, colorReset,
				colorRed, st.LinesDeleted, colorReset,
			)
		}
	}

	fmt.Fprintf(w, "%s================================================%s\n", colorBold, colorReset)
}

func formatStatStatus(status string) (string, string) {
	switch status {
	case "added":
		return "[+NEW]", colorGreen
	case "deleted":
		return "[-DEL]", colorRed
	default:
		return "[~MOD]", colorYellow
	}
}

func formatTag(t model.EventType) (string, string) {
	switch t {
	case model.EventFileCreate:
		return "[+FILE]", colorGreen
	case model.EventFileModify:
		return "[~FILE]", colorYellow
	case model.EventFileDelete:
		return "[-FILE]", colorRed
	case model.EventDirCreate:
		return "[+DIR ]", colorGreen
	case model.EventDirDelete:
		return "[-DIR ]", colorRed
	case model.EventRename:
		return "[MOVE ]", colorCyan
	default:
		return "[OTHER]", colorGray
	}
}
