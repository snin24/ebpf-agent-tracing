package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agent-fstrace/internal/aggregator"
	"agent-fstrace/internal/cgroup"
	"agent-fstrace/internal/diffstat"
	"agent-fstrace/internal/model"
	"agent-fstrace/internal/reporter"
	"agent-fstrace/internal/resolver"
	"agent-fstrace/internal/tracer"
)

func main() {
	var (
		agentName  string
		cgroupPath string
		rootDir    string
		ignoreFlag string
		saveJSON   bool
		outputPath string
		diffStat   bool
		quiet      bool
		live       bool
	)

	flag.StringVar(&agentName, "agent", "", "要追踪的 Agent 名称（支持逗号分隔多个，例如 claude,codex,agy）")
	flag.StringVar(&cgroupPath, "cgroup", "", "指定已有 cgroup v2 路径进行内核级隔离追踪（例如 /sys/fs/cgroup/my-agent.scope）")
	flag.StringVar(&rootDir, "root", "", "限定追踪的工作区目录路径（未指定 --agent/--cgroup 且未通过 -- 启动命令时默认为当前目录）")
	flag.StringVar(&ignoreFlag, "ignore", ".git,__pycache__,node_modules,*.swp", "逗号分隔的忽略路径/文件名模式")
	flag.BoolVar(&saveJSON, "save-json", false, "本次运行是否将报告保存为 JSON 文件（默认不保存）")
	flag.StringVar(&outputPath, "output", "", "JSON 报告保存路径（配合 --save-json 使用；默认自动按时间命名）")
	flag.StringVar(&outputPath, "o", "", "JSON 报告保存路径（--output 的简写）")
	flag.BoolVar(&diffStat, "diff-stat", true, "退出时统计每个受影响文件的修改行数（+新增 / -删除行）")
	flag.BoolVar(&quiet, "quiet", false, "静默模式：不打印实时变更记录，仅在退出时输出汇总")
	flag.BoolVar(&live, "live", false, "包装启动模式下也实时打印变更记录（默认在 Agent 退出后统一展示）")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "用法:\n")
		fmt.Fprintf(os.Stderr, "  1) 按 Agent 名称追踪:\n")
		fmt.Fprintf(os.Stderr, "     sudo %s --agent <名称> [--root <目录>] [--save-json] [-o <路径>]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  2) 直接启动并基于 cgroup v2 零竞态追踪 Agent:\n")
		fmt.Fprintf(os.Stderr, "     sudo %s [--root <目录>] [--save-json] [-o <路径>] -- <agent命令> [参数...]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  3) 按已有 cgroup v2 路径追踪:\n")
		fmt.Fprintf(os.Stderr, "     sudo %s --cgroup <cgroup路径> [--root <目录>] [--save-json]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "参数说明:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	wrappedArgs := flag.Args()
	wrapMode := len(wrappedArgs) > 0

	modeCount := 0
	if agentName != "" {
		modeCount++
	}
	if wrapMode {
		modeCount++
	}
	if cgroupPath != "" {
		modeCount++
	}
	if modeCount > 1 {
		log.Fatalf("--agent、--cgroup 与 -- <命令> 不能同时使用，请择一使用")
	}

	if rootDir == "" && modeCount == 0 {
		rootDir = "."
	}

	var ignorePatterns []string
	if strings.TrimSpace(ignoreFlag) != "" {
		ignorePatterns = strings.Split(ignoreFlag, ",")
	}

	res, err := resolver.New(rootDir, ignorePatterns)
	if err != nil {
		log.Fatalf("初始化路径解析器失败: %v", err)
	}

	// 启动前建立工作区文本行基线快照，用于退出时计算文件修改行数
	var snap *diffstat.Snapshot
	if diffStat {
		snap = diffstat.Capture(res.RootDir(), res.IsIgnored)
	}

	bootTime, err := resolver.BootTime()
	if err != nil {
		log.Fatalf("计算系统时钟基准失败: %v", err)
	}

	// 准备 cgroup v2 过滤（包装模式自动创建临时 cgroup v2，--cgroup 使用已有路径）
	var (
		transientScope *cgroup.Scope
		targetCgroupID uint64
	)
	if cgroupPath != "" {
		id, err := cgroup.IDFromPath(cgroupPath)
		if err != nil {
			log.Fatalf("解析 cgroup v2 路径失败: %v", err)
		}
		targetCgroupID = id
	} else if wrapMode {
		if scope, err := cgroup.CreateTransient("agent-fstrace"); err == nil {
			transientScope = scope
			targetCgroupID = scope.ID
			defer func() { _ = transientScope.Close() }()
		}
	}

	useCgroupV2 := targetCgroupID > 0
	tr, err := tracer.Start(tracer.Config{
		EnablePIDFilter: !useCgroupV2 && (agentName != "" || wrapMode),
		TargetCgroupID:  targetCgroupID,
	})
	if err != nil {
		log.Fatalf("启动 eBPF 追踪器失败（请确认使用 root 或具备 CAP_BPF/CAP_PERFMON 权限）: %v", err)
	}
	defer tr.Close()

	agg := aggregator.New()
	startTime := time.Now()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var sigStop context.CancelFunc
	if !wrapMode {
		ctx, sigStop = signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer sigStop()
	}

	if agentName != "" {
		found := tr.WatchAgentByName(ctx, agentName)
		fmt.Fprintf(os.Stderr, "agent-fstrace 已启动（按 Ctrl+C 停止并生成变更汇总）\n")
		fmt.Fprintf(os.Stderr, "  追踪目标: %s", agentName)
		if found {
			fmt.Fprintf(os.Stderr, "（已匹配到运行中的 Agent）\n")
		} else {
			fmt.Fprintf(os.Stderr, "（等待该 Agent 启动...）\n")
		}
	} else if cgroupPath != "" {
		fmt.Fprintf(os.Stderr, "agent-fstrace 已启动（按 Ctrl+C 停止并生成变更汇总）\n")
		fmt.Fprintf(os.Stderr, "  隔离模式: cgroup v2 (%s)\n", cgroupPath)
	} else if wrapMode {
		fmt.Fprintf(os.Stderr, "agent-fstrace 正在启动并追踪: %s\n", strings.Join(wrappedArgs, " "))
		if useCgroupV2 {
			fmt.Fprintf(os.Stderr, "  隔离模式: cgroup v2\n")
		}
	} else {
		fmt.Fprintf(os.Stderr, "agent-fstrace 已启动（按 Ctrl+C 停止并生成变更汇总）\n")
	}

	if res.RootDir() != "" {
		fmt.Fprintf(os.Stderr, "  监控目录: %s\n", res.RootDir())
	}
	if saveJSON {
		if outputPath == "" {
			outputPath = fmt.Sprintf("agent-fstrace-%s.json", startTime.Format("20060102-150405"))
		}
		fmt.Fprintf(os.Stderr, "  JSON报告: %s\n", outputPath)
	}
	fmt.Fprintln(os.Stderr)

	printRealtime := !quiet && (!wrapMode || live)

	runDone := make(chan error, 1)
	go func() {
		runDone <- tr.Run(ctx, func(raw tracer.RawEvent) {
			path := res.ResolvePath(raw.PID, raw.DirFD, raw.Path)
			newPath := ""
			if raw.Type == model.EventRename {
				newPath = res.ResolvePath(raw.PID, raw.NewDirFD, raw.NewPath)
			}

			if raw.Type == model.EventRename {
				if !res.InScope(path) && !res.InScope(newPath) {
					return
				}
			} else {
				if !res.InScope(path) {
					return
				}
			}

			refinedType, _ := res.RefineEventType(raw.Type, path, newPath)
			if refinedType == "" {
				return
			}

			evAgent := raw.Agent
			if evAgent == "" && wrapMode {
				evAgent = wrappedArgs[0]
			}

			ev := model.TraceEvent{
				Timestamp: bootTime.Add(time.Duration(raw.TimestampNs)),
				Agent:     evAgent,
				Type:      refinedType,
				Path:      path,
				NewPath:   newPath,
			}

			agg.Record(ev)

			if printRealtime {
				reporter.PrintEvent(os.Stdout, ev)
			}
		})
	}()

	exitCode := 0
	if wrapMode {
		exitCode = runWrappedAgent(tr, transientScope, wrappedArgs)
		time.Sleep(150 * time.Millisecond)
		cancel()
	}

	if err := <-runDone; err != nil {
		log.Printf("追踪循环异常退出: %v", err)
	}

	endTime := time.Now()
	targetLabel := agentName
	if targetLabel == "" && wrapMode {
		targetLabel = wrappedArgs[0]
	}
	report := agg.BuildReport(targetLabel, res.RootDir(), useCgroupV2, startTime, endTime)

	if snap != nil {
		stats, totAdd, totDel := snap.Compute(report.Events)
		report.FileStats = stats
		report.Metadata.TotalLinesAdded = totAdd
		report.Metadata.TotalLinesDeleted = totDel
	}

	reporter.PrintSummary(os.Stdout, report)

	if saveJSON {
		if err := reporter.WriteJSON(outputPath, report); err != nil {
			log.Fatalf("导出 JSON 报告失败: %v", err)
		}
		fmt.Fprintf(os.Stderr, "JSON 报告已保存至: %s\n", outputPath)
	}

	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

// runWrappedAgent 启动目标 Agent 命令，优先通过 CLONE_INTO_CGROUP 零竞态置入临时 cgroup v2，
// 并自动在 sudo 场景下降权回普通用户。
func runWrappedAgent(tr *tracer.Tracer, scope *cgroup.Scope, args []string) int {
	startCmd := func(useCgroupFD bool) (*exec.Cmd, error) {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr

		attr := &syscall.SysProcAttr{}
		hasAttr := false
		if cred := sudoUserCredential(); cred != nil {
			attr.Credential = cred
			hasAttr = true
		}
		if useCgroupFD && scope != nil && scope.FD() >= 0 {
			attr.UseCgroupFD = true
			attr.CgroupFD = scope.FD()
			hasAttr = true
		}
		if hasAttr {
			cmd.SysProcAttr = attr
		}
		return cmd, cmd.Start()
	}

	var (
		cmd *exec.Cmd
		err error
	)
	if scope != nil {
		cmd, err = startCmd(true)
		if err != nil {
			// 若内核不支持 CLONE_INTO_CGROUP，回退为普通启动 + 写入 cgroup.procs
			cmd, err = startCmd(false)
			if err == nil {
				_ = scope.AddPID(cmd.Process.Pid)
			}
		}
	} else {
		cmd, err = startCmd(false)
	}

	if err != nil {
		log.Fatalf("启动 Agent 命令失败: %v", err)
	}

	if scope == nil {
		if err := tr.AddPID(uint32(cmd.Process.Pid)); err != nil {
			log.Printf("注册 Agent 追踪失败: %v", err)
		}
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)

	if err := cmd.Wait(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		log.Printf("等待 Agent 退出失败: %v", err)
		return 1
	}
	return 0
}

func sudoUserCredential() *syscall.Credential {
	if os.Geteuid() != 0 {
		return nil
	}
	uidStr := os.Getenv("SUDO_UID")
	gidStr := os.Getenv("SUDO_GID")
	if uidStr == "" || gidStr == "" {
		return nil
	}
	uid, err1 := strconv.ParseUint(uidStr, 10, 32)
	gid, err2 := strconv.ParseUint(gidStr, 10, 32)
	if err1 != nil || err2 != nil || uid == 0 {
		return nil
	}
	return &syscall.Credential{
		Uid: uint32(uid),
		Gid: uint32(gid),
	}
}
