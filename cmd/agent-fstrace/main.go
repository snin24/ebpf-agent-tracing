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
	"agent-fstrace/internal/model"
	"agent-fstrace/internal/reporter"
	"agent-fstrace/internal/resolver"
	"agent-fstrace/internal/tracer"
)

func main() {
	var (
		agentName  string
		rootDir    string
		ignoreFlag string
		saveJSON   bool
		outputPath string
		quiet      bool
		live       bool
	)

	flag.StringVar(&agentName, "agent", "", "要追踪的 Agent 名称（例如 claude、codex、agy、dsh）")
	flag.StringVar(&rootDir, "root", "", "限定追踪的工作区目录路径（未指定 --agent 且未通过 -- 启动命令时默认为当前目录）")
	flag.StringVar(&ignoreFlag, "ignore", ".git,__pycache__,node_modules,*.swp", "逗号分隔的忽略路径/文件名模式")
	flag.BoolVar(&saveJSON, "save-json", false, "本次运行是否将报告保存为 JSON 文件（默认不保存）")
	flag.StringVar(&outputPath, "output", "", "JSON 报告保存路径（配合 --save-json 使用；默认自动按时间命名）")
	flag.StringVar(&outputPath, "o", "", "JSON 报告保存路径（--output 的简写）")
	flag.BoolVar(&quiet, "quiet", false, "静默模式：不打印实时变更记录，仅在退出时输出汇总")
	flag.BoolVar(&live, "live", false, "包装启动模式下也实时打印变更记录（默认在 Agent 退出后统一展示）")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "用法:\n")
		fmt.Fprintf(os.Stderr, "  1) 按 Agent 名称追踪:\n")
		fmt.Fprintf(os.Stderr, "     sudo %s --agent <名称> [--root <目录>] [--save-json] [-o <路径>]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  2) 直接启动并追踪 Agent:\n")
		fmt.Fprintf(os.Stderr, "     sudo %s [--root <目录>] [--save-json] [-o <路径>] -- <agent命令> [参数...]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "参数说明:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	wrappedArgs := flag.Args()
	wrapMode := len(wrappedArgs) > 0

	if agentName != "" && wrapMode {
		log.Fatalf("--agent 与 -- <命令> 不能同时使用，请二选一")
	}

	if rootDir == "" && agentName == "" && !wrapMode {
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

	bootTime, err := resolver.BootTime()
	if err != nil {
		log.Fatalf("计算系统时钟基准失败: %v", err)
	}

	enableAgentFilter := agentName != "" || wrapMode
	tr, err := tracer.Start(tracer.Config{
		EnablePIDFilter: enableAgentFilter,
	})
	if err != nil {
		log.Fatalf("启动 eBPF 追踪器失败（请确认使用 root 或具备 CAP_BPF/CAP_PERFMON 权限）: %v", err)
	}
	defer tr.Close()

	agg := aggregator.New()
	startTime := time.Now()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 非包装模式下监听 Ctrl+C 停止；包装模式下交由子进程自然响应 Ctrl+C，子进程退出后自动结束追踪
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
	} else if wrapMode {
		fmt.Fprintf(os.Stderr, "agent-fstrace 正在启动并追踪: %s\n", strings.Join(wrappedArgs, " "))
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

	// 在后台消费 RingBuffer 事件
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

			ev := model.TraceEvent{
				Timestamp: bootTime.Add(time.Duration(raw.TimestampNs)),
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
		exitCode = runWrappedAgent(tr, wrappedArgs)
		// 短暂等待内核 RingBuffer 尾部事件被消费完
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
	report := agg.BuildReport(targetLabel, res.RootDir(), startTime, endTime)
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

// runWrappedAgent 启动目标 Agent 命令，自动在 sudo 场景下降权回普通用户，并注册到追踪器。
func runWrappedAgent(tr *tracer.Tracer, args []string) int {
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	// 如果通过 sudo 启动，将子进程降权回原本的普通用户，避免生成 root 属主文件
	if cred := sudoUserCredential(); cred != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: cred,
		}
	}

	if err := cmd.Start(); err != nil {
		log.Fatalf("启动 Agent 命令失败: %v", err)
	}

	if err := tr.AddPID(uint32(cmd.Process.Pid)); err != nil {
		log.Printf("注册 Agent 追踪失败: %v", err)
	}

	// 忽略父进程收到的 SIGINT，交由前台子进程自行处理 Ctrl+C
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
