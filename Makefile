CLANG ?= clang
BPF_CFLAGS := -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu

.PHONY: all bpf generate build clean

all: generate build

# 独立验证 eBPF C 程序能否被 clang 编译为 BPF 字节码
bpf:
	$(CLANG) $(BPF_CFLAGS) -c bpf/fstrace.c -o bpf/fstrace.o

# 使用 cilium/ebpf 的 bpf2go 生成 Go 绑定与内嵌字节码
generate:
	go generate ./internal/tracer/...

# 编译最终单二进制可执行文件
build:
	go build -o bin/agent-fstrace ./cmd/agent-fstrace

clean:
	rm -rf bin/ bpf/*.o internal/tracer/fstrace_bpf*.go internal/tracer/fstrace_bpf*.o
