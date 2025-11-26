#
# tested on Fedora 38
# Prerequisites:
#   dnf install -y glibc-devel.i686
# Note: this makefile is designed to build eBPF kernel programs using libbpf and CO-RE syntax
#

TARGET = tcptracker
ARCH = $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

BPF_OBJ = ${TARGET:=.bpf.o}
USER_C = ${TARGET:=.cpp}
USER_SKEL = ${TARGET:=.skel.h}


# targets for the eBPF kernel program BUILD

all: $(TARGET) $(BPF_OBJ)

.PHONY: all 

$(TARGET): $(USER_C) $(USER_SKEL) 
	gcc -g -O0 -Wall -o $(TARGET) $(USER_C) -lbpf -lelf -lz -lstdc++

%.bpf.o: %.bpf.c vmlinux.h
	clang \
	    -target bpf \
        -D __TARGET_ARCH_$(ARCH) \
	    -Wall \
	    -O2 -g -o $@ -c $<
	#llvm-strip -g $@

$(USER_SKEL): $(BPF_OBJ)
	bpftool gen skeleton $< > $@

vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

clean:
	-rm -f $(BPF_OBJ)
	-rm -f vmlinux.h



# debugging targets

show-bpf-programs:
	sudo bpftool prog list

check-if-kprobes-still-attached:
	sudo bpftool prog list | grep fmon_

check-if-jit-enabled:
	sysctl net.core.bpf_jit_enable

show-disassembly:
	llvm-objdump -S --section="ksyscall/write" tcptracker.bpf.o 

show-bpf-tracepipe:
	# this will remain attached in "tail mode"
	cat /sys/kernel/tracing/trace_pipe

