package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64 -cflags "-DBPF2GO" tcptracker ../ebpf-kernel-programs/tcptracker.bpf.c
