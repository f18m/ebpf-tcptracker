/*
 Userspace portion of the eBPF tap

 This golang software is using Cilium eBPF libraries extensively,
 See https://github.com/cilium/ebpf/blob/v0.12.3/examples/kprobe/main.go
 See https://ebpf-go.dev/guides/getting-started/#the-go-application

 Author: fmontorsi (and datadog blog authors!)
 Created: Dec 2023
*/

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/rlimit"
)

func initKernelPrograms() (tcptrackerObjects, []link.Link) {
	// Load the compiled eBPF ELF and load ALL kernel programs into the kernel.
	log.Printf("Loading kernel eBPF programs into the current kernel")

	spec, err := loadTcptracker()
	if err != nil {
		log.Fatal("Loading eBPF objects:", err)
	}

	var objs tcptrackerObjects
	err = spec.LoadAndAssign(&objs, nil)
	if err != nil {
		log.Fatal("Loading eBPF objects:", err)
	}

	log.Printf("Kernel eBPF programs loaded successfully.")

	// FIXME: I'm pretty sure there would be a smarter way to do this, using the Golang reflect package
	//        instead of hardcoding the list of eBPF programs and their CollectionSpec name:
	allPrograms := map[string]*ebpf.Program{
		"fmon_accept":       objs.FmonAccept,
		"fmon_accept4":      objs.FmonAccept4,
		"fmon_accept4_exit": objs.FmonAccept4Exit,
		"fmon_accept_exit":  objs.FmonAcceptExit,
		"fmon_close":        objs.FmonClose,
		"fmon_close_exit":   objs.FmonCloseExit,
		"fmon_connect":      objs.FmonConnect,
		"fmon_connect_exit": objs.FmonConnectExit,
		"fmon_sendto":       objs.FmonSendto,
		"fmon_sendto_exit":  objs.FmonSendtoExit,
		"fmon_write":        objs.FmonWrite,
		"fmon_write_exit":   objs.FmonWriteExit,
	}

	// Attach all programs to their kprobe/kretprobe... C++ libbpf has a smarter way to do this...
	// see my post at https://github.com/cilium/ebpf/discussions/1372
	var linksToReturn []link.Link
	for _, v := range spec.Programs {
		isRetProbe := strings.HasSuffix(v.Name, "_exit")
		realAttachPoint := "__x64_sys_" + v.AttachTo
		if isRetProbe {
			log.Printf("Loaded eBPF RETURN KPROBE [%s] that needs to be attached to [%s]", v.Name, realAttachPoint)

			// Attach the program to the kernel
			prog, err := link.Kretprobe(realAttachPoint, allPrograms[v.Name], nil)
			if err != nil {
				log.Fatalf("attaching kprobe: %s", err)
			}
			linksToReturn = append(linksToReturn, prog)
		} else {

			log.Printf("Loaded eBPF KPROBE [%s] that needs to be attached to [%s]", v.Name, realAttachPoint)

			// Attach the program to the kernel
			prog, err := link.Kprobe(realAttachPoint, allPrograms[v.Name], nil)
			if err != nil {
				log.Fatalf("attaching kprobe: %s", err)
			}
			linksToReturn = append(linksToReturn, prog)
		}
	}
	log.Printf("Kernel eBPF programs ATTACHED successfully.")

	return objs, linksToReturn
}

// convertRawTrafficSample converts a raw traffic sample obtained from ebpf.perf.Reader
// into a tcptrackerSocketTrafficEventT struct + socket traffic payload slice of bytes.
//
// rawSample []byte - the raw traffic sample to be converted.
//
// Returns:
// tcptrackerSocketTrafficEventT - the converted struct; please note that only the returned struct ".Attr" field is valid
// []byte - the socket traffic payload
// error - nil if the conversion is successful, an error otherwise
func convertRawTrafficSample(rawSample []byte) (tcptrackerSocketTrafficEventT, []byte, error) {
	var ev tcptrackerSocketTrafficEventT
	var payload []byte

	bufReader := bytes.NewReader(rawSample)
	err := binary.Read(bufReader, binary.LittleEndian, &ev.Attr)
	if err != nil {
		return ev, payload, fmt.Errorf("failed to decode the event; size from perf buffer is %d; %w", len(rawSample), err)
	}

	// now read the payload composed by ev.Attr.MsgSize bytes:
	trafficPayload := make([]byte, ev.Attr.MsgSize)

	// Read N bytes from the byte reader
	_, err = io.ReadFull(bufReader, trafficPayload)
	if err != nil {
		return ev, payload, fmt.Errorf("error reading tapped traffic: %w; size from perf buffer is %d", err, len(rawSample))
	}
	//fmt.Printf("Received SOCKET TRAFFIC payload: %s\n", trafficPayload)
	return ev, trafficPayload, nil
}

func processTappedTraffic(objs tcptrackerObjects, gracefulStopCh chan os.Signal) {

	// we need to monitor 2 perf event arrays:
	// - socket open events
	// - socket traffic events
	// TODO: in future also the "socket close" events should be monitored... and for safety some kind of timeout
	//       on active connections should be implemented!

	socketOpenReader, err := perf.NewReader(objs.tcptrackerMaps.SocketOpenEvents, 8*os.Getpagesize())
	if err != nil {
		log.Fatal("Opening perf event reader:", err)
	}
	defer socketOpenReader.Close()

	socketTrafficReader, err := perf.NewReader(objs.tcptrackerMaps.SocketTrafficEvents, 8*os.Getpagesize())
	if err != nil {
		log.Fatal("Opening perf event reader:", err)
	}
	defer socketTrafficReader.Close()

	// Create channels to receive events
	socketOpenCh := make(chan perf.Record)
	socketTrafficCh := make(chan perf.Record)

	log.Printf("Launching goroutine to read SOCKET OPEN events...")
	go func() {
		for {
			data, err := socketOpenReader.Read()
			if err != nil {
				fmt.Println("Failed to read perf event:", err)
				return
			}
			socketOpenCh <- data
		}
	}()
	log.Printf("Launching goroutine to read SOCKET TRAFFIC events...")
	go func() {
		for {
			data, err := socketTrafficReader.Read()
			if err != nil {
				fmt.Println("Failed to read perf event:", err)
				return
			}
			socketTrafficCh <- data
		}
	}()

	// Process events in the event loop
outerLoop:
	for {
		select {
		case event := <-socketOpenCh:
			fmt.Printf("Received SOCKET OPEN event: %+v\n", event)
			// TODO: understand why bpf2go is NOT generating the Go struct for SocketOpenEventT... perhaps
			//       that's because it doesn't know how to convert "struct sockaddr_in" ?
		case event := <-socketTrafficCh:
			metadata, payload, err := convertRawTrafficSample(event.RawSample)
			if err == nil {
				fmt.Printf("Received SOCKET TRAFFIC event: %+v, payload follows\n%s\n", metadata.Attr, payload)
			} else {
				fmt.Printf("Failed decoding SOCKET TRAFFIC event: %s\n", err)
			}

			// TODO: send the data to a Kafka broker (or NATS)

		case recvSignal := <-gracefulStopCh:
			log.Printf("Received signal %s. Exiting...", recvSignal)
			break outerLoop
		}
	}

	// Close the perf event readers
	socketOpenReader.Close()
	socketTrafficReader.Close()
}

func main() {
	log.Printf("TcpTracker userspace program started")

	// Remove resource limits for kernels <5.11.
	// See https://ebpf-go.dev/concepts/rlimit/ for more info
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal("Removing memlock:", err)
	}

	var gracefulStopCh = make(chan os.Signal, 1)
	signal.Notify(gracefulStopCh, syscall.SIGTERM)
	signal.Notify(gracefulStopCh, syscall.SIGINT)

	// Boring initialization and loading and attaching of eBPF kernel programs into running kernel
	objs, links := initKernelPrograms()

	// we can't defer the Close() of all eBPF programs inside initKernelPrograms()... that would trigger the
	// un-attach and unload of eBPF programs from kernel... so we defer their closure here:
	defer objs.Close()
	for _, l := range links {
		defer l.Close()
	}

	// Real fun: attach to eBPF maps and read the private, super-secret payloads coming from running applications
	processTappedTraffic(objs, gracefulStopCh)

	log.Printf("TcpTracker userspace program exiting")
}
