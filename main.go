package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: crypto-tunnel <run>")
		os.Exit(1)
	}
	switch os.Args[1] {
	case "run":
		if err := run(); err != nil {
			log.Fatal(err)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		os.Exit(1)
	}
}

func run() error {
	objs := CryptoTunnelObjects{}
	if err := LoadCryptoTunnelObjects(&objs, nil); err != nil {
		return fmt.Errorf("load BPF objects: %w", err)
	}
	defer objs.Close()

	type ifaceSpec struct {
		nsPath string
		iface  string
	}
	ifaces := []ifaceSpec{
		{"/run/netns/cryptl", "veth-left"},
		{"/run/netns/cryptr", "veth-right"},
	}

	var links []link.Link
	defer func() {
		for _, l := range links {
			l.Close()
		}
	}()

	for _, spec := range ifaces {
		eg, ing, err := attachTC(spec.nsPath, spec.iface, &objs)
		if err != nil {
			return fmt.Errorf("attach %s/%s: %w", spec.nsPath, spec.iface, err)
		}
		links = append(links, eg, ing)
		log.Printf("attached TC egress+ingress: %s (ns: %s)", spec.iface, spec.nsPath)
	}

	log.Println("pass-through TC active — ping away, Ctrl+C to exit")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("detaching and exiting")
	return nil
}

// attachTC enters nsPath, looks up ifaceName, and attaches TCX egress +
// ingress pass-through programs. Caller owns the returned link.Link handles.
func attachTC(nsPath, ifaceName string, objs *CryptoTunnelObjects) (egress, ingress link.Link, err error) {
	// Save current network namespace so we can restore it after switching.
	selfNS, err := os.Open("/proc/self/ns/net")
	if err != nil {
		return nil, nil, fmt.Errorf("open self netns: %w", err)
	}
	defer selfNS.Close()

	// LockOSThread ensures setns affects only this goroutine's OS thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	targetNS, err := os.Open(nsPath)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", nsPath, err)
	}
	defer targetNS.Close()

	if err := unix.Setns(int(targetNS.Fd()), unix.CLONE_NEWNET); err != nil {
		return nil, nil, fmt.Errorf("setns %s: %w", nsPath, err)
	}
	defer func() {
		if e := unix.Setns(int(selfNS.Fd()), unix.CLONE_NEWNET); e != nil {
			log.Printf("warning: restore netns: %v", e)
		}
	}()

	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, nil, fmt.Errorf("interface %s in %s: %w", ifaceName, nsPath, err)
	}

	egress, err = link.AttachTCX(link.TCXOptions{
		Interface: iface.Index,
		Program:   objs.EncryptEgress,
		Attach:    ebpf.AttachTCXEgress,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("TCX egress on %s: %w", ifaceName, err)
	}

	ingress, err = link.AttachTCX(link.TCXOptions{
		Interface: iface.Index,
		Program:   objs.DecryptIngress,
		Attach:    ebpf.AttachTCXIngress,
	})
	if err != nil {
		egress.Close()
		return nil, nil, fmt.Errorf("TCX ingress on %s: %w", ifaceName, err)
	}

	return egress, ingress, nil
}
