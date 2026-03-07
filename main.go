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

// 16-byte AES-128 key (hardcoded for PoC)
var aesKey = [16]byte{
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
}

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
	// Load the CollectionSpec so we can set global variables before loading.
	spec, err := LoadCryptoTunnel()
	if err != nil {
		return fmt.Errorf("load spec: %w", err)
	}

	// Write the AES key into BPF global variables.
	var keyBuf [256]byte
	copy(keyBuf[:], aesKey[:])

	specs := CryptoTunnelSpecs{}
	if err := spec.Assign(&specs); err != nil {
		return fmt.Errorf("assign specs: %w", err)
	}
	if err := specs.CryptoKey.Set(keyBuf); err != nil {
		return fmt.Errorf("set crypto_key: %w", err)
	}
	if err := specs.CryptoKeyLen.Set(uint32(len(aesKey))); err != nil {
		return fmt.Errorf("set crypto_key_len: %w", err)
	}

	// Load BPF objects into the kernel.
	objs := CryptoTunnelObjects{}
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		return fmt.Errorf("load BPF objects: %w", err)
	}
	defer objs.Close()

	// Run the syscall program to create the crypto context.
	ret, err := objs.CryptoCtxSetup.Run(&ebpf.RunOptions{})
	if err != nil {
		return fmt.Errorf("run crypto_ctx_setup: %w", err)
	}
	log.Printf("crypto_ctx_setup returned: %d", ret)

	// Read setup_status to check for errors.
	var status int32
	if err := objs.SetupStatus.Get(&status); err != nil {
		return fmt.Errorf("read setup_status: %w", err)
	}
	if status != 0 {
		return fmt.Errorf("crypto_ctx_setup failed: status=%d", status)
	}
	log.Println("crypto context created successfully")

	// Attach TC to both veth interfaces in their respective namespaces.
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

	for _, s := range ifaces {
		eg, ing, err := attachTC(s.nsPath, s.iface, &objs)
		if err != nil {
			return fmt.Errorf("attach %s/%s: %w", s.nsPath, s.iface, err)
		}
		links = append(links, eg, ing)
		log.Printf("attached TC egress+ingress: %s (ns: %s)", s.iface, s.nsPath)
	}

	log.Println("pass-through TC active — ping away, Ctrl+C to exit")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("detaching and exiting")
	return nil
}

// attachTC enters nsPath, looks up ifaceName, and attaches TCX egress +
// ingress programs. Caller owns the returned link.Link handles.
func attachTC(nsPath, ifaceName string, objs *CryptoTunnelObjects) (egress, ingress link.Link, err error) {
	selfNS, err := os.Open("/proc/self/ns/net")
	if err != nil {
		return nil, nil, fmt.Errorf("open self netns: %w", err)
	}
	defer selfNS.Close()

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
