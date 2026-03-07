.PHONY: all generate build vmlinux clean setup teardown

BINARY   := crypto-tunnel
NS_LEFT  := cryptl

all: generate build

vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

generate: vmlinux
	go generate ./...

build:
	go build -o $(BINARY) .

setup:
	sudo bash scripts/setup.sh setup

teardown:
	sudo bash scripts/setup.sh teardown

reset:
	sudo bash scripts/setup.sh reset

run: build
	sudo ./$(BINARY) run

ping:
	sudo ip netns exec $(NS_LEFT) ping -c 3 10.0.0.2

clean:
	rm -f $(BINARY) crypto_tunnel_bpf*.go crypto_tunnel_bpf*.o
