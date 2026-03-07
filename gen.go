package main

//go:generate go tool bpf2go -cc clang -no-global-types -cflags "-O2 -g -Wall -target bpf -D__TARGET_ARCH_x86" CryptoTunnel ./bpf/crypto_tunnel.c -- -I./bpf
