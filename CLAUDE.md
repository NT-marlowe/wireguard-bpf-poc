# CLAUDE.md — eBPF bpf_crypto Encrypted Tunnel PoC

## What This Is

A PoC encrypted tunnel using Linux `bpf_crypto` kfuncs. TC eBPF programs encrypt/decrypt packet payloads in-kernel using the kernel crypto API. Two network namespaces communicate over a veth pair with encrypted payloads.

**Not WireGuard-compatible.** `bpf_crypto` only supports `skcipher` (not AEAD), so we use `ecb(aes)` or `chacha20` — no auth tag. Both endpoints run our programs.

## Environment

- Kernel: 6.17.0-14-generic (has bpf_crypto)
- User-space: Go + cilium/ebpf (ebpf-go)
- BPF: C with CO-RE (vmlinux.h)
- Root access on VM

## First Steps

Before writing code, run these and adapt based on results:

```bash
uname -m
go version
clang --version
bpftool btf dump file /sys/kernel/btf/vmlinux format c > /dev/null 2>&1 && echo "vmlinux OK"
cat /proc/crypto | grep -B2 -A5 "ecb(aes)"
cat /proc/crypto | grep -B2 -A5 "chacha20"
modprobe bpf_crypto_skcipher 2>/dev/null; echo $?
```

Use `ecb(aes)` as the cipher — it's what kernel selftests use and is guaranteed to work. Switch to `chacha20` only if confirmed available.

## Project Structure

```
ebpf-crypto-tunnel/
├── CLAUDE.md
├── go.mod / go.sum
├── cmd/tunnel/main.go     # Go loader
├── bpf/
│   ├── vmlinux.h          # generated, gitignored
│   └── crypto_tunnel.c    # all BPF programs
├── scripts/setup.sh       # netns + veth setup/teardown
├── Makefile
└── README.md
```

## Architecture

```
  NetNS "cryptl"                        NetNS "cryptr"
  10.0.0.1/24                           10.0.0.2/24
  veth-left ──────── veth pair ──────── veth-right
    TC-egress(encrypt)                    TC-egress(encrypt)
    TC-ingress(decrypt)                   TC-ingress(decrypt)
```

## BPF Programs (bpf/crypto_tunnel.c)

Three programs sharing one map:

1. **`SEC("syscall")` — crypto_ctx_setup**: calls `bpf_crypto_ctx_create()`, stores `bpf_crypto_ctx` in ARRAY map via `bpf_kptr_xchg()`
2. **`SEC("tc")` — encrypt_egress**: encrypts IP payload, writes back with `bpf_skb_store_bytes()`
3. **`SEC("tc")` — decrypt_ingress**: decrypts IP payload, writes back

Key references for implementation patterns:
- Kernel selftest: `tools/testing/selftests/bpf/progs/crypto_sanity.c`
- Kernel benchmark: `tools/testing/selftests/bpf/progs/crypto_bench.c`
- kfunc docs: https://docs.ebpf.io/linux/kfuncs/bpf_crypto_ctx_create/

## Go Loader (main.go)

bpf2go is registered as a Go tool (Go 1.24+): `go get -tool github.com/cilium/ebpf/cmd/bpf2go`

```go
//go:generate go tool bpf2go -cc clang -cflags "-O2 -g -Wall -target bpf -D__TARGET_ARCH_x86" CryptoTunnel ./bpf/crypto_tunnel.c -- -I./bpf
```

Responsibilities: load BPF, run SYSCALL program with key via `prog.Run()`, attach TC to both veth ends (use TCX — kernel 6.6+), run ping test.

## Success Criteria

```bash
ip netns exec cryptl ping -c 3 10.0.0.2   # must succeed
# AND tcpdump shows encrypted payloads on the wire
```

## Git Workflow

Commit automatically at each stable checkpoint — after scaffolding, after each build-order step, after any state worth preserving before risky changes. Do not wait for user to ask.

```bash
git add -p   # stage relevant files (never blindly git add -A)
git commit -m "..."
```

## Build Order — Do Not Skip Steps

1. **Netns + veth + TC pass-through** (just `TC_ACT_OK`). Ping must work.
2. **SYSCALL program** creates crypto context. Verify it returns success.
3. **TC egress encrypt** — encrypt payload, `TC_ACT_SHOT`. Read result from map. Verify output differs from input.
4. **Encrypt + write back** — `bpf_skb_store_bytes()` + `TC_ACT_OK`. Observe with tcpdump.
5. **Add decrypt on ingress.** Verify one-way works.
6. **Both sides.** Bidirectional ping. Done.

## Key Constraints

- `bpf_crypto_ctx_create` is sleepable → must be in `SEC("syscall")`, never in TC
- TC programs get ctx from map via kptr: `v = map_lookup(); ctx = v->ctx; if (!ctx) return;`
- `ecb(aes)` needs 16-byte aligned payloads. Round down: `len &= ~15`
- Encrypt only IP payload (after ethhdr + iphdr). Do NOT encrypt headers.
- Use PERCPU_ARRAY map as work buffer for encrypt/decrypt output
- `bpf_skb_pull_data(skb, skb->len)` before creating dynptr to ensure linear buffer
- Checksum: use `BPF_F_RECOMPUTE_CSUM` flag in `bpf_skb_store_bytes()`
