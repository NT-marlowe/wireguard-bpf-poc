# Progress — eBPF Crypto Tunnel PoC

## Current Status

Steps 1–2 of 6 complete. The skeleton compiles, loads, and runs. Crypto context is created in-kernel. TC programs are attached but still pass-through (no encryption/decryption yet).

## Completed Steps

### Step 1: Netns + Veth + TC Pass-Through
- `scripts/setup.sh` creates two namespaces (`cryptl` 10.0.0.1, `cryptr` 10.0.0.2) linked by a veth pair
- BPF: two TC programs (`encrypt_egress`, `decrypt_ingress`) returning `TC_ACT_OK`
- Go loader: enters each netns via `setns()`, attaches TCX egress+ingress to both veth ends
- Ping verified through four TC hooks (left egress → right ingress → right egress → left ingress)

### Step 2: SYSCALL Program Creates Crypto Context
- Declared `bpf_crypto_*` kfuncs as `__ksym` externs (resolved from kernel BTF at load time)
- `crypto_ctx_setup` (SEC("syscall")): creates `ecb(aes)` context via `bpf_crypto_ctx_create()`, stores in ARRAY map via `bpf_kptr_xchg()`
- Go loader sets AES-128 key (16 bytes) in BPF global variables before loading, runs the syscall program, reads back `setup_status == 0`

## Remaining Steps

### Step 3: TC Egress Encrypt (next)
- `encrypt_egress`: read IP payload (after ethhdr+iphdr), encrypt with `bpf_crypto_encrypt()`, write back with `bpf_skb_store_bytes()`
- Key details: `bpf_skb_pull_data()` to linearize, dynptr for src/dst, scratch map as output buffer, 16-byte alignment for ECB
- Initial testing: encrypt and `TC_ACT_SHOT` to verify ciphertext differs from plaintext, then switch to `TC_ACT_OK` with write-back

### Step 4: Encrypt + Write Back
- `bpf_skb_store_bytes()` with `BPF_F_RECOMPUTE_CSUM` to write encrypted payload back into the packet
- Observe encrypted payloads on the wire with tcpdump

### Step 5: Decrypt on Ingress
- `decrypt_ingress`: reverse of encrypt — read payload, decrypt with `bpf_crypto_decrypt()`, write back
- Verify one-way works (one side encrypts, other side decrypts)

### Step 6: Both Sides — Bidirectional
- Attach encrypt+decrypt to both veth-left and veth-right
- Bidirectional ping through encrypted tunnel

## Key Decisions Made

| Decision | Rationale |
|---|---|
| **`ecb(aes)` cipher** | Only guaranteed-available skcipher on this kernel. chacha20 not registered. Hardware-accelerated via aesni (priority 400). |
| **Flat project layout** (not `cmd/tunnel/`) | Follows ebpf-go recommended structure. `gen.go` + `main.go` + generated files all in root package. |
| **`go tool bpf2go`** (Go 1.24+) | Replaces `go run github.com/.../bpf2go`. Registered via `go get -tool`. Cleaner, cached. |
| **`-no-global-types` in bpf2go** | kptr pointer fields in map value structs can't be represented as Go types. Maps with kptrs are only accessed from BPF, so Go codegen is unnecessary. |
| **Netns switching via `setns()`** | TCX attachment resolves ifindex in the caller's netns. Must enter namespace before `link.AttachTCX()`. `runtime.LockOSThread()` prevents goroutine migration. |
| **Global variables for key passing** | BPF global vars (`crypto_key`, `crypto_key_len`) set via `VariableSpec.Set()` before loading. Simpler than a dedicated key map. |
| **Auto-commit at checkpoints** | Commit after each stable step so we can revert if a later step breaks things. |

## Environment

- Kernel: 6.17.0-14-generic (x86_64)
- Go 1.22.5, Clang 18.1.3, cilium/ebpf v0.21.0
- `bpf_crypto_skcipher` module loaded
- vmlinux BTF available (161k lines)
