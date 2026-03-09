# Progress — eBPF Crypto Tunnel PoC

## Current Status

Steps 1–4 of 6 complete. Egress encryption is working: packets leaving either namespace have their IP payload encrypted with `ecb(aes)`. tcpdump confirms ciphertext on the wire. Ping fails as expected (no decryption yet).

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

### Step 3 + 4: TC Egress Encrypt + Write Back
- `encrypt_egress` encrypts the IP payload (after 34-byte eth+ip headers)
- Flow: `bpf_skb_pull_data` → `bpf_skb_load_bytes` into scratch → `bpf_dynptr_from_mem` → `bpf_crypto_encrypt` → `bpf_skb_store_bytes` with `BPF_F_RECOMPUTE_CSUM`
- Payload length rounded to 16-byte AES blocks via `& 0x7f0` (max 2032)
- Two verifier issues encountered and fixed (see [docs/verifier-notes.md](verifier-notes.md))
- Verified: tcpdump shows encrypted payloads, ECB determinism visible (identical trailing blocks), 100% packet loss (expected — no decrypt yet)

## Remaining Steps

### Step 5: Decrypt on Ingress (next)
- `decrypt_ingress`: mirror of encrypt — read encrypted payload, decrypt with `bpf_crypto_decrypt()`, write plaintext back
- Should be straightforward — same structure as encrypt, just call `bpf_crypto_decrypt` instead
- Verify one-way first: cryptl encrypts egress, cryptr decrypts ingress → ping from cryptl to cryptr should work

### Step 6: Both Sides — Bidirectional
- Both namespaces already have encrypt+decrypt attached (encrypt on egress, decrypt on ingress)
- Bidirectional ping should work once decrypt_ingress is implemented
- Final verification: ping both directions + tcpdump confirms encryption on the wire

## Key Decisions Made

| Decision | Rationale |
|---|---|
| **`ecb(aes)` cipher** | Only guaranteed-available skcipher on this kernel. chacha20 not registered. Hardware-accelerated via aesni (priority 400). |
| **Flat project layout** (not `cmd/tunnel/`) | Follows ebpf-go recommended structure. `gen.go` + `main.go` + generated files all in root package. |
| **`go tool bpf2go`** (Go 1.24+) | Replaces `go run github.com/.../bpf2go`. Registered via `go get -tool`. Cleaner, cached. |
| **`-no-global-types` in bpf2go** | kptr pointer fields in map value structs can't be represented as Go types. Maps with kptrs are only accessed from BPF, so Go codegen is unnecessary. |
| **Netns switching via `setns()`** | TCX attachment resolves ifindex in the caller's netns. Must enter namespace before `link.AttachTCX()`. `runtime.LockOSThread()` prevents goroutine migration. |
| **Global variables for key passing** | BPF global vars (`crypto_key`, `crypto_key_len`) set via `VariableSpec.Set()` before loading. Simpler than a dedicated key map. |
| **Bounce-through-scratch for encrypt** | Can't use skb dynptr directly as crypto source (need payload-only, not full skb). Copy payload to per-CPU scratch buffer, encrypt there, write back. Two copies per packet. |
| **`& 0x7f0` payload mask** | Combines 16-byte AES alignment AND forces verifier to see a bounded non-negative 32-bit range. Max 2032 bytes, well within scratch buffer. |
| **Auto-commit at checkpoints** | Commit after each stable step so we can revert if a later step breaks things. |

## Environment

- Kernel: 6.17.0-14-generic (x86_64)
- Go 1.22.5, Clang 18.1.3, cilium/ebpf v0.21.0
- `bpf_crypto_skcipher` module loaded
- vmlinux BTF available (161k lines)
