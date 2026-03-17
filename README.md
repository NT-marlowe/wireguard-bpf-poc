# eBPF In-Kernel Encrypted Tunnel PoC

An encrypted network tunnel implemented entirely in eBPF using the Linux `bpf_crypto` kfuncs. TC programs encrypt and decrypt packet payloads in-kernel via the kernel crypto API — no userspace dataplane, no TUN/TAP device.

Two network namespaces communicate over a veth pair. Egress packets get their IP payload encrypted with `cbc(aes)`, ingress packets get decrypted. Ping works bidirectionally with 0% loss while tcpdump shows ciphertext on the wire.

**This is not WireGuard-compatible.** `bpf_crypto` only supports `skcipher` (symmetric ciphers), not AEAD. There is no authentication tag — encryption only.

## Architecture

```
  NetNS "cryptl"                        NetNS "cryptr"
  10.0.0.1/24                           10.0.0.2/24
  veth-left ──────── veth pair ──────── veth-right
    TC egress  → encrypt_egress           TC egress  → encrypt_egress
    TC ingress → decrypt_ingress          TC ingress → decrypt_ingress
```

Three BPF programs:

| Program | Section | Role |
|---|---|---|
| `crypto_ctx_setup` | `SEC("syscall")` | Creates `cbc(aes)` crypto context, stores in map via `bpf_kptr_xchg`. Run once at startup. |
| `encrypt_egress` | `SEC("tc")` | Reads IP payload from skb, encrypts via scratch buffer bounce, writes ciphertext back. |
| `decrypt_ingress` | `SEC("tc")` | Reads encrypted payload, decrypts via scratch buffer bounce, writes plaintext back. |

Packet flow per direction:
```
skb → bpf_skb_load_bytes → scratch.src → bpf_crypto_encrypt → scratch.dst → bpf_skb_store_bytes → skb
```

Only the IP payload (after 34-byte eth+ip headers) is encrypted. Headers remain in the clear for routing.

## Requirements

- Linux kernel 6.12+ with `bpf_crypto` support (tested on 6.17.0-14-generic)
- `bpf_crypto_skcipher` kernel module (`modprobe bpf_crypto_skcipher`)
- Go 1.24+
- Clang (for BPF compilation)
- Root access (BPF loading, netns management)

Verify your environment:
```bash
uname -r                          # kernel version
cat /proc/crypto | grep -A5 "cbc(aes)"  # cipher availability
modprobe bpf_crypto_skcipher      # load module
bpftool btf dump file /sys/kernel/btf/vmlinux format c > /dev/null && echo "BTF OK"
```

## Quick Start

```bash
# 1. Build
make generate build

# 2. Create namespaces and veth pair
sudo ./scripts/setup.sh setup

# 3. Run the tunnel (Ctrl+C to stop)
sudo ./crypto-tunnel run

# 4. In another terminal — test
sudo ip netns exec cryptl ping -c 3 10.0.0.2    # encrypted tunnel
sudo ip netns exec cryptr ping -c 3 10.0.0.1    # works both ways

# 5. Observe encrypted traffic
sudo ip netns exec cryptl tcpdump -i veth-left -X -c 4

# 6. Verify BPF attachment
sudo ip netns exec cryptl bpftool net show dev veth-left
sudo ip netns exec cryptr bpftool net show dev veth-right

# 7. Cleanup
sudo ./scripts/setup.sh teardown
```

## Project Structure

```
├── bpf/
│   ├── crypto_tunnel.c       # All BPF programs (cbc(aes) encrypt/decrypt)
│   ├── crypto_tunnel_ecb.c   # Original ecb(aes) implementation (reference)
│   └── vmlinux.h             # Generated from BTF (gitignored)
├── main.go                   # Go loader: loads BPF, sets key, attaches TCX
├── gen.go                    # go:generate directive for bpf2go
├── scripts/
│   └── setup.sh              # Netns + veth setup/teardown
├── docs/
│   ├── progress.md           # Build log
│   ├── verifier-notes.md     # Detailed verifier error analysis
│   └── ebpf-japan-findings.md # Technical findings for presentation
└── Makefile
```

## Key Technical Findings

### Verifier: `& 0x7f0` — one mask to rule them all

The BPF verifier rejected three different formulations of payload length computation. The fix was a single AND mask:

```c
payload_len = (skb->len - HDR_LEN) & 0x7f0;
```

This simultaneously: aligns to 16-byte AES blocks, caps at 2032 bytes, and forces the verifier to see a non-negative 32-bit range. See [docs/verifier-notes.md](docs/verifier-notes.md) for the full story.

### `bpf_crypto` uses `lskcipher`, not `skcipher`

`bpf_crypto_ctx_create` internally calls `crypto_alloc_lskcipher()`. Many ciphers in `/proc/crypto` (including `ctr(aes)`) only register as `skcipher` and are silently rejected with `-EINVAL`. On a stock Ubuntu 6.17 kernel, only `ecb(aes)` and `cbc(aes)` are available as `lskcipher`.

### Stack pointers rejected for dynptr

`bpf_dynptr_from_mem` rejects stack (`fp`) pointers. IV buffers and crypto data must live in map memory (e.g., per-CPU array), not on the BPF stack.

### Scratch buffer bounce is mandatory

`bpf_crypto_encrypt`/`decrypt` need `bpf_dynptr_from_mem`, which can't point into skb data. Every packet requires: load bytes out of skb → encrypt in scratch → store bytes back. Two full memcpys per direction.

## Limitations

- **No authentication** — `skcipher` provides confidentiality only, no integrity
- **Fixed zero IV** — same IV across packets (PoC simplification; per-packet IV would need packet resizing)
- **Max ~2032-byte payload** — verifier workaround caps encryptable size
- **Two memcpys per packet** — scratch buffer bounce pattern
- **Single hardcoded key** — no rotation, no key exchange
- **IPv4 only** — protocol check filters to `ETH_P_IP`

## Further Reading

- [docs/verifier-notes.md](docs/verifier-notes.md) — Detailed verifier error analysis with register states
- [docs/ebpf-japan-findings.md](docs/ebpf-japan-findings.md) — Full technical findings
- Kernel selftest reference: `tools/testing/selftests/bpf/progs/crypto_sanity.c`

## License

See [LICENSE](LICENSE).
