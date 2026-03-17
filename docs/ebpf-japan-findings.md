# eBPF In-Kernel Encryption: Findings & Pitfalls

Technical findings from building an encrypted tunnel PoC using Linux `bpf_crypto` kfuncs. Presented at eBPF Japan (CNCF SIG).

---

## Surprises

### `bpf_crypto` only supports `skcipher` — no AEAD

The `bpf_crypto_ctx_create` kfunc only accepts `"skcipher"` as the type parameter. There's no support for AEAD ciphers (`chacha20-poly1305`, `gcm(aes)`). This means **WireGuard-compatible crypto is impossible** via this API today — WireGuard uses ChaCha20-Poly1305, which is AEAD.

What you get: raw symmetric encryption with no authentication tag. `ecb(aes)`, `cbc(aes)`, `chacha20` (if registered). Not suitable for real-world tunnels without a separate integrity mechanism.

### `chacha20` not available on stock Ubuntu 6.17

Despite being in-tree, `chacha20` was not registered in `/proc/crypto` on a stock Ubuntu kernel. Only `ecb(aes)` was reliably available (hardware-accelerated via aesni, priority 400). Don't assume cipher availability — always check `/proc/crypto`.

### vmlinux.h doesn't include macros

`TC_ACT_OK`, `TC_ACT_SHOT`, `ETH_P_IP`, `BPF_F_RECOMPUTE_CSUM` — these are all `#define` macros in kernel headers, not part of BTF. Since BPF CO-RE programs include `vmlinux.h` (generated from BTF) instead of kernel headers, **you must define these constants yourself**:

```c
#define TC_ACT_OK   0
#define TC_ACT_SHOT 2
#define ETH_P_IP    0x0800
```

### `bpf_crypto` uses `lskcipher`, not `skcipher`

The BPF crypto framework internally calls `crypto_alloc_lskcipher()` — the newer "linear" skcipher API. Many ciphers registered in `/proc/crypto` as `skcipher` (including `ctr(aes)`) don't have `lskcipher` implementations. On this kernel, only `ecb(aes)` and `cbc(aes)` are available as `lskcipher`. This is an undocumented constraint — you'll get `-EINVAL` from `bpf_crypto_ctx_create` with no explanation.

### Crypto can't operate directly on skb payload regions

`bpf_crypto_encrypt`/`bpf_crypto_decrypt` take `bpf_dynptr` arguments, but you can't create a dynptr pointing to just the payload portion of an skb. The only skb dynptr API (`bpf_dynptr_from_skb`) gives you the whole packet.

This forces a **bounce-through-scratch pattern**: copy payload out of skb → encrypt in scratch buffer → copy ciphertext back. Two `memcpy`s per packet per direction. This is the single biggest performance cost of the approach.

```
skb → bpf_skb_load_bytes → scratch.src → bpf_crypto_encrypt → scratch.dst → bpf_skb_store_bytes → skb
```

---

## Verifier Pitfalls

The BPF verifier was the hardest part of this project. Three distinct errors, each teaching something about how the verifier reasons.

### Pitfall 1: Verifier loses relational constraints across arithmetic

```c
if (skb->len >= 50) ...           // verifier knows: skb->len ∈ [50, ...]
payload_len = skb->len - 34;      // should be ≥ 16
payload_len &= ~15u;              // should still be ≥ 16
// WRONG: verifier now thinks payload_len ∈ [0, ...]
```

The verifier tracks scalar ranges per-register, not relationships between operations. After `subtract → AND`, the lower-bound information from the earlier `>= 50` check is lost. The AND with `~15` on a value the verifier sees as `[-34, ...]` gives `[0, ...]`.

**Error:** `R4 invalid zero-sized read` — `bpf_skb_load_bytes` requires non-zero size, verifier sees it could be 0.

### Pitfall 2: 64-bit ALU trap

```c
u32 payload_len = skb->len - HDR_LEN;  // C says u32...
payload_len &= ~15u;                    // ...but clang emits 64-bit instructions
```

BPF registers are always 64-bit. Clang often emits 64-bit ALU even for `u32` variables. The subtraction `r6 += -34` in 64-bit gives the verifier `smin=-34`. The subsequent `&= -16` (which is `0xfffffffffffffff0` in 64-bit) doesn't fix this.

**Error:** `R4 min value is negative, either use unsigned or 'var &= const'`

### The Fix: `& 0x7f0` — one mask to rule them all

```c
payload_len = (skb->len - HDR_LEN) & 0x7f0;
if (payload_len < 16) return TC_ACT_OK;
```

`0x7f0` (= 2032) does three things in one instruction:
1. **Aligns to 16 bytes** — low 4 bits cleared (same as `& ~15`)
2. **Caps maximum at 2032** — only bits 4–10 survive
3. **Forces non-negative** — result is always `[0, 2032]`, a range the verifier trusts completely

After the `< 16` check, the verifier sees `[16, 2032]`. Clean and unambiguous.

**General principle: bound with AND, not with if-else.** A single AND mask gives the verifier a hard constraint it can trust. Conditional checks can work but may generate branches that the compiler optimizes in ways the verifier doesn't expect.

### Pitfall 3: Map value OOB — buffer layout math

```c
struct scratch {
    __u8 src[1500];  // offset 0
    __u8 dst[1500];  // offset 1500
};
// value_size = 3000
```

When accessing `buf->dst` with `payload_len` up to 2032:
- offset = 1500, size = 2032 → end = 3532 > 3000

**Error:** `invalid access to map value, value_size=3000 off=1500 size=2032`

**Fix:** Size each buffer half to `MAX_PAYLOAD` (2048), total 4096. Now: offset 2048 + max 2032 = 4080 ≤ 4096. Plan buffer layouts end-to-end: `field_offset + max_access_size ≤ value_size`.

---

## kptr / bpf2go Pitfalls

### kptr fields break bpf2go codegen

Map value structs containing `__kptr` pointer fields can't be represented as Go types — there's no Go equivalent for a kernel pointer. Running `bpf2go` without `-no-global-types` fails on maps that use kptrs.

**Fix:** Pass `-no-global-types` to bpf2go. Maps with kptrs are only accessed from BPF anyway; Go doesn't need type-safe wrappers for them.

### `bpf_dynptr_from_mem` rejects stack pointers for IV

The IV buffer for `bpf_crypto_encrypt`/`decrypt` must be passed as a `bpf_dynptr`. Declaring `__u8 iv[16]` on the stack and creating a dynptr from it fails: `Unsupported reg type fp for bpf_dynptr_from_mem data`. The IV must live in map memory (e.g., a field in the per-CPU scratch buffer).

### `bpf_kptr_xchg` ownership semantics

`bpf_kptr_xchg` transfers ownership of a kptr into a map slot and returns the old value. You **must**:
- Release the old pointer if non-NULL (it's now yours)
- Release the new pointer on every error path before the xchg
- Never access a kptr after xchg-ing it away (it's gone)

```c
old = bpf_kptr_xchg(&v->ctx, new_ctx);
if (old)
    bpf_crypto_ctx_release(old);  // must release!
```

---

## Architecture Insights

### Why `SEC("syscall")` for context creation

`bpf_crypto_ctx_create` is a **sleepable** kfunc — it allocates kernel crypto transforms, which may sleep. Only `SEC("syscall")` programs can be sleepable in BPF. TC programs cannot sleep, so they read the pre-created context from a map.

Flow: Go loader calls `prog.Run()` on the syscall program once at startup → creates context → stores in ARRAY map → TC programs read it on every packet.

### Global variables for key passing

Instead of a dedicated BPF map for the key, we use BPF global variables (`crypto_key`, `crypto_key_len`) set from Go via `VariableSpec.Set()` before loading. Simpler, fewer maps, and the key is only needed once at setup time.

### Namespace-scoped ifindex

TCX attachment resolves `ifindex` in the **caller's network namespace**. You must `setns()` into the target namespace before calling `link.AttachTCX()`, otherwise the ifindex resolves to the wrong interface (or nothing). Requires `runtime.LockOSThread()` in Go to prevent goroutine migration.

### Per-CPU scratch buffer sizing

The scratch buffer is a `PERCPU_ARRAY` map — one copy per CPU, no locking needed. But the verifier checks buffer bounds statically. If your struct has two fields and the max access to the second field exceeds `value_size`, the verifier rejects the program even though runtime access would be smaller.

Rule: `field_offset + max_possible_access_size ≤ value_size` for every field.

---

## Honest Rough Edges

Things that would need fixing for anything beyond a PoC:

- **~~ECB mode~~ → upgraded to CBC.** Originally used `ecb(aes)` where identical plaintext blocks produced identical ciphertext (visible in tcpdump). Switched to `cbc(aes)` which chains blocks through an IV — every block is now unique. Fixed zero IV for the PoC (same keystream across packets with identical plaintext), but per-packet IV would fix this. Note: `ctr(aes)` was our first choice but it's only registered as `skcipher`, not `lskcipher` — and `bpf_crypto` uses `crypto_alloc_lskcipher` internally. Only `ecb(aes)` and `cbc(aes)` are available as `lskcipher` on this kernel.

- **No authentication.** `skcipher` provides confidentiality only. An attacker can flip ciphertext bits and produce valid-looking (but corrupted) plaintext. AEAD support in `bpf_crypto` would fix this, but doesn't exist yet.

- **Max ~2032-byte payload.** The `& 0x7f0` verifier workaround caps the encryptable payload at 2032 bytes. Full MTU (1500 - 34 = 1466 payload) fits fine for standard packets, but jumbo frames would be truncated.

- **Two memcpys per packet direction.** The scratch-bounce pattern means: load payload → encrypt → store back. That's 2 copies × 2 directions = 4 copies per round-trip. Direct skb crypto support would eliminate this.

- **Single shared key.** Both directions use the same AES key, set at load time. No key rotation, no per-session keys, no key exchange protocol. Adding key rotation would require map updates from userspace.

---

## Tools & Debugging Tips

- **`bpftool prog loadall`** is the fastest verifier iteration loop — prints full verifier log with register states at each instruction. Much faster than going through the Go loader.

  ```bash
  go generate ./...
  sudo bpftool prog loadall cryptotunnel_bpfel.o /sys/fs/bpf/test 2>&1
  sudo rm -rf /sys/fs/bpf/test
  ```

- **`/proc/crypto`** — always check cipher availability before writing BPF code. Filter with `grep -B2 -A5 "ecb(aes)"`.

- **`tcpdump -X`** on the veth pair shows encrypted payloads in hex. With ECB, you can visually confirm encryption is happening (payload bytes look random) and spot the deterministic-block weakness (identical trailing blocks).
