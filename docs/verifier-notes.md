# BPF Verifier Notes

Detailed notes on verifier errors encountered during development and how they were resolved. Useful reference for future BPF crypto work.

## Testing methodology

Compile the BPF object and test-load with bpftool to see verifier output without going through the full Go loader:

```bash
go generate ./...
sudo bpftool prog loadall cryptotunnel_bpfel.o /sys/fs/bpf/test_crypto 2>&1
sudo rm -rf /sys/fs/bpf/test_crypto
```

bpftool prints the full verifier log on failure, showing each instruction and the register state the verifier tracks.

---

## Error 1: Zero-sized read in `bpf_skb_load_bytes`

### The error

```
call bpf_skb_load_bytes#26
R4 invalid zero-sized read: u64=[0,1499]
```

### What happened

`payload_len` was computed as:

```c
payload_len = skb->len - HDR_LEN;   // could be >= 16 (we checked skb->len >= 50)
payload_len &= ~15u;                // round down to AES block size
if (payload_len > MAX_PAYLOAD)
    payload_len = MAX_PAYLOAD;
```

The verifier tracked `payload_len` after `&= ~15u` as range `[0, 1499]`. Even though we checked `skb->len >= 50` earlier (meaning `skb->len - 34 >= 16`, so after `& ~15` the result is >= 16), the verifier loses this relationship across arithmetic operations. It conservatively assumes the AND could produce 0.

### Why the verifier can't figure it out

The verifier tracks scalar ranges but doesn't maintain relational constraints across multiple operations. After `r6 += -34; r6 &= ~15`, it recalculates the range from scratch. The AND with `~15` (= `0xfffffff0`) on a value in `[-34, 0xffffffdd]` gives `[0, 0xfffffff0]` — the lower bound information from the earlier `>= 50` check is lost.

`bpf_skb_load_bytes` requires a non-zero size argument (R4). The verifier sees R4 could be 0, so it rejects the program.

### The fix

Add an explicit lower-bound check after the mask:

```c
payload_len &= ~15u;
if (payload_len < 16)      // <-- tells verifier: range is now [16, ...]
    return TC_ACT_OK;
```

---

## Error 2: Negative minimum value in `bpf_skb_load_bytes`

### The error

```
R4_w=scalar(id=3,smax=0x7ffffffffffffff0,umax=0xfffffffffffffff0,
            smax32=0x7ffffff0,umax32=0xfffffff0,
            var_off=(0x0; 0xfffffffffffffff0))
R4 min value is negative, either use unsigned or 'var &= const'
```

### What happened

After fixing Error 1 with `if (payload_len < 16)`, the compiler generated code like:

```
r6 += -34          ; skb->len - HDR_LEN (64-bit subtraction)
r2 = r6 & ~15      ; check copy for the if-statement
if r2 == 0 goto skip
r6 &= -16          ; actual payload_len update (64-bit AND with 0xfffffffffffffff0)
```

The problem: `skb->len - 34` is done in **64-bit arithmetic**. If `skb->len` is, say, `84` (a u32 zero-extended to u64), then `84 - 34 = 50` — fine. But the verifier tracks the 64-bit range conservatively. The `&= -16` (which is `& 0xfffffffffffffff0` in 64-bit) doesn't narrow the range to 32-bit values. The verifier sees `smax=0x7ffffffffffffff0` — the signed maximum is huge, and the signed minimum could be negative.

BPF helpers like `bpf_skb_load_bytes` check that the size argument (R4) is non-negative in signed 64-bit. The verifier reports the value "could be negative."

### Why the verifier can't figure it out

BPF registers are always 64-bit. When clang compiles `u32 payload_len = skb->len - HDR_LEN`, it may use 64-bit ALU instructions. The subtraction `r6 += -34` in 64-bit produces a value the verifier tracks as `smin=-34`. The subsequent `&= -16` (64-bit) doesn't fix this — it preserves the sign range.

The verifier error message hints at the fix: `'var &= const'` — use an AND mask that forces the value into a known non-negative range.

### The fix

Replace separate subtract + mask with a single operation that both aligns AND bounds:

```c
payload_len = (skb->len - HDR_LEN) & 0x7f0;
```

`0x7f0` = 2032. This mask:
1. **Aligns to 16 bytes** (low 4 bits cleared, same as `& ~15`)
2. **Caps the maximum at 2032** (only keeps bits 4–10)
3. **Forces non-negative** (result is always in `[0, 2032]` — a clean 32-bit range the verifier trusts)

After this, `if (payload_len < 16) return` gives the verifier `[16, 2032]`.

The trade-off: max payload is 2032 bytes instead of the full MTU (1466 after headers). For a PoC, this is irrelevant. For production, you'd need a different strategy (e.g., `asm volatile` barrier, or explicit 32-bit ALU instructions via `__attribute__((alu32))`).

---

## Error 3: Map value out-of-bounds access in `bpf_dynptr_from_mem`

### The error

```
invalid access to map value, value_size=3000 off=1500 size=2032
R1 min value is outside of the allowed memory range
```

### What happened

The scratch buffer struct was:

```c
struct scratch {
    __u8 src[1500];  // offset 0
    __u8 dst[1500];  // offset 1500
};
// total map value size: 3000
```

When calling `bpf_dynptr_from_mem(buf->dst, payload_len, ...)`, the verifier computes:
- R1 = map_value + 1500 (offset of `dst`)
- R2 = payload_len, max 2032
- Access: offset 1500, size 2032 → end = 3532 > 3000 (value_size)

The verifier rejects because the worst-case access exceeds the map value bounds.

### The fix

Enlarge each half to 2048 bytes (total 4096):

```c
#define MAX_PAYLOAD 2048
struct scratch {
    __u8 src[MAX_PAYLOAD];  // offset 0, size 2048
    __u8 dst[MAX_PAYLOAD];  // offset 2048, size 2048
};
```

Now: offset 2048 + max size 2032 = 4080 ≤ 4096. The verifier is satisfied. The per-CPU allocation cost is 4096 bytes × num_cpus — negligible.

---

## General lessons

1. **The verifier is conservative.** It doesn't maintain relational constraints across operations. If you derive a bound from `skb->len >= 50`, that bound is lost after `payload_len = skb->len - 34; payload_len &= ~15`. Re-assert bounds after every transformation.

2. **64-bit vs 32-bit matters.** BPF registers are 64-bit. Clang often emits 64-bit ALU even for `u32` variables. A subtraction that produces a "negative" 64-bit value (even though it's a valid u32) will be rejected. Use AND masks to force 32-bit ranges.

3. **Bound with AND, not with if-else.** `payload_len &= 0x7f0` gives the verifier a hard, trustworthy bound in one instruction. Conditional checks (`if (x > MAX) x = MAX`) work too but may generate branches that the compiler optimizes differently from what the verifier expects.

4. **Check buffer math end-to-end.** When using a struct with multiple regions in a map value, the verifier checks `offset + size ≤ value_size` for every access. Plan your buffer layout so the maximum access from any field stays in bounds.

5. **Use `bpftool prog loadall` for fast iteration.** It prints the full verifier log with register states at each instruction — much faster than going through the Go loader for each attempt.
