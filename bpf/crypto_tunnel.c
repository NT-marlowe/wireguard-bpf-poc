/* //go:build ignore — keeps Go toolchain from trying to compile this */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/* TC_ACT_* are macros in <linux/pkt_cls.h>, not available via vmlinux.h */
#define TC_ACT_OK   0
#define TC_ACT_SHOT 2

char __license[] SEC("license") = "GPL";

/* ---------------------------------------------------------------------------
 * Per-CPU scratch buffer — used in later steps for encrypt/decrypt output.
 * 1500 bytes covers a standard Ethernet MTU.
 * --------------------------------------------------------------------------- */
struct scratch { __u8 data[1500]; };

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct scratch);
} scratch_map SEC(".maps");

/* ---------------------------------------------------------------------------
 * SEC("syscall") — crypto_ctx_setup
 * Stub for Step 1; will call bpf_crypto_ctx_create() in Step 2.
 * --------------------------------------------------------------------------- */
SEC("syscall")
int crypto_ctx_setup(void *ctx)
{
	return 0;
}

/* ---------------------------------------------------------------------------
 * SEC("tc") — encrypt_egress
 * Step 1: pass-through. Encryption added in Step 3.
 * --------------------------------------------------------------------------- */
SEC("tc")
int encrypt_egress(struct __sk_buff *skb)
{
	return TC_ACT_OK;
}

/* ---------------------------------------------------------------------------
 * SEC("tc") — decrypt_ingress
 * Step 1: pass-through. Decryption added in Step 5.
 * --------------------------------------------------------------------------- */
SEC("tc")
int decrypt_ingress(struct __sk_buff *skb)
{
	return TC_ACT_OK;
}
