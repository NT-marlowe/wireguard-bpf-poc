/* //go:build ignore — keeps Go toolchain from trying to compile this */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

char __license[] SEC("license") = "GPL";

// ---------------------------------------------------------------------------
// Maps
// ---------------------------------------------------------------------------

// Holds the bpf_crypto_ctx kptr shared between TC programs
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(map_flags, BPF_F_INNER_MAP); // will be replaced with kptr flag
	__type(key, __u32);
	__type(value, __u64); // placeholder, real type set via BTF
} crypto_ctx_map SEC(".maps");

// Per-CPU scratch buffer for encrypt/decrypt output (max Ethernet frame ~1500B)
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, 1500);
} scratch_map SEC(".maps");

// ---------------------------------------------------------------------------
// SEC("syscall") — crypto_ctx_setup
// Called once from user space via prog.Run() to create and store the crypto ctx
// ---------------------------------------------------------------------------
SEC("syscall")
int crypto_ctx_setup(void *ctx)
{
	return 0; // stub
}

// ---------------------------------------------------------------------------
// SEC("tc") — encrypt_egress
// ---------------------------------------------------------------------------
SEC("tc")
int encrypt_egress(struct __sk_buff *skb)
{
	return TC_ACT_OK; // pass-through stub
}

// ---------------------------------------------------------------------------
// SEC("tc") — decrypt_ingress
// ---------------------------------------------------------------------------
SEC("tc")
int decrypt_ingress(struct __sk_buff *skb)
{
	return TC_ACT_OK; // pass-through stub
}
