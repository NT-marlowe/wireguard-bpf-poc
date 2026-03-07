/* //go:build ignore — keeps Go toolchain from trying to compile this */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/* TC_ACT_* are macros in <linux/pkt_cls.h>, not available via vmlinux.h */
#define TC_ACT_OK   0
#define TC_ACT_SHOT 2

#define ENOENT 2
#define EEXIST 17
#define EINVAL 22

char __license[] SEC("license") = "GPL";

/* ---------------------------------------------------------------------------
 * kfunc declarations
 * --------------------------------------------------------------------------- */
struct bpf_crypto_ctx *bpf_crypto_ctx_create(const struct bpf_crypto_params *params,
					     u32 params__sz, int *err) __ksym;
struct bpf_crypto_ctx *bpf_crypto_ctx_acquire(struct bpf_crypto_ctx *ctx) __ksym;
void bpf_crypto_ctx_release(struct bpf_crypto_ctx *ctx) __ksym;
int bpf_crypto_encrypt(struct bpf_crypto_ctx *ctx, const struct bpf_dynptr *src,
		       const struct bpf_dynptr *dst, const struct bpf_dynptr *iv) __ksym;
int bpf_crypto_decrypt(struct bpf_crypto_ctx *ctx, const struct bpf_dynptr *src,
		       const struct bpf_dynptr *dst, const struct bpf_dynptr *iv) __ksym;

/* ---------------------------------------------------------------------------
 * Maps
 * --------------------------------------------------------------------------- */

/* Holds the bpf_crypto_ctx kptr, shared between syscall and TC programs */
struct crypto_ctx_value {
	struct bpf_crypto_ctx __kptr *ctx;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, int);
	__type(value, struct crypto_ctx_value);
	__uint(max_entries, 1);
} crypto_ctx_map SEC(".maps");

/* Per-CPU scratch buffer for encrypt/decrypt output (MTU-sized) */
struct scratch { __u8 data[1500]; };

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct scratch);
} scratch_map SEC(".maps");

/* Global variables set by user space before running crypto_ctx_setup */
unsigned char crypto_key[256] = {};
u32 crypto_key_len = 0;

/* Status code readable from user space after prog.Run() */
int setup_status = 0;

/* ---------------------------------------------------------------------------
 * Helpers
 * --------------------------------------------------------------------------- */
static inline int crypto_ctx_insert(struct bpf_crypto_ctx *ctx)
{
	struct crypto_ctx_value local, *v;
	struct bpf_crypto_ctx *old;
	u32 key = 0;
	int err;

	local.ctx = NULL;
	err = bpf_map_update_elem(&crypto_ctx_map, &key, &local, 0);
	if (err) {
		bpf_crypto_ctx_release(ctx);
		return err;
	}

	v = bpf_map_lookup_elem(&crypto_ctx_map, &key);
	if (!v) {
		bpf_crypto_ctx_release(ctx);
		return -ENOENT;
	}

	old = bpf_kptr_xchg(&v->ctx, ctx);
	if (old) {
		bpf_crypto_ctx_release(old);
		return -EEXIST;
	}

	return 0;
}

/* ---------------------------------------------------------------------------
 * SEC("syscall") — crypto_ctx_setup
 * Called once from user space via prog.Run(). Reads key from global vars,
 * creates a crypto context, and stores it in the map.
 * --------------------------------------------------------------------------- */
SEC("syscall")
int crypto_ctx_setup(void *ctx)
{
	struct bpf_crypto_params params = {
		.type = "skcipher",
	};
	struct bpf_crypto_ctx *cctx;
	int err;

	setup_status = 0;

	if (crypto_key_len == 0 || crypto_key_len > 256) {
		setup_status = -EINVAL;
		return 0;
	}

	__builtin_memcpy(params.algo, "ecb(aes)", 9);
	__builtin_memcpy(params.key, crypto_key, 256);
	params.key_len = crypto_key_len;
	params.authsize = 0;

	cctx = bpf_crypto_ctx_create(&params, sizeof(params), &err);
	if (!cctx) {
		setup_status = err;
		return 0;
	}

	err = crypto_ctx_insert(cctx);
	if (err && err != -EEXIST)
		setup_status = err;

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
