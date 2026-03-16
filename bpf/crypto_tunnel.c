/* //go:build ignore — keeps Go toolchain from trying to compile this */

#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

/* TC_ACT_* are macros in <linux/pkt_cls.h>, not available via vmlinux.h */
#define TC_ACT_OK 0
#define TC_ACT_SHOT 2

#define ENOENT 2
#define EEXIST 17
#define EINVAL 22

char __license[] SEC("license") = "GPL";

/* ---------------------------------------------------------------------------
 * kfunc declarations
 * ---------------------------------------------------------------------------
 */
struct bpf_crypto_ctx *
bpf_crypto_ctx_create(const struct bpf_crypto_params *params, u32 params__sz,
                      int *err) __ksym;
struct bpf_crypto_ctx *
bpf_crypto_ctx_acquire(struct bpf_crypto_ctx *ctx) __ksym;
void bpf_crypto_ctx_release(struct bpf_crypto_ctx *ctx) __ksym;
int bpf_crypto_encrypt(struct bpf_crypto_ctx *ctx, const struct bpf_dynptr *src,
                       const struct bpf_dynptr *dst,
                       const struct bpf_dynptr *iv) __ksym;
int bpf_crypto_decrypt(struct bpf_crypto_ctx *ctx, const struct bpf_dynptr *src,
                       const struct bpf_dynptr *dst,
                       const struct bpf_dynptr *iv) __ksym;

/* ---------------------------------------------------------------------------
 * Maps
 * ---------------------------------------------------------------------------
 */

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

/* Per-CPU scratch buffer: two halves for encrypt/decrypt src + dst.
 * Each half is 2048 bytes so that the & 0x7f0 mask (max 2032) fits. */
#define MAX_PAYLOAD 2048

struct scratch {
  __u8 src[MAX_PAYLOAD];
  __u8 dst[MAX_PAYLOAD];
  __u8 iv[16];
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct scratch);
} scratch_map SEC(".maps");

/* Ethernet + IP header size (no options) */
#define ETH_HLEN 14
#define IP_HLEN 20
#define HDR_LEN (ETH_HLEN + IP_HLEN)
#define ETH_P_IP 0x0800

/* Global variables set by user space before running crypto_ctx_setup */
unsigned char crypto_key[256] = {};
u32 crypto_key_len = 0;

/* Status code readable from user space after prog.Run() */
int setup_status = 0;

/* ---------------------------------------------------------------------------
 * Helpers
 * ---------------------------------------------------------------------------
 */
static inline int crypto_ctx_insert(struct bpf_crypto_ctx *ctx) {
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
 * ---------------------------------------------------------------------------
 */
SEC("syscall")
int crypto_ctx_setup(void *ctx) {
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

  __builtin_memcpy(params.algo, "cbc(aes)", 9);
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
 * Encrypts IP payload (after eth+ip headers) using cbc(aes).
 * ---------------------------------------------------------------------------
 */
SEC("tc")
int encrypt_egress(struct __sk_buff *skb) {
  struct crypto_ctx_value *v;
  struct bpf_crypto_ctx *ctx;
  struct bpf_dynptr psrc, pdst, piv;
  struct scratch *buf;
  u32 key = 0, payload_len;

  /* Only handle IPv4 */
  if (skb->protocol != bpf_htons(ETH_P_IP))
    return TC_ACT_OK;

  /* Need at least headers + 16 bytes of payload */
  if (skb->len < HDR_LEN + 16)
    return TC_ACT_OK;

  /* Get crypto context */
  v = bpf_map_lookup_elem(&crypto_ctx_map, &key);
  if (!v || !v->ctx)
    return TC_ACT_OK;
  ctx = v->ctx;

  /* Compute payload length, round down to AES block size (16).
   * The & 0x7f0 both aligns to 16 bytes AND caps at 2032, which
   * forces the verifier to see a non-negative 32-bit range.
   */
  payload_len = (skb->len - HDR_LEN) & 0x7f0;
  if (payload_len < 16)
    return TC_ACT_OK;

  /* Get scratch buffer */
  buf = bpf_map_lookup_elem(&scratch_map, &key);
  if (!buf)
    return TC_ACT_OK;

  /* Zero the IV in scratch (CBC — fixed zero IV for PoC) */
  __builtin_memset(buf->iv, 0, 16);

  /* Linearize the skb */
  if (bpf_skb_pull_data(skb, skb->len))
    return TC_ACT_OK;

  /* Copy payload into scratch src buffer */
  if (bpf_skb_load_bytes(skb, HDR_LEN, buf->src, payload_len))
    return TC_ACT_OK;

  /* Create dynptrs and encrypt with CBC IV */
  bpf_dynptr_from_mem(buf->src, payload_len, 0, &psrc);
  bpf_dynptr_from_mem(buf->dst, payload_len, 0, &pdst);
  bpf_dynptr_from_mem(buf->iv, 16, 0, &piv);

  if (bpf_crypto_encrypt(ctx, &psrc, &pdst, &piv))
    return TC_ACT_OK;

  /* Write encrypted payload back into the packet */
  if (bpf_skb_store_bytes(skb, HDR_LEN, buf->dst, payload_len,
                          BPF_F_RECOMPUTE_CSUM))
    return TC_ACT_OK;

  return TC_ACT_OK;
}

/* ---------------------------------------------------------------------------
 * SEC("tc") — decrypt_ingress
 * Decrypts IP payload (after eth+ip headers) using cbc(aes).
 * Mirror of encrypt_egress with bpf_crypto_decrypt.
 * ---------------------------------------------------------------------------
 */
SEC("tc")
int decrypt_ingress(struct __sk_buff *skb) {
  struct crypto_ctx_value *v;
  struct bpf_crypto_ctx *ctx;
  struct bpf_dynptr psrc, pdst, piv;
  struct scratch *buf;
  u32 key = 0, payload_len;

  if (skb->protocol != bpf_htons(ETH_P_IP))
    return TC_ACT_OK;

  if (skb->len < HDR_LEN + 16)
    return TC_ACT_OK;

  v = bpf_map_lookup_elem(&crypto_ctx_map, &key);
  if (!v || !v->ctx)
    return TC_ACT_OK;
  ctx = v->ctx;

  payload_len = (skb->len - HDR_LEN) & 0x7f0;
  if (payload_len < 16)
    return TC_ACT_OK;

  buf = bpf_map_lookup_elem(&scratch_map, &key);
  if (!buf)
    return TC_ACT_OK;

  /* Zero the IV in scratch (must match encrypt side) */
  __builtin_memset(buf->iv, 0, 16);

  if (bpf_skb_pull_data(skb, skb->len))
    return TC_ACT_OK;

  if (bpf_skb_load_bytes(skb, HDR_LEN, buf->src, payload_len))
    return TC_ACT_OK;

  bpf_dynptr_from_mem(buf->src, payload_len, 0, &psrc);
  bpf_dynptr_from_mem(buf->dst, payload_len, 0, &pdst);
  bpf_dynptr_from_mem(buf->iv, 16, 0, &piv);

  if (bpf_crypto_decrypt(ctx, &psrc, &pdst, &piv))
    return TC_ACT_OK;

  if (bpf_skb_store_bytes(skb, HDR_LEN, buf->dst, payload_len,
                          BPF_F_RECOMPUTE_CSUM))
    return TC_ACT_OK;

  return TC_ACT_OK;
}
