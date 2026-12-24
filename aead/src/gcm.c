/*
 * Copyright (C) 2025 - 2026, Stephan Mueller <smueller@chronox.de>
 *
 * License: see LICENSE file in root directory
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ALL OF
 * WHICH ARE HEREBY DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
 * USE OF THIS SOFTWARE, EVEN IF NOT ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 */
/*
 * This file is derived from https://github.com/mko-x/SharedAES-GCM/ with the
 * following license
 */
/******************************************************************************
*
* THIS SOURCE CODE IS HEREBY PLACED INTO THE PUBLIC DOMAIN FOR THE GOOD OF ALL
*
* This is a simple and straightforward implementation of AES-GCM authenticated
* encryption. The focus of this work was correctness & accuracy. It is written
* in straight 'C' without any particular focus upon optimization or speed. It
* should be endian (memory byte order) neutral since the few places that care
* are handled explicitly.
*
* This implementation of AES-GCM was created by Steven M. Gibson of GRC.com.
*
* It is intended for general purpose use, but was written in support of GRC's
* reference implementation of the SQRL (Secure Quick Reliable Login) client.
*
* See:    http://csrc.nist.gov/publications/nistpubs/800-38D/SP-800-38D.pdf
*         http://csrc.nist.gov/groups/ST/toolkit/BCM/documents/proposedmodes/
*         gcm/gcm-revised-spec.pdf
*
* NO COPYRIGHT IS CLAIMED IN THIS WORK, HOWEVER, NEITHER IS ANY WARRANTY MADE
* REGARDING ITS FITNESS FOR ANY PARTICULAR PURPOSE. USE IT AT YOUR OWN RISK.
*
*******************************************************************************/

#include "aes_c.h"
#include "../../sym/src/aes_internal.h"
#include "alignment.h"
#include "bitshift_be.h"
#include "build_bug_on.h"
#include "compare.h"
#include "cpufeatures.h"
#include "fips_mode.h"
#include "lc_aes_gcm.h"
#include "lc_memcmp_secure.h"
#include "lc_rng.h"
#include "ret_checkers.h"
#include "sym_internal.h"
#include "timecop.h"
#include "visibility.h"
#include "xor.h"

#include "asm/ARMv8/gfmul_neon.h"
#include "asm/riscv/gfmul_riscv.h"
#include "asm/X86_64/gfmul_x86_64.h"

#define AES_BLOCKSIZE 16

static int gcm_set_key_iv_nocheck(void *state, const uint8_t *key,
				  const size_t keylen, const uint8_t *iv,
				  size_t iv_len, enum lc_cpu_features feat);
static int _lc_aes_gcm_selftest(enum lc_cpu_features feat)
{
	LC_FIPS_RODATA_SECTION
	static const uint8_t aad[] = { FIPS140_MOD(0xff),
				       0x76,
				       0x28,
				       0xf6,
				       0x42,
				       0x7f,
				       0xbc,
				       0xef,
				       0x1f,
				       0x3b,
				       0x82,
				       0xb3,
				       0x74,
				       0x04,
				       0xe1,
				       0x16 };
	LC_FIPS_RODATA_SECTION
	static const uint8_t in[] = { 0xb7, 0x06, 0x19, 0x4b, 0xb0, 0xb1,
				      0x0c, 0x47, 0x4e, 0x1b, 0x2d, 0x7b,
				      0x22, 0x78, 0x22, 0x4c };
	LC_FIPS_RODATA_SECTION
	static const uint8_t key[] = { 0x7f, 0x71, 0x68, 0xa4, 0x06, 0xe7, 0xc1,
				       0xef, 0x0f, 0xd4, 0x7a, 0xc9, 0x22, 0xc5,
				       0xec, 0x5f, 0x65, 0x97, 0x65, 0xfb, 0x6a,
				       0xaa, 0x04, 0x8f, 0x70, 0x56, 0xf6, 0xc6,
				       0xb5, 0xd8, 0x51, 0x3d };
	LC_FIPS_RODATA_SECTION
	static const uint8_t iv[] = { 0xb8, 0xb5, 0xe4, 0x07, 0xad, 0xc0,
				      0xe2, 0x93, 0xe3, 0xe7, 0xe9, 0x91 };
	LC_FIPS_RODATA_SECTION
	static const uint8_t exp_ct[] = { 0x8f, 0xad, 0xa0, 0xb8, 0xe7, 0x77,
					  0xa8, 0x29, 0xca, 0x96, 0x80, 0xd3,
					  0xbf, 0x4f, 0x35, 0x74 };
	LC_FIPS_RODATA_SECTION
	static const uint8_t exp_tag[] = { 0xda, 0xca, 0x35, 0x42, 0x77,
					   0xf6, 0x33, 0x5f, 0xc8, 0xbe,
					   0xc9, 0x08, 0x86, 0xda, 0x70 };
	uint8_t act_ct[sizeof(exp_ct)] __align(sizeof(uint32_t));
	uint8_t act_tag[sizeof(exp_tag)] __align(sizeof(uint32_t));
	int ret;
	LC_AES_GCM_CTX_ON_STACK(aes_gcm);

	CKINT(gcm_set_key_iv_nocheck(aes_gcm->aead_state, key, sizeof(key), iv,
				     sizeof(iv), feat));
	CKINT(lc_aead_encrypt(aes_gcm, in, act_ct, sizeof(in), aad, sizeof(aad),
			      act_tag, sizeof(act_tag)));
	if (lc_compare_selftest(lc_aes_gcm_aead->algorithm_type, act_ct, exp_ct,
				sizeof(exp_ct),
				"AES GCM AEAD encrypt ciphertext"))
		goto out;

	if (lc_compare_selftest(lc_aes_gcm_aead->algorithm_type, act_tag,
				exp_tag, sizeof(exp_tag),
				"AES GCM AEAD encrypt tag"))
		goto out;

	lc_aead_zero(aes_gcm);

	CKINT(gcm_set_key_iv_nocheck(aes_gcm->aead_state, key, sizeof(key), iv,
				     sizeof(iv), feat));
	CKINT(lc_aead_decrypt(aes_gcm, act_ct, act_ct, sizeof(act_ct), aad,
			      sizeof(aad), act_tag, sizeof(act_tag)));
	lc_compare_selftest(lc_aes_gcm_aead->algorithm_type, act_ct, in,
			    sizeof(in), "AES GCM AEAD decrypt");

out:
	lc_aead_zero(aes_gcm);
	return ret;
}

static void lc_aes_gcm_selftest(void)
{
	int ret;

	LC_SELFTEST_RUN(lc_aes_gcm_aead->algorithm_type);

	CKINT(_lc_aes_gcm_selftest(lc_cpu_feature_available()));
#ifdef LINUX_KERNEL
	/*
	 * Also test the C fallback implementation of GHASH: in the Linux
	 * kernel, may_use_simd() can change the implementation selected by
	 * gcm_setkey() at runtime.
	 */
	CKINT(_lc_aes_gcm_selftest(LC_CPU_FEATURE_NONE));
#endif

out:
	if (ret < 0) {
		alg_status_set_result(lc_alg_status_result_failed,
				      lc_aes_gcm_aead->algorithm_type);
	}
}

/* Calculating the "GHASH"
 *
 * There are many ways of calculating the so-called GHASH in software, each with
 * a traditional size vs performance tradeoff.  The GHASH (Galois field hash) is
 * an intriguing construction which takes two 128-bit strings (also the cipher's
 * block size and the fundamental operation size for the system) and hashes them
 * into a third 128-bit result.
 *
 * Many implementation solutions have been worked out that use large precomputed
 * table lookups in place of more time consuming bit fiddling, and this approach
 * can be scaled easily upward or downward as needed to change the time/space
 * tradeoff. It's been studied extensively and there's a solid body of theory
 * and practice.  For example, without using any lookup tables an implementation
 * might obtain 119 cycles per byte throughput, whereas using a simple, though
 * large, key-specific 64 kbyte 8-bit lookup table the performance jumps to 13
 * cycles per byte.
 *
 * And Intel's processors have, since 2010, included an instruction which does
 * the entire 128x128->128 bit job in just several 64x64->128 bit pieces.
 *
 * Since SQRL is interactive, and only processing a few 128-bit blocks, I've
 * settled upon a relatively slower but appealing small-table compromise which
 * folds a bunch of not only time consuming but also bit twiddling into a simple
 * 16-entry table which is attributed to Victor Shoup's 1996 work while at
 * Bellcore: "On Fast and Provably Secure MessageAuthentication Based on
 * Universal Hashing."  See: http://www.shoup.net/papers/macs.pdf
 * See, also section 4.1 of the "gcm-revised-spec" cited above.
 */

/*
 * Constant-time helpers of the GHASH multiplier.
 *
 * The 4-bit multiplier of Shoup indexes the tables HH[] / HL[] and the
 * reduction table with nibbles that depend on the hash subkey H and on the
 * intermediate hash value. Such lookups leak the nibbles through the cache.
 * The helpers below return the same values without a memory access whose
 * address depends on a secret.
 *
 * The table of the multiples of H is linear: the entry for the index
 * (i ^ j) is the XOR of the entries for i and j. The entry for a nibble is
 * therefore the XOR of the entries 8, 4, 2 and 1 selected by the bits of
 * the nibble. The same holds for the 16 reduction constants (0x0000, 0x1c20,
 * 0x3840, 0x2460, ... 0xb5e0), which are the XOR of 0x1c20 shifted left by
 * the position of each bit set in the nibble.
 */
static inline uint64_t gcm_ct_mask(uint8_t nibble, unsigned int bit)
{
	/* All bits set if the given bit of the nibble is set, otherwise 0 */
	return (uint64_t)0 - (uint64_t)((nibble >> bit) & 1);
}

static inline void gcm_ct_htable(const struct lc_gcm_ctx *gcm_ctx,
				 uint8_t nibble, uint64_t *zh, uint64_t *zl)
{
	unsigned int bit;

	for (bit = 0; bit < 4; bit++) {
		uint64_t mask = gcm_ct_mask(nibble, bit);

		*zh ^= gcm_ctx->HH[1U << bit] & mask;
		*zl ^= gcm_ctx->HL[1U << bit] & mask;
	}
}

static inline uint64_t gcm_ct_last4(uint8_t nibble)
{
	uint64_t ret = 0;
	unsigned int bit;

	for (bit = 0; bit < 4; bit++)
		ret ^= ((uint64_t)0x1c20 << bit) & gcm_ct_mask(nibble, bit);

	return ret;
}

/**
 * GHASH
 *
 * Performs a GHASH operation on the 128-bit input vector 'x', setting
 * the 128-bit output vector to 'x' times H using our precomputed tables.
 * 'x' and 'output' are seen as elements of GCM's GF(2^128) Galois field.
 *
 * @param [in] ctx pointer to established context
 * @param [in] x pointer to 128-bit input vector
 * @param [out] output pointer to 128-bit output vector
 */
static void gcm_mult(struct lc_aes_gcm_cryptor *ctx,
		     const uint8_t x[AES_BLOCKSIZE],
		     uint8_t output[AES_BLOCKSIZE])
{
	const struct lc_gcm_ctx *gcm_ctx = &ctx->gcm_ctx;
	uint64_t zh, zl;
	int i;
	uint8_t lo, hi, rem;

	/* Accelerated GCM init */
	if (gcm_ctx->gcm_gmult_accel) {
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-align"
		/*
		 * Aligment to 64 bit is guaranteed with struct lc_gcm_ctx
		 * where .y and .buf are properly aligned. As only .y and .buf
		 * are used with the gcm_mult function, we can ignore the
		 * cast.
		 */
		gcm_ctx->gcm_gmult_accel((uint64_t *)output, gcm_ctx->HL);
#pragma GCC diagnostic pop
		return;
	}

	lo = (uint8_t)(x[15] & 0x0f);

	zh = 0;
	zl = 0;
	gcm_ct_htable(gcm_ctx, lo, &zh, &zl);

	for (i = 15; i >= 0; i--) {
		lo = (x[i] & 0x0f);
		hi = (x[i] >> 4);

		if (i != 15) {
			rem = (uint8_t)(zl & 0x0f);
			zl = (zh << 60) | (zl >> 4);
			zh = (zh >> 4);

			zh ^= gcm_ct_last4(rem) << 48;
			gcm_ct_htable(gcm_ctx, lo, &zh, &zl);
		}
		rem = (uint8_t)(zl & 0x0f);
		zl = (zh << 60) | (zl >> 4);
		zh = (zh >> 4);

		/*
		 * The nibbles rem, lo and hi depend on the hash subkey and on
		 * the intermediate hash value. They are processed without
		 * secret-dependent memory accesses, so there is no exemption
		 * from Timecop here.
		 */
		zh ^= gcm_ct_last4(rem) << 48;
		gcm_ct_htable(gcm_ctx, hi, &zh, &zl);
	}
	be64_to_ptr(output, zh);
	be64_to_ptr(output + 8, zl);
}

/*
 * GCM setkey
 *
 * This is called to set the AES-GCM key. It initializes the AES key
 * and populates the gcm context's pre-calculated HTables. The GHASH
 * implementation is selected from the CPU features feat.
 *
 */
static int gcm_setkey(struct lc_aes_gcm_cryptor *ctx, const uint8_t *key,
		      const size_t keylen, enum lc_cpu_features feat)
{
	struct lc_gcm_ctx *gcm_ctx = &ctx->gcm_ctx;
	uint64_t H[2];
	int ret, i, j;
	uint8_t h[AES_BLOCKSIZE];

	/*
	 * If no key is provided, do not attempt to set it. This check now
	 * allows the setting of the key and IV with independent calls to
	 * gcm_set_key_iv. This is needed for the Linxu kernel support.
	 */
	CKNULL(key, 0);

	CKINT(aes_check_keylen(keylen));

	memset(h, 0, sizeof(h)); /* initialize the block to encrypt */

	/*
	 * encrypt the null 128-bit block to generate a key-based value
	 * which is then used to initialize our GHASH lookup tables
	 */
	CKINT(lc_sym_init(&ctx->sym_ctx));
	CKINT(lc_sym_setkey(&ctx->sym_ctx, key, keylen));
	CKINT(lc_sym_encrypt(&ctx->sym_ctx, h, h, sizeof(h)));

	H[0] = ptr_to_be64(h);
	H[1] = ptr_to_be64(h + 8);

	/*
	 * Timecop: the hash subkey is sensitive. All values derived from it
	 * (the tables and the intermediate hash value) are tracked.
	 */
	poison(H, sizeof(H));

	/* Accelerated GCM init */
#ifdef LC_HOST_AARCH64
	if (feat & LC_CPU_FEATURE_ARM_PMULL) {
		gfmul_init_armv8((uint64_t *)gcm_ctx->HL, H);
		gcm_ctx->gcm_gmult_accel = gfmul_armv8;
		goto out;
	} else
#endif
#ifdef LC_HOST_X86_64
	if (feat & LC_CPU_FEATURE_INTEL_PCLMUL) {
		gfmu_x8664_init((uint64_t *)gcm_ctx->HL, H);
		gcm_ctx->gcm_gmult_accel = gfmu_x8664;
		goto out;
	} else
#endif
#ifdef LC_HOST_RISCV64
	if ((feat & (LC_CPU_FEATURE_RISCV_ASM_ZBC |
		     LC_CPU_FEATURE_RISCV_ASM_ZBB)) ==
	    (LC_CPU_FEATURE_RISCV_ASM_ZBC | LC_CPU_FEATURE_RISCV_ASM_ZBB)) {
		gfmul_init_riscv64_zbb((uint64_t *)gcm_ctx->HL, H);
		gcm_ctx->gcm_gmult_accel = gfmul_riscv64;
		goto out;
	} else if (feat & LC_CPU_FEATURE_RISCV_ASM_ZBC) {
		gfmul_init_riscv64((uint64_t *)gcm_ctx->HL, H);
		gcm_ctx->gcm_gmult_accel = gfmul_riscv64;
		goto out;
	} else
#endif
	{
		gcm_ctx->gcm_gmult_accel = NULL;
	}

	gcm_ctx->HL[8] = H[1]; /* 8 = 1000 corresponds to 1 in GF(2^128) */
	gcm_ctx->HH[8] = H[0];
	gcm_ctx->HH[0] = 0; /* 0 corresponds to 0 in GF(2^128) */
	gcm_ctx->HL[0] = 0;

	for (i = 4; i > 0; i >>= 1) {
		uint32_t T = (uint32_t)(H[1] & 1) * 0xe1000000U;

		H[1] = (H[0] << 63) | (H[1] >> 1);
		H[0] = (H[0] >> 1) ^ ((uint64_t)T << 32);
		gcm_ctx->HL[i] = H[1];
		gcm_ctx->HH[i] = H[0];
	}
	for (i = 2; i < AES_BLOCKSIZE; i <<= 1) {
		uint64_t *HiL = gcm_ctx->HL + i, *HiH = gcm_ctx->HH + i;

		H[0] = *HiH;
		H[1] = *HiL;

		for (j = 1; j < i; j++) {
			HiH[j] = H[0] ^ gcm_ctx->HH[j];
			HiL[j] = H[1] ^ gcm_ctx->HL[j];
		}
	}

out:
	unpoison(key, keylen);
	return ret;
}

static int gcm_setiv(struct lc_aes_gcm_cryptor *ctx, const uint8_t *iv,
		     size_t iv_len)
{
	struct lc_gcm_ctx *gcm_ctx = &ctx->gcm_ctx;
	const uint8_t *p; /* general purpose array pointer */
	uint8_t use_len =
		0; /* byte count to process, up to AES_BLOCKSIZE bytes */

	/*
	 * The IV may be NULL, which is appropriate if the gcm_generate_iv API
	 * was used.
	 */
	if (!iv)
		return 0;

	/*
	 * IV is not allowed to be larger than UINT_MAX / 8 since its length
	 * is treated in bits as 32 bit value in the be32_to_ptr below.
	 */
	if (iv_len < 4 || iv_len > (0xffffffffU >> 3))
		return -EINVAL;

	/*
	 * When a new IV is set, we start with a new encryption, thus set the
	 * AAD to zero
	 */
	gcm_ctx->aad_len = 0;
	gcm_ctx->rem_aad_inserted = 0;
	memset(gcm_ctx->buf, 0, sizeof(gcm_ctx->buf));

	/*
	 * since the context might be reused under the same key we zero the
	 * working buffers for this next new process
	 */
	memset(gcm_ctx->y, 0, sizeof(gcm_ctx->y));
	gcm_ctx->len = 0;

	if (iv_len == 12) { /* GCM natively uses a 12-byte, 96-bit IV */
		/* copy the IV to the top of the 'y' buff */
		memcpy(gcm_ctx->y, iv, iv_len);
		/* start "counting" from 1 (not 0) */
		gcm_ctx->y[15] = 1;
	} else {
		/* XOR source built from provided IV if len != AES_BLOCKSIZE */
		uint8_t work_buf[AES_BLOCKSIZE];

		/*
		 * maximum IV length check per NIST recommendation
		 *
		 * The pragma is needed as otherwise the compiler will issue
		 * a warning that the iv_len check is always false (which is
		 * correct and should be gated with the sizeof(iv_len) before).
		 */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wtype-limits"
		if (sizeof(iv_len) > 4 &&
		    iv_len > ((1ULL << 32) - 1) * AES_BLOCKSIZE - AES_BLOCKSIZE)
			return -EOVERFLOW;
#pragma GCC diagnostic pop

		/*
		 * if we don't have a 12-byte IV, we GHASH whatever we've been
		 * given
		 */

		/* clear the working buffer */
		memset(work_buf, 0, 12);

		be32_to_ptr(work_buf + 12, (uint32_t)(iv_len * 8));

		p = iv;
		while (iv_len > 0) {
			use_len = (iv_len < AES_BLOCKSIZE) ? (uint8_t)iv_len :
							     AES_BLOCKSIZE;

			xor_64(gcm_ctx->y, p, use_len);

			gcm_mult(ctx, gcm_ctx->y, gcm_ctx->y);
			iv_len -= use_len;
			p += use_len;
		}

		xor_64(gcm_ctx->y, work_buf, sizeof(work_buf));

		gcm_mult(ctx, gcm_ctx->y, gcm_ctx->y);

		lc_memset_secure(work_buf, 0, sizeof(work_buf));
	}

	return lc_sym_encrypt(&ctx->sym_ctx, gcm_ctx->y, gcm_ctx->base_ectr,
			      sizeof(gcm_ctx->y));
}

static int gcm_set_key_iv_nocheck(void *state, const uint8_t *key,
				  const size_t keylen, const uint8_t *iv,
				  size_t iv_len, enum lc_cpu_features feat)
{
	struct lc_aes_gcm_cryptor *ctx = state;
	int ret = 0;

	/* A new key needs a new IV */
	if (key)
		ctx->gcm_ctx.iv_set = 0;

	CKINT(gcm_setkey(ctx, key, keylen, feat));
	CKINT(gcm_setiv(ctx, iv, iv_len));
	if (iv)
		ctx->gcm_ctx.iv_set = 1;

out:
	return ret;
}

static int gcm_set_key_iv(void *state, const uint8_t *key, const size_t keylen,
			  const uint8_t *iv, size_t iv_len)
{
	struct lc_aes_gcm_cryptor *ctx = state;
	struct lc_gcm_ctx *gcm_ctx;
	int ret = 0;

	CKNULL(ctx, -EINVAL);
	/* SP800-38D: an IV length without an IV is malformed input */
	CKRET(!iv && iv_len, -EINVAL);
	gcm_ctx = &ctx->gcm_ctx;

	/*
	 * Verification that the CTX size in LC_AES_GCM_CTX_ON_STACK is
	 * sufficient.
	 */
	BUILD_BUG_ON(LC_AES_AESNI_MAX_BLOCK_SIZE < LC_AES_ARMCE_MAX_BLOCK_SIZE);
	BUILD_BUG_ON(LC_AES_AESNI_MAX_BLOCK_SIZE <
		     LC_AES_RISCV64_MAX_BLOCK_SIZE);
	BUILD_BUG_ON(LC_AES_AESNI_MAX_BLOCK_SIZE < LC_AES_C_MAX_BLOCK_SIZE);

	lc_aes_gcm_selftest();
	LC_SELFTEST_COMPLETED(lc_aes_gcm_aead->algorithm_type);

	gcm_ctx->external_iv = (iv) ? 1 : 0;

	CKINT(gcm_set_key_iv_nocheck(ctx, key, keylen, iv, iv_len,
				     lc_cpu_feature_available()));

out:
	return ret;
}

/*
 * GCM start
 *
 * Given a user-provided GCM context, this initializes it, sets the encryption
 * mode, and preprocesses the initialization vector and additional AEAD data.
 *
 * This function allows to be invoked multiple times to insert the AAD. The
 * individual AAD chunks do not need to be multiples of AES blocks.
 */
static int gcm_aad(void *state, const uint8_t *aad, size_t aad_len)
{
	struct lc_aes_gcm_cryptor *ctx = state;
	struct lc_gcm_ctx *gcm_ctx;
	const uint8_t *p; /* general purpose array pointer */
	uint8_t use_len, rem_aad;

	if (!ctx)
		return -EINVAL;
	/* AAD on an unkeyed context is refused, not taken */
	if (!lc_sym_ctx_has_key(&ctx->sym_ctx))
		return -ENOKEY;

	gcm_ctx = &ctx->gcm_ctx;
	rem_aad = gcm_ctx->aad_len & (AES_BLOCKSIZE - 1);

	/*
	 * Do not re-initialize gcm_ctx.aad_len and gcm_ctx.buf as this call
	 * may be invoked multiple times if we have split AAD.
	 */

	/* Add the AAD to existing AAD */
	gcm_ctx->aad_len += aad_len;
	p = aad;

	while (aad_len > 0) {
		use_len = (aad_len < (size_t)(AES_BLOCKSIZE - rem_aad) ?
				   (uint8_t)aad_len :
				   (AES_BLOCKSIZE - rem_aad));

		xor_64(gcm_ctx->buf + rem_aad, p, use_len);

		/*
		 * Only handle full blocks consisting of the previous remaining
		 * and the current part at this time - the enc/dec must
		 * handle the final non-aligned block.
		 */
		if (!((rem_aad + use_len) & (AES_BLOCKSIZE - 1)))
			gcm_mult(ctx, gcm_ctx->buf, gcm_ctx->buf);

		aad_len -= use_len;
		p += use_len;
		rem_aad = 0;
	}

	return 0;
}

static void gcm_finalize_aad(struct lc_aes_gcm_cryptor *ctx)
{
	struct lc_gcm_ctx *gcm_ctx = &ctx->gcm_ctx;

	/* Finalize the AAD processing */
	if (!gcm_ctx->rem_aad_inserted) {
		uint8_t rem_aad = gcm_ctx->aad_len & (AES_BLOCKSIZE - 1);

		if (rem_aad) {
			gcm_mult(ctx, gcm_ctx->buf, gcm_ctx->buf);
			gcm_ctx->rem_aad_inserted = 1;
		}
	}
}

/*
 * GCM update
 *
 * This is called once or more to process bulk plaintext or ciphertext data.
 * We give this some number of bytes of input and it returns the same number
 * of output bytes. If called multiple times (which is fine) all but the final
 * invocation MUST be called with length mod AES_BLOCKSIZE == 0. (Only the final
 * call can have a partial block length of < 128 bits.)
 */
/*
 * SP800-38D: the decryption needs the IV of the message. A key set without an
 * IV leaves no IV: the decryption is refused instead of using a zero IV.
 */
static inline int gcm_dec_iv_set(const struct lc_gcm_ctx *gcm_ctx)
{
	return gcm_ctx->iv_set;
}

static int gcm_enc_update(void *state, const uint8_t *plaintext,
			  uint8_t *ciphertext, size_t datalen)
{
	struct lc_aes_gcm_cryptor *ctx = state;
	struct lc_gcm_ctx *gcm_ctx;
	uint8_t use_len, i, non_align;
	int ret = 0;

	/*
	 * In FIPS mode, only the internal IV generation is allowed where the
	 * IV is generated and set by lc_aes_gcm_generate_iv.
	 */
	if (!ctx || (fips140_mode_enabled() && ctx->gcm_ctx.external_iv)) {
		lc_memset_secure(ciphertext, 0, datalen);
		return -EINVAL;
	}
	if (!lc_sym_ctx_has_key(&ctx->sym_ctx)) {
		lc_memset_secure(ciphertext, 0, datalen);
		return -ENOKEY;
	}

	gcm_finalize_aad(ctx);

	gcm_ctx = &ctx->gcm_ctx;
	non_align = gcm_ctx->len & (AES_BLOCKSIZE - 1);

	/* bump the GCM context's running length count */
	gcm_ctx->len += datalen;

	/*
	 * SP800-38D requires that the maximum encryption is 2^32 - 1 AES blocks
	 */
	if (gcm_ctx->len > ((1ULL << 32) - 1) * AES_BLOCKSIZE) {
		/* clear out the destination buffer */
		lc_memset_secure(ciphertext, 0, datalen);
		return -EOVERFLOW;
	}

	while (datalen > 0) {
		use_len = (datalen < AES_BLOCKSIZE) ? (uint8_t)datalen :
						      AES_BLOCKSIZE;

		/* clamp the datalen to process at AES_BLOCKSIZE bytes */
		if (non_align) {
			if (use_len + non_align > AES_BLOCKSIZE)
				use_len = AES_BLOCKSIZE - non_align;

			xor_64_3(ciphertext, gcm_ctx->ectr + non_align,
				 plaintext, use_len);
			xor_64(gcm_ctx->buf + non_align, ciphertext,
			       use_len);

			if (use_len + non_align == AES_BLOCKSIZE) {
				gcm_mult(ctx, gcm_ctx->buf,
					 gcm_ctx->buf);
			}

			/* Ciphertext is not sensitive any more */
			unpoison(ciphertext, use_len);

			datalen -= use_len;
			plaintext += use_len;
			ciphertext += use_len;
			non_align = 0;

			continue;
		}

		/* increment the context's 128-bit IV||Counter 'y' vector */
		for (i = AES_BLOCKSIZE; i > 12; i--)
			if (++gcm_ctx->y[i - 1] != 0)
				break;

		/* encrypt the context's 'y' vector under the established key */
		CKINT(lc_sym_encrypt(&ctx->sym_ctx, gcm_ctx->y, gcm_ctx->ectr,
				     sizeof(gcm_ctx->y)));

		/*
		 * XOR the cipher's ouptut vector (ectr) with our plaintext
		 */
		xor_64_3(ciphertext, gcm_ctx->ectr, plaintext, use_len);

		/*
		 * now we mix in our data into the authentication hash.
		 * if we're ENcrypting we XOR in the post-XOR (output)
		 * results, but if we're DEcrypting we XOR in the plaintext data
		 */
		xor_64(gcm_ctx->buf, ciphertext, use_len);

		/* perform a GHASH operation */
		if (use_len == AES_BLOCKSIZE)
			gcm_mult(ctx, gcm_ctx->buf, gcm_ctx->buf);

		/* Ciphertext is not sensitive any more */
		unpoison(ciphertext, use_len);

		datalen -= use_len; // drop the remaining byte count to process
		plaintext += use_len; // bump our input pointer forward
		ciphertext += use_len; // bump our output pointer forward
	}

out:
	return ret;
}

static int gcm_dec_update(void *state, const uint8_t *ciphertext,
			  uint8_t *plaintext, size_t datalen)
{
	struct lc_aes_gcm_cryptor *ctx = state;
	struct lc_gcm_ctx *gcm_ctx;
	uint8_t use_len, i, non_align;
	int ret = 0;

	if (!ctx) {
		lc_memset_secure(plaintext, 0, datalen);
		return -EINVAL;
	}
	if (!lc_sym_ctx_has_key(&ctx->sym_ctx)) {
		lc_memset_secure(plaintext, 0, datalen);
		return -ENOKEY;
	}
	if (!gcm_dec_iv_set(&ctx->gcm_ctx)) {
		lc_memset_secure(plaintext, 0, datalen);
		return -EINVAL;
	}

	gcm_finalize_aad(ctx);

	gcm_ctx = &ctx->gcm_ctx;
	non_align = gcm_ctx->len & (AES_BLOCKSIZE - 1);

	/* bump the GCM context's running length count */
	gcm_ctx->len += datalen;

	/*
	 * SP800-38D requires that the maximum encryption is 2^32 - 1 AES blocks
	 */
	if (gcm_ctx->len > ((1ULL << 32) - 1) * AES_BLOCKSIZE) {
		/* clear out the destination buffer */
		lc_memset_secure(plaintext, 0, datalen);
		return -EOVERFLOW;
	}

	while (datalen > 0) {
		// clamp the datalen to process at AES_BLOCKSIZE bytes
		use_len = (datalen < AES_BLOCKSIZE) ? (uint8_t)datalen :
						      AES_BLOCKSIZE;

		/* clamp the datalen to process at AES_BLOCKSIZE bytes */
		if (non_align) {
			if (use_len + non_align > AES_BLOCKSIZE)
				use_len = AES_BLOCKSIZE - non_align;

			xor_64(gcm_ctx->buf + non_align, ciphertext,
			       use_len);
			xor_64_3(plaintext, gcm_ctx->ectr + non_align,
				 ciphertext, use_len);

			if (use_len + non_align == AES_BLOCKSIZE) {
				gcm_mult(ctx, gcm_ctx->buf,
					 gcm_ctx->buf);
			}

			/* Plaintext is not sensitive any more */
			unpoison(plaintext, use_len);

			datalen -= use_len;
			plaintext += use_len;
			ciphertext += use_len;
			non_align = 0;

			continue;
		}

		/* increment the context's 128-bit IV||Counter 'y' vector */
		for (i = 16; i > 12; i--)
			if (++gcm_ctx->y[i - 1] != 0)
				break;

		/* encrypt the context's 'y' vector under the established key */
		CKINT(lc_sym_encrypt(&ctx->sym_ctx, gcm_ctx->y, gcm_ctx->ectr,
				     sizeof(gcm_ctx->y)));

		/*
		 * but if we're DEcrypting we XOR in the ciphertext
		 * data first, i.e. before saving to ouput data,
		 * otherwise if the ciphertext and plaintext buffer are
		 * the same (inplace decryption) we would not get the
		 * correct auth tag
		 */
		xor_64(gcm_ctx->buf, ciphertext, use_len);

		/*
		 * XOR the cipher's ouptut vector (ectr) with our ciphertext
		 */
		xor_64_3(plaintext, gcm_ctx->ectr, ciphertext, use_len);

		/* perform a GHASH operation */
		if (use_len == AES_BLOCKSIZE)
			gcm_mult(ctx, gcm_ctx->buf, gcm_ctx->buf);

		/* Plaintext is not sensitive any more */
		unpoison(plaintext, use_len);

		datalen -= use_len; // drop the remaining byte count to process
		ciphertext += use_len; // bump our input pointer forward
		plaintext += use_len; // bump our plaintext pointer forward
	}

out:
	return ret;
}

/*
 * GCM finish
 *
 * This is called once after all calls to GCM_UPDATE to finalize the GCM.
 * It performs the final GHASH to produce the resulting authentication TAG.
 */
static int gcm_compute_tag(struct lc_aes_gcm_cryptor *ctx, uint8_t *tag,
			   size_t tag_len)
{
	struct lc_gcm_ctx *gcm_ctx;
	uint64_t orig_len, orig_aad_len;
	unsigned int min_taglen = 32 / 8;

	/* The Linxu kernel wants 32 bit tag sizes */
	if (fips140_mode_enabled())
		min_taglen = 64 / 8;

	/* Enforce minimum tag size of 64 bits. */
	if (!ctx || (tag_len < min_taglen || tag_len > AES_BLOCKSIZE)) {
		lc_memset_secure(tag, 0, tag_len);
		return -EINVAL;
	}

	/* AAD-only input never reaches the cipher: check the key here too. */
	if (!lc_sym_ctx_has_key(&ctx->sym_ctx)) {
		lc_memset_secure(tag, 0, tag_len);
		return -ENOKEY;
	}

	gcm_finalize_aad(ctx);

	gcm_ctx = &ctx->gcm_ctx;
	orig_len = gcm_ctx->len * 8;
	orig_aad_len = gcm_ctx->aad_len * 8;

	if (gcm_ctx->len & (AES_BLOCKSIZE - 1))
		gcm_mult(ctx, gcm_ctx->buf, gcm_ctx->buf);

	memcpy(tag, gcm_ctx->base_ectr, tag_len);

	if (orig_len || orig_aad_len) {
		uint8_t work_buf[AES_BLOCKSIZE];

		memset(work_buf, 0, AES_BLOCKSIZE);

		be64_to_ptr(work_buf, orig_aad_len);
		be64_to_ptr(work_buf + 8, orig_len);

		xor_64(gcm_ctx->buf, work_buf, AES_BLOCKSIZE);

		gcm_mult(ctx, gcm_ctx->buf, gcm_ctx->buf);

		xor_64(tag, gcm_ctx->buf, tag_len);
	}

	/* Tag is not sensitive any more */
	unpoison(tag, tag_len);

	return 0;
}

static int gcm_enc_final(void *state, uint8_t *tag, size_t tag_len)
{
	struct lc_aes_gcm_cryptor *ctx = state;

	/*
	 * In FIPS mode, only the internal IV generation is allowed where the IV
	 * is generated and set by lc_aes_gcm_generate_iv. This only applies
	 * to encryption: the decryptor always receives the IV from the sender.
	*/
	if (!ctx || (fips140_mode_enabled() && ctx->gcm_ctx.external_iv)) {
		lc_memset_secure(tag, 0, tag_len);
		return -EINVAL;
	}

	return gcm_compute_tag(ctx, tag, tag_len);
}

/*
 * GCM_AUTH_DECRYPT
 *
 * This DECRYPTS a user-provided data buffer with optional associated data.
 * It then verifies a user-supplied authentication tag against the tag just
 * re-created during decryption to verify that the data has not been altered.
 *
 * This function calls GCM_CRYPT_AND_TAG (above) to perform the decryption
 * and authentication tag generation.
 */
static int gcm_dec_final(void *state, const uint8_t *tag, size_t taglen)
{
	/* the tag generated and returned by decryption */
	uint8_t check_tag[AES_BLOCKSIZE] __align(8);
	struct lc_aes_gcm_cryptor *ctx = state;
	int ret = 0;

	CKNULL(ctx, -EINVAL);
	CKRET(taglen > sizeof(check_tag), -EINVAL);
	CKRET(!lc_sym_ctx_has_key(&ctx->sym_ctx), -ENOKEY);
	CKRET(!gcm_dec_iv_set(&ctx->gcm_ctx), -EINVAL);

	CKINT(gcm_compute_tag(ctx, check_tag, taglen));

	/* now we verify the authentication tag in 'constant time' */
	CKRET_HARDENED(lc_memcmp_secure(tag, taglen, check_tag, taglen),
		       -EBADMSG);

out:
	lc_memset_secure(check_tag, 0, sizeof(check_tag));
	return ret;
}

static int gcm_encrypt(void *state, const uint8_t *plaintext,
		       uint8_t *ciphertext, size_t datalen, const uint8_t *aad,
		       size_t aadlen, uint8_t *tag, size_t taglen)
{
	int ret;

	CKINT(gcm_aad(state, aad, aadlen));
	CKINT(gcm_enc_update(state, plaintext, ciphertext, datalen));
	CKINT(gcm_enc_final(state, tag, taglen));

out:
	return ret;
}

static int gcm_decrypt(void *state, const uint8_t *ciphertext,
		       uint8_t *plaintext, size_t datalen, const uint8_t *aad,
		       size_t aadlen, const uint8_t *tag, size_t taglen)
{
	int ret;

	CKINT(gcm_aad(state, aad, aadlen));
	CKINT(gcm_dec_update(state, ciphertext, plaintext, datalen));
	CKINT(gcm_dec_final(state, tag, taglen));

out:
	return ret;
}

/*
 * GCM_ZERO_CTX
 *
 * The GCM context contains both the GCM context and the AES context.
 * This includes keying and key-related material which is security-
 * sensitive, so it MUST be zeroed after use. This function does that.
 */
static void gcm_zero_ctx(void *state)
{
	struct lc_aes_gcm_cryptor *ctx = state;

	/* zero the context originally provided to us */
	lc_memset_secure(&ctx->gcm_ctx, 0, sizeof(struct lc_gcm_ctx));
	lc_sym_zero(&ctx->sym_ctx);
}

LC_INTERFACE_FUNCTION(int, lc_aes_gcm_alloc, struct lc_aead_ctx **ctx)
{
	struct lc_aead_ctx *tmp = NULL;
	int ret;

	ret = lc_alloc_aligned((void **)&tmp, LC_SYM_COMMON_ALIGNMENT,
			       LC_AES_GCM_CTX_SIZE);
	if (ret)
		return ret;

	LC_AES_GCM_SET_CTX(tmp);

	*ctx = tmp;

	return 0;
}

LC_INTERFACE_FUNCTION(int, lc_aes_gcm_generate_iv, struct lc_aead_ctx *ctx,
		      const uint8_t *fixed_field, size_t fixed_field_len,
		      uint8_t *iv, size_t ivlen, enum lc_aes_gcm_iv_type type)
{
	struct lc_aes_gcm_cryptor *gcm_ctx;
	int ret = 0;

	CKNULL(ctx, -EINVAL);
	CKNULL(iv, -EINVAL);
	/* Only a GCM context holds the state used below */
	CKRET(ctx->aead != lc_aes_gcm_aead, -EINVAL);
	CKRET(!ctx->keylen, -ENOKEY);

	CKRET(ivlen < 12, -EINVAL);

	CKRET(fixed_field_len >= ivlen, -EINVAL);

	CKNULL(ctx->aead_state, -EINVAL);

	switch (type) {
	case lc_aes_gcm_iv_generate_new:
		if (fixed_field_len && fips140_mode_enabled())
			return -EINVAL;

		if (fixed_field && fixed_field != iv)
			memcpy(iv, fixed_field, fixed_field_len);

		CKINT(lc_rng_generate(lc_seeded_rng, NULL, 0,
				      iv + fixed_field_len,
				      ivlen - fixed_field_len));
		break;
	default:
		ret = -EINVAL;
		goto out;
	}

	gcm_ctx = ctx->aead_state;
	CKINT(gcm_setkey(gcm_ctx, ctx->key, ctx->keylen,
			 lc_cpu_feature_available()));
	CKINT(gcm_setiv(gcm_ctx, iv, ivlen));
	gcm_ctx->gcm_ctx.iv_set = 1;

out:
	return ret;
}

static const struct lc_aead _lc_aes_gcm_aead = {
	.setkey = gcm_set_key_iv,
	.encrypt = gcm_encrypt,
	.enc_init = gcm_aad,
	.enc_update = gcm_enc_update,
	.enc_final = gcm_enc_final,
	.decrypt = gcm_decrypt,
	.dec_init = gcm_aad,
	.dec_update = gcm_dec_update,
	.dec_final = gcm_dec_final,
	.zero = gcm_zero_ctx,
	.algorithm_type = LC_ALG_STATUS_AES_GCM
};
LC_INTERFACE_SYMBOL(const struct lc_aead *,
		    lc_aes_gcm_aead) = &_lc_aes_gcm_aead;
