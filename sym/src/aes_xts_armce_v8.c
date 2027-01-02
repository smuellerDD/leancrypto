/*
 * Copyright (C) 2023 - 2026, Stephan Mueller <smueller@chronox.de>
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

#include "aes_armce.h"
#include "aes_internal.h"
#include "asm/ARMv8/aes_armv8_ce.h"
#include "compare.h"
#include "ext_headers_arm.h"
#include "fips_mode.h"
#include "lc_memcmp_secure.h"
#include "lc_sym.h"
#include "mode_xts.h"
#include "ret_checkers.h"
#include "timecop.h"
#include "visibility.h"
#include "xor.h"

struct lc_sym_state {
	struct aes_v8_block_ctx enc_block_ctx;
	struct aes_v8_block_ctx dec_block_ctx;
	struct aes_v8_block_ctx tweak_ctx;
	union lc_xts_tweak tweak;
	unsigned int iv_set : 1;
};

#define LC_AES_ARMV8_XTS_BLOCK_SIZE sizeof(struct lc_sym_state)

static int aes_armce_xts_has_key(const struct lc_sym_state *ctx);

static int aes_armce_xts_encrypt_iv(const struct lc_sym_state *ctx,
				    const uint8_t *in, uint8_t *out, size_t len,
				    uint8_t *iv, size_t ivlen)
{
	size_t rounded_len = len & ~(AES_BLOCKLEN - 1);

	if (!ctx || ivlen != AES_BLOCKLEN)
		return -EINVAL;

	/* We must have 128 bits input data or more */
	if (rounded_len < AES_BLOCKLEN)
		return -EINVAL;

	LC_NEON_ENABLE;
	aes_v8_xts_encrypt(in, out, len, &ctx->enc_block_ctx, &ctx->tweak_ctx,
			   iv);
	LC_NEON_DISABLE;

	/* Timecop: output is not sensitive regarding side-channels. */
	unpoison(out, len);

	return 0;
}

static int aes_armce_xts_encrypt(struct lc_sym_state *ctx, const uint8_t *in,
				 uint8_t *out, size_t len)
{
	if (!ctx || !ctx->iv_set)
		return -EINVAL;
	return aes_armce_xts_encrypt_iv(ctx, in, out, len, ctx->tweak.b,
					sizeof(ctx->tweak.b));
}

static int aes_armce_xts_decrypt_iv(const struct lc_sym_state *ctx,
				    const uint8_t *in, uint8_t *out, size_t len,
				    uint8_t *iv, size_t ivlen)
{
	size_t rounded_len = len & ~(AES_BLOCKLEN - 1);

	if (!ctx || ivlen != AES_BLOCKLEN)
		return -EINVAL;

	/* We must have 128 bits input data or more */
	if (rounded_len < AES_BLOCKLEN)
		return -EINVAL;

	LC_NEON_ENABLE;
	aes_v8_xts_decrypt(in, out, len, &ctx->dec_block_ctx, &ctx->tweak_ctx,
			   iv);
	LC_NEON_DISABLE;

	/* Timecop: output is not sensitive regarding side-channels. */
	unpoison(out, len);

	return 0;
}

static int aes_armce_xts_decrypt(struct lc_sym_state *ctx, const uint8_t *in,
				 uint8_t *out, size_t len)
{
	if (!ctx || !ctx->iv_set)
		return -EINVAL;
	return aes_armce_xts_decrypt_iv(ctx, in, out, len, ctx->tweak.b,
					sizeof(ctx->tweak.b));
}

static int aes_armce_xts_init_nocheck(struct lc_sym_state *ctx)
{
	(void)ctx;
	return 0;
}

static int aes_armce_xts_init(struct lc_sym_state *ctx)
{
	(void)ctx;

	mode_xts_selftest(lc_aes_xts_armce);
	LC_SELFTEST_COMPLETED(LC_ALG_STATUS_AES_XTS);

	return 0;
}

static int aes_armce_xts_setkey(struct lc_sym_state *ctx, const uint8_t *key,
				size_t keylen)
{
	size_t one_keylen;
	int ret;

	if (!ctx)
		return -EINVAL;

	/* A new key needs a new tweak value */
	lc_memset_secure(ctx->tweak.b, 0, sizeof(ctx->tweak.b));
	ctx->iv_set = 0;

	one_keylen = keylen >> 1;

	ret = aes_check_keylen(one_keylen);
	if (ret)
		return ret;

	/* Reject XTS key where both parts are identical */
	if (fips140_mode_enabled() &&
	    !lc_memcmp_secure(key, one_keylen, key + one_keylen, one_keylen))
		return -ENOKEY;

	/* Timecop: key is sensitive. */
	poison(key, keylen);

	LC_NEON_ENABLE;
	CKINT(aes_v8_set_encrypt_key(key, (unsigned int)(one_keylen << 3),
				     &ctx->enc_block_ctx));
	CKINT(aes_v8_set_decrypt_key(key, (unsigned int)(one_keylen << 3),
				     &ctx->dec_block_ctx));
	CKINT(aes_v8_set_encrypt_key(key + one_keylen,
				     (unsigned int)(one_keylen << 3),
				     &ctx->tweak_ctx));

out:
	LC_NEON_DISABLE;
	unpoison(key, keylen);
	return ret;
}

static int aes_armce_xts_init_iv(const struct lc_sym_state *ctx, uint8_t *iv,
				 size_t ivlen)
{
	if (!ctx || ivlen != AES_BLOCKLEN)
		return -EINVAL;

	/* The tweak value is encrypted with Key_2: no key, no tweak */
	if (!aes_armce_xts_has_key(ctx))
		return -ENOKEY;

	LC_NEON_ENABLE;
	aes_v8_encrypt(iv, iv, &ctx->tweak_ctx);
	LC_NEON_DISABLE;

	return 0;
}

static int aes_armce_xts_setiv(struct lc_sym_state *ctx, const uint8_t *iv,
			       size_t ivlen)
{
	if (!ctx || ivlen != AES_BLOCKLEN)
		return -EINVAL;

	/* The tweak value is encrypted with Key_2: no key, no tweak */
	if (!aes_armce_xts_has_key(ctx))
		return -ENOKEY;

	memcpy(ctx->tweak.b, iv, AES_BLOCKLEN);
	LC_NEON_ENABLE;
	aes_v8_encrypt(ctx->tweak.b, ctx->tweak.b, &ctx->tweak_ctx);
	LC_NEON_DISABLE;

	ctx->iv_set = 1;

	return 0;
}

static int aes_armce_xts_getiv(const struct lc_sym_state *ctx, uint8_t *iv,
			       size_t ivlen)
{
	if (!ctx || !iv || ivlen != AES_BLOCKLEN)
		return -EINVAL;

	memcpy(iv, ctx->tweak.b, AES_BLOCKLEN);
	unpoison(iv, AES_BLOCKLEN);
	return 0;
}

static int aes_armce_xts_has_key(const struct lc_sym_state *ctx)
{
	return ctx && ctx->enc_block_ctx.rounds && ctx->dec_block_ctx.rounds &&
	       ctx->tweak_ctx.rounds;
}

static const struct lc_sym _lc_aes_xts_armce = {
	.init = aes_armce_xts_init,
	.init_nocheck = aes_armce_xts_init_nocheck,
	.setkey = aes_armce_xts_setkey,
	.setiv = aes_armce_xts_setiv,
	.getiv = aes_armce_xts_getiv,
	.encrypt = aes_armce_xts_encrypt,
	.decrypt = aes_armce_xts_decrypt,

	.init_iv = aes_armce_xts_init_iv,
	.encrypt_iv = aes_armce_xts_encrypt_iv,
	.decrypt_iv = aes_armce_xts_decrypt_iv,

	.statesize = LC_AES_ARMV8_XTS_BLOCK_SIZE,
	.blocksize = AES_BLOCKLEN,
	.algorithm_type = LC_ALG_STATUS_AES_XTS,
	.has_key = aes_armce_xts_has_key,
};
LC_INTERFACE_SYMBOL(const struct lc_sym *,
		    lc_aes_xts_armce) = &_lc_aes_xts_armce;
