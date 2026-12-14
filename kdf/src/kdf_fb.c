/* Feedback-Mode KDF - SP800-108
 *
 * Copyright (C) 2016 - 2026, Stephan Mueller <smueller@chronox.de>
 *
 * License: see COPYING file in root directory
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

#include "compare.h"
#include "conv_be_le.h"
#include "ext_headers_internal.h"
#include "fips_mode.h"
#include "hash_common.h"
#include "hmac_internal.h"
#include "lc_hmac.h"
#include "lc_kdf_fb.h"
#include "lc_memset_secure.h"
#include "lc_sha256.h"
#include "ret_checkers.h"
#include "timecop.h"
#include "visibility.h"

static int lc_kdf_fb_init_nocheck(struct lc_hmac_ctx *hmac_ctx,
				  const uint8_t *key, size_t keylen);
/*
 * From
 * http://csrc.nist.gov/groups/STM/cavp/documents/KBKDF800-108/FeedbackModeNOzeroiv.zip
 */
static void lc_kdf_fb_selftest(void)
{
	LC_FIPS_RODATA_SECTION
	static const uint8_t key[] = { FIPS140_MOD(0x51),
				       0x5D,
				       0x42,
				       0x18,
				       0x50,
				       0x32,
				       0xD6,
				       0x3D,
				       0x41,
				       0x89,
				       0x23,
				       0x71,
				       0xB6,
				       0x66,
				       0xC0,
				       0xA3 };
	LC_FIPS_RODATA_SECTION
	static const uint8_t iv[] = { 0x83, 0xAE, 0xC4, 0x0E, 0xC6, 0x5F, 0xE2,
				      0x0B, 0x49, 0x4A, 0x88, 0x56, 0x1B, 0xDA,
				      0x5C, 0x69, 0x22, 0xF7, 0xBF, 0x6A, 0x4F,
				      0xD9, 0x4F, 0x19, 0x9D, 0x87, 0x84, 0xC0,
				      0xC0, 0x63, 0x6C, 0xCB };
	LC_FIPS_RODATA_SECTION
	static const uint8_t label[] = { 0x5e, 0xdb, 0xe4, 0x27, 0xd9, 0x31,
					 0x90, 0xdf, 0xac, 0x0e, 0x4b, 0x79,
					 0x0c, 0x5d, 0x77, 0xab, 0x66, 0xd6,
					 0xe9, 0xee, 0x81, 0x92, 0x7c, 0x85,
					 0x6b, 0x92, 0xbb, 0x99, 0xc2, 0x62,
					 0x35, 0xb0 };
	LC_FIPS_RODATA_SECTION
	static const uint8_t exp[] = {
		0xaa, 0xdb, 0xc2, 0xcd, 0x26, 0x97, 0xd8, 0x89, 0xfe, 0xee, 0xe8,
		0x70, 0x6a, 0x9b, 0xf7, 0xc1, 0xfe, 0xfc, 0xdd, 0x3d, 0x86, 0xe9,
		0x2a, 0xcd, 0x46, 0x5c, 0xc0, 0x8c, 0x2d, 0x69, 0x01, 0x64, 0xe2,
		0x4b, 0x6d, 0x61, 0x9f, 0x10, 0x10, 0x7a, 0xb3, 0xb1, 0x96, 0x8d,
		0xb0, 0x5a, 0x19, 0x39, 0x4f, 0x7e, 0xf3, 0x6a, 0x74, 0x06, 0x7f,
		0x8c, 0xf6, 0x01, 0x06, 0xcb, 0xa6, 0x49, 0x77, 0x8f
	};
	uint8_t act[sizeof(exp)];
	LC_HMAC_CTX_ON_STACK(hmac_ctx, lc_sha256);

	LC_SELFTEST_RUN(LC_ALG_STATUS_FB_KDF);

	if (lc_kdf_fb_init_nocheck(hmac_ctx, key, sizeof(key)))
		goto out;
	lc_kdf_fb_generate(hmac_ctx, iv, sizeof(iv), label, sizeof(label), act,
			   sizeof(act));

out:
	lc_compare_selftest(LC_ALG_STATUS_FB_KDF, act, exp, sizeof(exp),
			    "SP800-108 FB KDF");
}

LC_INTERFACE_FUNCTION(int, lc_kdf_fb_generate, struct lc_hmac_ctx *hmac_ctx,
		      const uint8_t *iv, size_t ivlen, const uint8_t *label,
		      size_t labellen, uint8_t *dst, size_t dlen)
{
	uint8_t *orig_dst = dst;
	size_t h, orig_dlen = dlen;
	uint32_t i = 1;
	int ret = 0;

	if (!hmac_ctx)
		return -EINVAL;

	if (dlen > INT_MAX)
		return -EMSGSIZE;

	h = lc_hmac_macsize(hmac_ctx);

	/* require the presence of an IV */
	if (!h || ivlen != h)
		return -EINVAL;

	/* Timecop: generated data is not sensitive for side-channels. */
	while (dlen) {
		uint32_t ibe = be_bswap32(i);

		/*
		 * Feedback mode applies to all rounds except first which uses
		 * the IV.
		 */
		if (i == 1)
			lc_hmac_update(hmac_ctx, iv, ivlen);
		else
			lc_hmac_update(hmac_ctx, dst - h, h);

		lc_hmac_update(hmac_ctx, (uint8_t *)&ibe, sizeof(uint32_t));

		if (labellen)
			lc_hmac_update(hmac_ctx, label, labellen);

		if (dlen < h) {
			uint8_t tmp[LC_SHA_MAX_SIZE_DIGEST];

			ret = lc_hmac_final_internal(hmac_ctx, tmp);
			if (!ret) {
				memcpy(dst, tmp, dlen);
				unpoison(dst, dlen);
			}
			lc_memset_secure(tmp, 0, sizeof(tmp));

			goto out;
		} else {
			CKINT(lc_hmac_final_internal(hmac_ctx, dst));
			unpoison(dst, h);
			lc_hmac_reinit(hmac_ctx);

			dlen -= h;
			dst += h;
			i++;
		}
	}

out:
	/* No partial key material is returned on error. */
	if (ret)
		lc_memset_secure(orig_dst, 0, orig_dlen);
	return ret;
}

static int lc_kdf_fb_init_nocheck(struct lc_hmac_ctx *hmac_ctx,
				  const uint8_t *key, size_t keylen)
{
	return lc_hmac_init(hmac_ctx, key, keylen);
}

LC_INTERFACE_FUNCTION(int, lc_kdf_fb_init, struct lc_hmac_ctx *hmac_ctx,
		      const uint8_t *key, size_t keylen)
{
	lc_kdf_fb_selftest();
	LC_SELFTEST_COMPLETED(LC_ALG_STATUS_FB_KDF);

	return lc_kdf_fb_init_nocheck(hmac_ctx, key, keylen);
}

LC_INTERFACE_FUNCTION(int, lc_kdf_fb, const struct lc_hash *hash,
		      const uint8_t *key, size_t keylen, const uint8_t *iv,
		      size_t ivlen, const uint8_t *label, size_t labellen,
		      uint8_t *dst, size_t dlen)
{
	int ret;
	LC_HMAC_CTX_ON_STACK(hmac_ctx, hash);

	/* Timecop: key is sensitive */
	poison(key, keylen);

	CKINT(lc_kdf_fb_init(hmac_ctx, key, keylen));
	CKINT(lc_kdf_fb_generate(hmac_ctx, iv, ivlen, label, labellen, dst,
				 dlen));

out:
	lc_hmac_zero(hmac_ctx);
	return ret;
}

LC_INTERFACE_FUNCTION(enum lc_alg_status_val, lc_kdf_fb_alg_status,
		      const struct lc_hash *hash)
{
	if (!hash)
		return lc_alg_status_unknown;

	return lc_alg_status(LC_ALG_STATUS_FB_KDF |
			     lc_hash_is_hmac_fips_eligible(hash));
}
