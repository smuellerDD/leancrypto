/*
 * Copyright (C) 2026, Stephan Mueller <smueller@chronox.de>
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

#include "lc_aes_gcm.h"
#include "test_helper_common.h"
#include "visibility.h"

/*
 * A NULL buffer with a non-zero length must be refused with -EINVAL
 * instead of being dereferenced.
 */
#define EXPECT_EINVAL(expr)                                                    \
	do {                                                                   \
		int _r = (expr);                                               \
		if (_r != -EINVAL) {                                           \
			printf("FAIL: %s returned %d\n", #expr, _r);            \
			ret++;                                                 \
		}                                                              \
	} while (0)

static int aead_null_test(void)
{
	static const uint8_t key[32] = { 1 }, iv[12] = { 2 }, aad[16] = { 3 };
	uint8_t buf[32] = { 0 }, tag[16];
	struct lc_aead_ctx *ctx = NULL;
	int ret = 0;

	if (lc_aes_gcm_alloc(&ctx))
		return 1;

	EXPECT_EINVAL(lc_aead_setkey(ctx, NULL, sizeof(key), iv, sizeof(iv)));
	EXPECT_EINVAL(lc_aead_setkey(ctx, key, sizeof(key), NULL, sizeof(iv)));
	if (lc_aead_setkey(ctx, key, sizeof(key), iv, sizeof(iv))) {
		ret = 1;
		goto out;
	}

	EXPECT_EINVAL(lc_aead_encrypt(ctx, NULL, NULL, sizeof(buf), aad,
				      sizeof(aad), tag, sizeof(tag)));
	EXPECT_EINVAL(lc_aead_encrypt(ctx, buf, buf, sizeof(buf), NULL,
				      sizeof(aad), tag, sizeof(tag)));
	EXPECT_EINVAL(lc_aead_encrypt(ctx, buf, buf, sizeof(buf), aad,
				      sizeof(aad), NULL, sizeof(tag)));
	EXPECT_EINVAL(lc_aead_decrypt(ctx, NULL, NULL, sizeof(buf), aad,
				      sizeof(aad), tag, sizeof(tag)));
	EXPECT_EINVAL(lc_aead_decrypt(ctx, buf, buf, sizeof(buf), NULL,
				      sizeof(aad), tag, sizeof(tag)));
	EXPECT_EINVAL(lc_aead_decrypt(ctx, buf, buf, sizeof(buf), aad,
				      sizeof(aad), NULL, sizeof(tag)));
	EXPECT_EINVAL(lc_aead_enc_init(ctx, NULL, sizeof(aad)));
	EXPECT_EINVAL(lc_aead_enc_update(ctx, NULL, NULL, sizeof(buf)));
	EXPECT_EINVAL(lc_aead_enc_final(ctx, NULL, sizeof(tag)));
	EXPECT_EINVAL(lc_aead_dec_init(ctx, NULL, sizeof(aad)));
	EXPECT_EINVAL(lc_aead_dec_update(ctx, NULL, NULL, sizeof(buf)));
	EXPECT_EINVAL(lc_aead_dec_final(ctx, NULL, sizeof(tag)));

	/* In-place operation with a NULL plaintext pointer is still allowed */
	if (lc_aead_setkey(ctx, key, sizeof(key), iv, sizeof(iv)) ||
	    lc_aead_encrypt(ctx, NULL, buf, sizeof(buf), aad, sizeof(aad), tag,
			    sizeof(tag))) {
		printf("FAIL: valid in-place encryption refused\n");
		ret++;
	}

out:
	lc_aead_zero_free(ctx);
	return ret;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	(void)argc;
	(void)argv;

	return aead_null_test();
}
