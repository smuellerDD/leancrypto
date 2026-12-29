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

#include "lc_aes.h"
#include "lc_sym.h"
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

static int sym_null_test(void)
{
	static const uint8_t key[32] = { 1 };
	uint8_t iv[16] = { 2 }, buf[32] = { 0 };
	struct lc_sym_ctx *ctx = NULL;
	int ret = 0;

	if (lc_sym_alloc(lc_aes_cbc, &ctx))
		return 1;

	lc_sym_init(ctx);
	EXPECT_EINVAL(lc_sym_setkey(ctx, NULL, sizeof(key)));
	if (lc_sym_setkey(ctx, key, sizeof(key))) {
		ret = 1;
		goto out;
	}
	EXPECT_EINVAL(lc_sym_setiv(ctx, NULL, sizeof(iv)));
	if (lc_sym_setiv(ctx, iv, sizeof(iv))) {
		ret = 1;
		goto out;
	}
	EXPECT_EINVAL(lc_sym_getiv(ctx, NULL, sizeof(iv)));
	EXPECT_EINVAL(lc_sym_encrypt(ctx, NULL, buf, sizeof(buf)));
	EXPECT_EINVAL(lc_sym_encrypt(ctx, buf, NULL, sizeof(buf)));
	EXPECT_EINVAL(lc_sym_decrypt(ctx, NULL, buf, sizeof(buf)));
	EXPECT_EINVAL(lc_sym_decrypt(ctx, buf, NULL, sizeof(buf)));
	EXPECT_EINVAL(lc_sym_encrypt_iv(ctx, buf, buf, sizeof(buf), NULL,
					sizeof(iv)));
	EXPECT_EINVAL(lc_sym_decrypt_iv(ctx, buf, buf, sizeof(buf), NULL,
					sizeof(iv)));
	EXPECT_EINVAL(lc_sym_init_iv(ctx, NULL, sizeof(iv)));

	/* Valid use still works */
	if (lc_sym_encrypt(ctx, buf, buf, sizeof(buf))) {
		printf("FAIL: valid encryption refused\n");
		ret++;
	}

out:
	lc_sym_zero_free(ctx);
	return ret;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	(void)argc;
	(void)argv;

	return sym_null_test();
}
