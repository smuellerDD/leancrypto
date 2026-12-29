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

#include "lc_hash_drbg.h"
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

static int drbg_null_test(void)
{
	static const uint8_t seed[48] = { 1 };
	uint8_t out[32];
	struct lc_rng_ctx *ctx = NULL;
	int ret = 0;

	if (lc_drbg_hash_alloc(&ctx))
		return 1;

	EXPECT_EINVAL(lc_rng_seed(ctx, NULL, sizeof(seed), NULL, 0));
	EXPECT_EINVAL(lc_rng_seed(ctx, seed, sizeof(seed), NULL, 16));
	if (lc_rng_seed(ctx, seed, sizeof(seed), NULL, 0)) {
		ret = 1;
		goto out;
	}

	EXPECT_EINVAL(lc_rng_generate(ctx, NULL, 0, NULL, sizeof(out)));
	EXPECT_EINVAL(lc_rng_generate(ctx, NULL, 16, out, sizeof(out)));

	/* A NULL output with zero length is still an update trigger */
	if (lc_rng_generate(ctx, NULL, 0, NULL, 0) ||
	    lc_rng_generate(ctx, NULL, 0, out, sizeof(out))) {
		printf("FAIL: valid generate refused\n");
		ret++;
	}

out:
	lc_rng_zero_free(ctx);
	return ret;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	(void)argc;
	(void)argv;

	return drbg_null_test();
}
