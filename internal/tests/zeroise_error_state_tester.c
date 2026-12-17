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

/*
 * The zeroisation APIs must remain usable in the error state: contexts keyed
 * while the library is operational are erased by lc_*_zero after the library
 * and the algorithms have entered the failure state, while every other
 * service of these algorithms is refused.
 */

#include "ext_headers_internal.h"
#include "lc_aes.h"
#include "lc_aes_gcm.h"
#include "lc_hmac.h"
#include "lc_hmac_drbg_sha512.h"
#include "lc_kmac.h"
#include "lc_sha256.h"
#include "lc_sha3.h"
#include "lc_status.h"
#include "ret_checkers.h"
#include "status_algorithms.h"
#include "timecop.h"
#include "visibility.h"

static int buf_is_zero(const void *buf, size_t len)
{
	const uint8_t *p = buf;
	size_t i;

	/*
	 * The timecop build marks key material as undefined for valgrind; this
	 * check reads it on purpose.
	 */
	unpoison(buf, len);

	for (i = 0; i < len; i++) {
		if (p[i])
			return 0;
	}

	return 1;
}

#define CHECK(expr)                                                            \
	do {                                                                   \
		if (!(expr)) {                                                 \
			printf("Check failed at line %d: %s\n", __LINE__,      \
			       #expr);                                         \
			ret = 1;                                               \
			goto out;                                              \
		}                                                              \
	} while (0)

static int zeroise_error_state_tester(void)
{
	static const uint64_t failed_algs[] = {
		LC_ALG_STATUS_LIB,     LC_ALG_STATUS_AES_CBC,
		LC_ALG_STATUS_AES_GCM, LC_ALG_STATUS_HMAC,
		LC_ALG_STATUS_KMAC,    LC_ALG_STATUS_HMAC_DRBG,
	};
	struct lc_drbg_hmac_state *drbg_state;
	struct lc_aes_gcm_cryptor *gcm;
	struct lc_sym_ctx *sym = NULL;
	struct lc_aead_ctx *aead = NULL;
	uint8_t key[32], seed[64];
	size_t i;
	int ret = 0;
	LC_HMAC_CTX_ON_STACK(hmac, lc_sha256);
	LC_KMAC_CTX_ON_STACK(kmac, lc_cshake256);
	LC_DRBG_HMAC_CTX_ON_STACK(drbg);

	memset(key, 0xa5, sizeof(key));
	memset(seed, 0x5a, sizeof(seed));

	/* Operational: key every context */
	CHECK(!lc_sym_alloc(lc_aes_cbc, &sym));
	CHECK(!lc_sym_init(sym));
	CHECK(!lc_sym_setkey(sym, key, sizeof(key)));
	CHECK(!lc_aes_gcm_alloc(&aead));
	CHECK(!lc_aead_setkey(aead, key, sizeof(key), NULL, 0));
	CHECK(!lc_hmac_init(hmac, key, sizeof(key)));
	CHECK(!lc_kmac_init(kmac, key, sizeof(key), NULL, 0));
	CHECK(!lc_rng_seed(drbg, seed, sizeof(seed), NULL, 0));

	gcm = aead->aead_state;
	drbg_state = drbg->rng_state;
	CHECK(!buf_is_zero(sym->sym_state, sym->sym->statesize));
	CHECK(!buf_is_zero(aead->key, sizeof(aead->key)));
	CHECK(!buf_is_zero(hmac->hash_ctx.hash_state,
			   lc_hash_ctxsize(&hmac->hash_ctx)));
	CHECK(!buf_is_zero(kmac->hash_ctx.hash_state,
			   lc_hash_ctxsize(&kmac->hash_ctx)));
	CHECK(!buf_is_zero(drbg_state->V, LC_DRBG_HMAC_STATELEN));

	/* Enter the error state */
	for (i = 0; i < sizeof(failed_algs) / sizeof(failed_algs[0]); i++)
		alg_status_set_result(lc_alg_status_result_failed,
				      failed_algs[i]);
	for (i = 0; i < sizeof(failed_algs) / sizeof(failed_algs[0]); i++)
		CHECK(lc_status_get_result(failed_algs[i]) ==
		      lc_alg_status_result_failed);

	/* Every other service of these algorithms is refused */
	CHECK(lc_sym_init(sym) == -EOPNOTSUPP);
	CHECK(lc_aead_setkey(aead, key, sizeof(key), NULL, 0) == -EOPNOTSUPP);
	CHECK(lc_hmac_init(hmac, key, sizeof(key)) == -EOPNOTSUPP);
	CHECK(lc_kmac_init(kmac, key, sizeof(key), NULL, 0) == -EOPNOTSUPP);
	CHECK(lc_rng_seed(drbg, seed, sizeof(seed), NULL, 0) == -EOPNOTSUPP);

	/* Zeroisation remains usable */
	lc_sym_zero(sym);
	CHECK(buf_is_zero(sym->sym_state, sym->sym->statesize));

	lc_aead_zero(aead);
	CHECK(!aead->keylen);
	CHECK(buf_is_zero(aead->key, sizeof(aead->key)));
	CHECK(buf_is_zero(&gcm->gcm_ctx, sizeof(gcm->gcm_ctx)));
	CHECK(buf_is_zero(gcm->sym_ctx.sym_state, gcm->sym_ctx.sym->statesize));

	lc_hmac_zero(hmac);
	CHECK(buf_is_zero(hmac->hash_ctx.hash_state,
			  lc_hash_ctxsize(&hmac->hash_ctx)));
	CHECK(buf_is_zero(hmac->key, sizeof(struct lc_hmac_key)));

	lc_kmac_zero(kmac);
	CHECK(buf_is_zero(kmac->hash_ctx.hash_state,
			  lc_hash_ctxsize(&kmac->hash_ctx)));

	lc_rng_zero(drbg);
	CHECK(!drbg_state->seeded);
	CHECK(buf_is_zero(drbg_state->V, LC_DRBG_HMAC_STATELEN));
	CHECK(buf_is_zero(drbg_state->C, LC_DRBG_HMAC_STATELEN));
	CHECK(buf_is_zero(&drbg_state->hmac_key, sizeof(drbg_state->hmac_key)));
	CHECK(buf_is_zero(drbg_state->hmac_ctx.hash_ctx.hash_state,
			  lc_hash_ctxsize(&drbg_state->hmac_ctx.hash_ctx)));

	/* Zeroisation does not leave the error state */
	for (i = 0; i < sizeof(failed_algs) / sizeof(failed_algs[0]); i++)
		CHECK(lc_status_get_result(failed_algs[i]) ==
		      lc_alg_status_result_failed);

out:
	lc_sym_zero_free(sym);
	lc_aead_zero_free(aead);
	lc_hmac_zero(hmac);
	lc_kmac_zero(kmac);
	lc_rng_zero(drbg);
	lc_memset_secure(key, 0, sizeof(key));
	lc_memset_secure(seed, 0, sizeof(seed));
	return ret;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	(void)argc;
	(void)argv;
	return zeroise_error_state_tester();
}
