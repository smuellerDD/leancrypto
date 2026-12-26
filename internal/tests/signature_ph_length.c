/*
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
 * HashML-DSA and HashSLH-DSA must only accept a digest with the length
 * defined for the pre-hash function (FIPS 204 section 5.4, FIPS 205
 * section 10.2).
 */

#include "ext_headers_internal.h"
#include "helper.h"
#include "lc_dilithium.h"
#include "lc_sha3.h"
#include "lc_sphincs.h"
#include "ret_checkers.h"
#include "selftest_rng.h"
#include "small_stack_support.h"
#include "status_algorithms.h"
#include "visibility.h"

static const uint8_t ph_digest[LC_SHA3_512_SIZE_DIGEST] = { 0x01, 0x02,
							    0x03 };

/* Wrong digest lengths for SHA3-512 and SHAKE256 (both 64 bytes) */
static const size_t ph_wrong_len[] = { 0, 32, 48,
				       LC_SHA3_512_SIZE_DIGEST - 1 };

static int ph_expect(int ret, int exp, const char *what, size_t len)
{
	if (ret == exp)
		return 0;

	printf("%s with %zu bytes digest: expected %d, got %d\n", what, len,
	       exp, ret);
	return 1;
}

static int dilithium_ph_length(const struct lc_hash *ph)
{
	struct workspace {
		struct lc_dilithium_pk pk;
		struct lc_dilithium_sk sk;
		struct lc_dilithium_sig sig, sig2;
	};
	struct lc_dilithium_ctx *ctx = NULL;
	unsigned int i;
	int ret, err = 0;
	LC_DECLARE_MEM(ws, struct workspace, sizeof(uint64_t));
	LC_SELFTEST_DRNG_CTX_ON_STACK(selftest_rng);

	ret = lc_dilithium_keypair(&ws->pk, &ws->sk, selftest_rng,
				   LC_DILITHIUM_87);
	if (ret == -EOPNOTSUPP) {
		ret = 0;
		goto out;
	}
	CKINT(ret);
	CKINT(lc_dilithium_ctx_alloc(&ctx));

	/* Correct digest length */
	lc_dilithium_ctx_hash(ctx, ph);
	CKINT(lc_dilithium_sign_ctx(&ws->sig, ctx, ph_digest,
				    sizeof(ph_digest), &ws->sk, NULL));
	lc_dilithium_ctx_zero(ctx);
	lc_dilithium_ctx_hash(ctx, ph);
	CKINT(lc_dilithium_verify_ctx(&ws->sig, ctx, ph_digest,
				      sizeof(ph_digest), &ws->pk));

	/* Wrong digest length */
	for (i = 0; i < ARRAY_SIZE(ph_wrong_len); i++) {
		lc_dilithium_ctx_zero(ctx);
		lc_dilithium_ctx_hash(ctx, ph);
		err |= ph_expect(lc_dilithium_sign_ctx(&ws->sig2, ctx,
						       ph_digest,
						       ph_wrong_len[i],
						       &ws->sk, NULL),
				 -EOPNOTSUPP, "HashML-DSA sign",
				 ph_wrong_len[i]);

		lc_dilithium_ctx_zero(ctx);
		lc_dilithium_ctx_hash(ctx, ph);
		err |= ph_expect(lc_dilithium_verify_ctx(&ws->sig, ctx,
							 ph_digest,
							 ph_wrong_len[i],
							 &ws->pk),
				 -EOPNOTSUPP, "HashML-DSA verify",
				 ph_wrong_len[i]);
	}

out:
	if (ctx)
		lc_dilithium_ctx_zero_free(ctx);
	LC_RELEASE_MEM(ws);
	return ret ? 1 : err;
}

static int sphincs_ph_length(const struct lc_hash *ph)
{
	struct workspace {
		struct lc_sphincs_pk pk;
		struct lc_sphincs_sk sk;
		struct lc_sphincs_sig sig, sig2;
	};
	struct lc_sphincs_ctx *ctx = NULL;
	unsigned int i;
	int ret, err = 0;
	LC_DECLARE_MEM(ws, struct workspace, sizeof(uint64_t));
	LC_SELFTEST_DRNG_CTX_ON_STACK(selftest_rng);

	ret = lc_sphincs_keypair(&ws->pk, &ws->sk, selftest_rng,
				 LC_SPHINCS_SHAKE_128f);
	if (ret == -EOPNOTSUPP) {
		ret = 0;
		goto out;
	}
	CKINT(ret);
	CKINT(lc_sphincs_ctx_alloc(&ctx));

	/* Correct digest length */
	lc_sphincs_ctx_hash(ctx, ph);
	CKINT(lc_sphincs_sign_ctx(&ws->sig, ctx, ph_digest, sizeof(ph_digest),
				  &ws->sk, NULL));
	lc_sphincs_ctx_zero(ctx);
	lc_sphincs_ctx_hash(ctx, ph);
	CKINT(lc_sphincs_verify_ctx(&ws->sig, ctx, ph_digest,
				    sizeof(ph_digest), &ws->pk));

	/* Wrong digest length */
	for (i = 0; i < ARRAY_SIZE(ph_wrong_len); i++) {
		lc_sphincs_ctx_zero(ctx);
		lc_sphincs_ctx_hash(ctx, ph);
		err |= ph_expect(lc_sphincs_sign_ctx(&ws->sig2, ctx, ph_digest,
						     ph_wrong_len[i], &ws->sk,
						     NULL),
				 -EOPNOTSUPP, "HashSLH-DSA sign",
				 ph_wrong_len[i]);

		lc_sphincs_ctx_zero(ctx);
		lc_sphincs_ctx_hash(ctx, ph);
		err |= ph_expect(lc_sphincs_verify_ctx(&ws->sig, ctx,
						       ph_digest,
						       ph_wrong_len[i],
						       &ws->pk),
				 -EOPNOTSUPP, "HashSLH-DSA verify",
				 ph_wrong_len[i]);
	}

out:
	if (ctx)
		lc_sphincs_ctx_zero_free(ctx);
	LC_RELEASE_MEM(ws);
	return ret ? 1 : err;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	int ret = 0;

	(void)argc;
	(void)argv;

#ifdef LC_FIPS140_DEBUG
	/*
	 * SHAKE is used for the random number generation as part of the key
	 * generation. Thus it needs to be enabled for executing the test.
	 */
	alg_status_set_result(lc_alg_status_result_passed, LC_ALG_STATUS_SHAKE);
#endif

	ret |= dilithium_ph_length(lc_sha3_512);
	ret |= dilithium_ph_length(lc_shake256);
	ret |= sphincs_ph_length(lc_sha3_512);
	ret |= sphincs_ph_length(lc_shake256);

	return ret;
}
