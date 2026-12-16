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
 * The error state is entered when the library integrity test fails. It must
 * only be left by re-running the self tests: a self test failure of a single
 * algorithm while in the error state must not put the library back into
 * operation. Also, the Ed25519 key generation self test must not depend on
 * the SHAKE state once it has passed.
 */

#include "ext_headers_internal.h"
#include "fips_mode.h"
#include "lc_hash.h"
#include "lc_rng.h"
#include "lc_sha3.h"
#include "lc_status.h"
#include "status_algorithms.h"
#include "visibility.h"

#ifdef LC_ED25519
#include "lc_ed25519.h"
#include "static_rng.h"
#endif
#ifdef LC_ED448
#include "lc_ed448.h"
#endif

static int lib_failed(const char *step)
{
	if (lc_status_get_result(LC_ALG_STATUS_LIB) !=
	    lc_alg_status_result_failed) {
		printf("%s: library status %u, expected failed\n", step,
		       lc_status_get_result(LC_ALG_STATUS_LIB));
		return 1;
	}
	return 0;
}

#if defined(LC_ED25519) && !defined(LC_FIPS140_DEBUG)
/*
 * Ed25519 key generation uses SHA-512 only. Once its self test passed, a
 * failed SHAKE must not make it fail: the self test DRNG (SHAKE128) must only
 * be instantiated when the self test actually runs.
 */
static int ed25519_keygen_independent_of_shake(void)
{
	/* Seed for two key pairs: the seeded RNG may itself use SHAKE */
	static const uint8_t seed[2 * LC_ED25519_SECRETKEYBYTES] = { 1 };
	struct lc_static_rng_data rng_data = { .seed = seed,
					       .seedlen = sizeof(seed) };
	struct lc_ed25519_pk pk;
	struct lc_ed25519_sk sk;
	int ret;
	LC_STATIC_DRNG_ON_STACK(rng, &rng_data);

	if (lc_ed25519_keypair(&pk, &sk, &rng)) {
		printf("Ed25519 key generation failed\n");
		return 1;
	}

	/* Without FIPS mode, this does not reset the other self tests */
	alg_status_set_result(lc_alg_status_result_failed,
			      LC_ALG_STATUS_SHAKE);

	ret = lc_ed25519_keypair(&pk, &sk, &rng);
	if (ret) {
		printf("Ed25519 key generation failed with failed SHAKE: %d\n",
		       ret);
		return 1;
	}
	if (lc_status_get_result(LC_ALG_STATUS_ED25519_KEYGEN) !=
	    lc_alg_status_result_passed) {
		printf("Ed25519 keygen self test status %u unexpected\n",
		       lc_status_get_result(LC_ALG_STATUS_ED25519_KEYGEN));
		return 1;
	}

	alg_status_unset_result(LC_ALG_STATUS_SHAKE);
	return 0;
}
#endif

static int fips_error_state(void)
{
	LC_HASH_CTX_ON_STACK(hash_ctx, lc_sha3_256);
	int ret = 0;

	/* EdDSA is a non-PQC algorithm */
	non_pqc_algs_enable();

#if defined(LC_ED25519) && !defined(LC_FIPS140_DEBUG)
	if (ed25519_keygen_independent_of_shake())
		return 1;
#endif

	fips140_mode_enable();

	/*
	 * Enter the error state as a failing integrity test does: all
	 * algorithms are set to failed, then the library self test fails.
	 */
	lc_activate_library_selftest_init(1);
	alg_status_set_result(lc_alg_status_result_failed, LC_ALG_STATUS_LIB);
	if (lib_failed("integrity test failure"))
		return 1;

#ifdef LC_ED25519
	{
		struct lc_ed25519_pk pk;
		struct lc_ed25519_sk sk;

		if (!lc_ed25519_keypair(&pk, &sk, lc_seeded_rng)) {
			printf("Ed25519 key generation in the error state\n");
			return 1;
		}
		if (lib_failed("Ed25519 key generation"))
			return 1;
	}
#endif

#ifdef LC_ED448
	{
		struct lc_ed448_pk pk;
		struct lc_ed448_sk sk;

		if (!lc_ed448_keypair(&pk, &sk, lc_seeded_rng)) {
			printf("Ed448 key generation in the error state\n");
			return 1;
		}
		if (lib_failed("Ed448 key generation"))
			return 1;
	}
#endif

	/* Any algorithm self test failure in the error state */
	alg_status_set_result(lc_alg_status_result_failed, LC_ALG_STATUS_SHA3);
	if (lib_failed("SHA-3 self test failure"))
		return 1;

	/* No service is available */
	if (!lc_hash_init(hash_ctx)) {
		printf("SHA3-256 available in the error state\n");
		ret = 1;
	}

	lc_hash_zero(hash_ctx);
	return ret;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	(void)argc;
	(void)argv;
	return fips_error_state();
}
