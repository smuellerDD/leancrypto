#include "ext_headers_internal.h"
#include "lc_dilithium.h"
#include "lc_status.h"
#include "ret_checkers.h"
#include "small_stack_support.h"
#include "visibility.h"

#ifdef LC_DILITHIUM_87_ENABLED
#define DILITHIUM_TYPE LC_DILITHIUM_87
#elif defined(LC_DILITHIUM_65_ENABLED)
#define DILITHIUM_TYPE LC_DILITHIUM_65
#else
#define DILITHIUM_TYPE LC_DILITHIUM_44
#endif

/*
 * ML-DSA-Ed448 key generation in FIPS mode without LC_INIT_NON_PQC_ENABLED:
 * the composite key generation must work, including the Ed448 pair-wise
 * consistency test it runs.
 */
static int dilithium_ed448_keygen_fips_tester(void)
{
	struct workspace {
		struct lc_dilithium_ed448_sk sk;
		struct lc_dilithium_ed448_pk pk;
	};
	LC_DECLARE_MEM(ws, struct workspace, sizeof(uint64_t));
	int ret = 0;

	/* Rerun power up integrity test */
	lc_fips_integrity_checker();

	CKINT_LOG(lc_dilithium_ed448_keypair(&ws->pk, &ws->sk, lc_seeded_rng,
					     DILITHIUM_TYPE),
		  "ML-DSA-Ed448 key generation failed - ret %d\n", ret);

out:
	LC_RELEASE_MEM(ws);
	return ret;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	(void)argc;
	(void)argv;

	return dilithium_ed448_keygen_fips_tester();
}
