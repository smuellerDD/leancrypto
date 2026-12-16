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
 * Verify that every Composite ML-DSA pairing uses its own label.
 *
 * The composite signature is created with the composite API. Then both
 * component signatures are verified individually over
 *
 * M' = Prefix || Label || len(ctx) || ctx || PH(M)
 *
 * using the label expected for the pairing: the ML-DSA signature with
 * mldsa_ctx = Label, the EdDSA signature as a pure EdDSA signature.
 */

#include "ext_headers_internal.h"
#include "lc_dilithium.h"
#include "lc_ed25519.h"
#include "lc_ed448.h"
#include "lc_init.h"
#include "lc_sha3.h"
#include "lc_sha512.h"
#include "ret_checkers.h"
#include "selftest_rng.h"
#include "small_stack_support.h"
#include "status_algorithms.h"
#include "visibility.h"

#define COMPOSITE_PREFIX "CompositeAlgorithmSignatures2025"
#define COMPOSITE_PH_LEN 64
#define COMPOSITE_MAX_LABEL 64

static const uint8_t composite_msg[] = { 0x00, 0x01, 0x02, 0x03 };
static const uint8_t composite_userctx[] = { 0x08, 0x13, 0x06, 0x12 };

/* M' = Prefix || Label || len(ctx) || ctx || PH(M) */
static size_t composite_mprime(uint8_t *mprime, const char *label,
			       const uint8_t ph[COMPOSITE_PH_LEN])
{
	size_t len = 0;

	memcpy(mprime, COMPOSITE_PREFIX, strlen(COMPOSITE_PREFIX));
	len += strlen(COMPOSITE_PREFIX);
	memcpy(mprime + len, label, strlen(label));
	len += strlen(label);
	mprime[len++] = (uint8_t)sizeof(composite_userctx);
	memcpy(mprime + len, composite_userctx, sizeof(composite_userctx));
	len += sizeof(composite_userctx);
	memcpy(mprime + len, ph, COMPOSITE_PH_LEN);
	len += COMPOSITE_PH_LEN;

	return len;
}

/* ML-DSA.Verify(pk, M', sig, mldsa_ctx = Label) */
static int composite_verify_mldsa(uint8_t *dsig, size_t dsig_len,
				  uint8_t *dpk, size_t dpk_len,
				  const uint8_t *mprime, size_t mprime_len,
				  const char *label)
{
	struct workspace {
		struct lc_dilithium_sig sig;
		struct lc_dilithium_pk pk;
	};
	int ret;
	LC_DECLARE_MEM(ws, struct workspace, sizeof(uint64_t));
	LC_DILITHIUM_CTX_ON_STACK(ctx);

	CKINT(lc_dilithium_sig_load(&ws->sig, dsig, dsig_len));
	CKINT(lc_dilithium_pk_load(&ws->pk, dpk, dpk_len));
	lc_dilithium_ctx_userctx(ctx, (const uint8_t *)label, strlen(label));
	ret = lc_dilithium_verify_ctx(&ws->sig, ctx, mprime, mprime_len,
				      &ws->pk);

out:
	lc_dilithium_ctx_zero(ctx);
	LC_RELEASE_MEM(ws);
	return ret;
}

#ifdef LC_DILITHIUM_ED25519
static int composite_ed25519_test(enum lc_dilithium_type type,
				  const char *label)
{
	struct workspace {
		struct lc_dilithium_ed25519_pk pk;
		struct lc_dilithium_ed25519_sk sk;
		struct lc_dilithium_ed25519_sig sig;
		struct lc_ed25519_pk ed_pk;
		struct lc_ed25519_sig ed_sig;
		uint8_t ph[COMPOSITE_PH_LEN];
		uint8_t mprime[sizeof(COMPOSITE_PREFIX) + COMPOSITE_MAX_LABEL +
			       1 + sizeof(composite_userctx) +
			       COMPOSITE_PH_LEN];
	};
	uint8_t *dsig, *edsig, *dpk, *edpk;
	size_t dsig_len, edsig_len, dpk_len, edpk_len, mprime_len;
	int ret;
	LC_DECLARE_MEM(ws, struct workspace, sizeof(uint64_t));
	LC_DILITHIUM_ED25519_CTX_ON_STACK(ctx);
	LC_SELFTEST_DRNG_CTX_ON_STACK(selftest_rng);

	CKINT(lc_dilithium_ed25519_keypair(&ws->pk, &ws->sk, selftest_rng,
					   type));
	lc_dilithium_ed25519_ctx_userctx(ctx, composite_userctx,
					 sizeof(composite_userctx));
	CKINT(lc_dilithium_ed25519_sign_ctx(&ws->sig, ctx, composite_msg,
					    sizeof(composite_msg), &ws->sk,
					    NULL));

	CKINT(lc_dilithium_ed25519_sig_ptr(&dsig, &dsig_len, &edsig,
					   &edsig_len, &ws->sig));
	CKINT(lc_dilithium_ed25519_pk_ptr(&dpk, &dpk_len, &edpk, &edpk_len,
					  &ws->pk));

	/* PH(M) of the Ed25519 composite is SHA-512 */
	CKINT(lc_hash(lc_sha512, composite_msg, sizeof(composite_msg),
		      ws->ph));
	mprime_len = composite_mprime(ws->mprime, label, ws->ph);

	ret = composite_verify_mldsa(dsig, dsig_len, dpk, dpk_len, ws->mprime,
				     mprime_len, label);
	if (ret) {
		printf("%s: ML-DSA component does not verify: %d\n", label,
		       ret);
		ret = -EBADMSG;
		goto out;
	}

	memcpy(ws->ed_sig.sig, edsig, edsig_len);
	memcpy(ws->ed_pk.pk, edpk, edpk_len);
	ret = lc_ed25519_verify(&ws->ed_sig, ws->mprime, mprime_len,
				&ws->ed_pk);
	if (ret) {
		printf("%s: Ed25519 component does not verify: %d\n", label,
		       ret);
		ret = -EBADMSG;
		goto out;
	}

	printf("%s: label verified\n", label);

out:
	lc_dilithium_ed25519_ctx_zero(ctx);
	LC_RELEASE_MEM(ws);
	return ret;
}
#endif

#ifdef LC_DILITHIUM_ED448
static int composite_ed448_test(enum lc_dilithium_type type,
				const char *label)
{
	struct workspace {
		struct lc_dilithium_ed448_pk pk;
		struct lc_dilithium_ed448_sk sk;
		struct lc_dilithium_ed448_sig sig;
		struct lc_ed448_pk ed_pk;
		struct lc_ed448_sig ed_sig;
		uint8_t ph[COMPOSITE_PH_LEN];
		uint8_t mprime[sizeof(COMPOSITE_PREFIX) + COMPOSITE_MAX_LABEL +
			       1 + sizeof(composite_userctx) +
			       COMPOSITE_PH_LEN];
	};
	uint8_t *dsig, *edsig, *dpk, *edpk;
	size_t dsig_len, edsig_len, dpk_len, edpk_len, mprime_len;
	int ret;
	LC_DECLARE_MEM(ws, struct workspace, sizeof(uint64_t));
	LC_DILITHIUM_ED448_CTX_ON_STACK(ctx);
	LC_SELFTEST_DRNG_CTX_ON_STACK(selftest_rng);

	CKINT(lc_dilithium_ed448_keypair(&ws->pk, &ws->sk, selftest_rng,
					 type));
	lc_dilithium_ed448_ctx_userctx(ctx, composite_userctx,
				       sizeof(composite_userctx));
	CKINT(lc_dilithium_ed448_sign_ctx(&ws->sig, ctx, composite_msg,
					  sizeof(composite_msg), &ws->sk,
					  NULL));

	CKINT(lc_dilithium_ed448_sig_ptr(&dsig, &dsig_len, &edsig, &edsig_len,
					 &ws->sig));
	CKINT(lc_dilithium_ed448_pk_ptr(&dpk, &dpk_len, &edpk, &edpk_len,
					&ws->pk));

	/* PH(M) of the Ed448 composite is SHAKE256 with 64 bytes output */
	CKINT(lc_xof(lc_shake256, composite_msg, sizeof(composite_msg), ws->ph,
		     sizeof(ws->ph)));
	mprime_len = composite_mprime(ws->mprime, label, ws->ph);

	ret = composite_verify_mldsa(dsig, dsig_len, dpk, dpk_len, ws->mprime,
				     mprime_len, label);
	if (ret) {
		printf("%s: ML-DSA component does not verify: %d\n", label,
		       ret);
		ret = -EBADMSG;
		goto out;
	}

	memcpy(ws->ed_sig.sig, edsig, edsig_len);
	memcpy(ws->ed_pk.pk, edpk, edpk_len);
	ret = lc_ed448_verify(&ws->ed_sig, ws->mprime, mprime_len, &ws->ed_pk);
	if (ret) {
		printf("%s: Ed448 component does not verify: %d\n", label, ret);
		ret = -EBADMSG;
		goto out;
	}

	printf("%s: label verified\n", label);

out:
	lc_dilithium_ed448_ctx_zero(ctx);
	LC_RELEASE_MEM(ws);
	return ret;
}
#endif

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	int ret = 0;

	(void)argc;
	(void)argv;

	/* The EdDSA components are verified with the standalone EdDSA API */
	ret = lc_init(LC_INIT_NON_PQC_ENABLED);
	if (ret)
		return 1;

#ifdef LC_FIPS140_DEBUG
	/*
	 * SHAKE is used for the random number generation as part of the key
	 * generation. Thus it needs to be enabled for executing the test.
	 */
	alg_status_set_result(lc_alg_status_result_passed, LC_ALG_STATUS_SHAKE);
#endif

#ifdef LC_DILITHIUM_ED25519
#ifdef LC_DILITHIUM_44_ENABLED
	ret |= composite_ed25519_test(LC_DILITHIUM_44,
				      "COMPSIG-MLDSA44-Ed25519-SHA512");
#endif
#ifdef LC_DILITHIUM_65_ENABLED
	ret |= composite_ed25519_test(LC_DILITHIUM_65,
				      "COMPSIG-MLDSA65-Ed25519-SHA512");
#endif
#ifdef LC_DILITHIUM_87_ENABLED
	ret |= composite_ed25519_test(LC_DILITHIUM_87,
				      "COMPSIG-MLDSA87-Ed25519-SHA512");
#endif
#endif

#ifdef LC_DILITHIUM_ED448
#ifdef LC_DILITHIUM_44_ENABLED
	ret |= composite_ed448_test(LC_DILITHIUM_44,
				    "COMPSIG-MLDSA44-Ed448-SHAKE256");
#endif
#ifdef LC_DILITHIUM_65_ENABLED
	ret |= composite_ed448_test(LC_DILITHIUM_65,
				    "COMPSIG-MLDSA65-Ed448-SHAKE256");
#endif
#ifdef LC_DILITHIUM_87_ENABLED
	ret |= composite_ed448_test(LC_DILITHIUM_87,
				    "COMPSIG-MLDSA87-Ed448-SHAKE256");
#endif
#endif

	return !!ret;
}
