/*
 * Copyright (C) 2022 - 2026, Stephan Mueller <smueller@chronox.de>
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

#include "kyber_type.h"

#include "compare.h"
#include "cpufeatures.h"
#include "kyber_internal.h"
#include "kyber_kem_avx2.h"
#include "kyber_kem_c.h"
#include "kyber_selftest.h"
#include "visibility.h"

LC_INTERFACE_FUNCTION(int, lc_kyber_keypair_from_seed, struct lc_kyber_pk *pk,
		      struct lc_kyber_sk *sk, const uint8_t *seed,
		      size_t seedlen)
{
	if (lc_cpu_feature_available() & LC_CPU_FEATURE_INTEL_AVX2) {
		kyber_kem_keygen_selftest_fallback(lc_kyber_keypair_avx,
						   lc_kyber_keypair_c);
		LC_SELFTEST_COMPLETED(LC_ALG_STATUS_MLKEM_KEYGEN);

		return lc_kyber_keypair_from_seed_avx(pk, sk, seed, seedlen);
	}

	kyber_kem_keygen_selftest(lc_kyber_keypair_c);
	LC_SELFTEST_COMPLETED(LC_ALG_STATUS_MLKEM_KEYGEN);

	return lc_kyber_keypair_from_seed_c(pk, sk, seed, seedlen);
}

LC_INTERFACE_FUNCTION(int, lc_kyber_keypair, struct lc_kyber_pk *pk,
		      struct lc_kyber_sk *sk, struct lc_rng_ctx *rng_ctx)
{
	if (lc_cpu_feature_available() & LC_CPU_FEATURE_INTEL_AVX2) {
		kyber_kem_keygen_selftest_fallback(lc_kyber_keypair_avx,
						   lc_kyber_keypair_c);
		LC_SELFTEST_COMPLETED(LC_ALG_STATUS_MLKEM_KEYGEN);

		return lc_kyber_keypair_avx(pk, sk, rng_ctx);
	}

	kyber_kem_keygen_selftest(lc_kyber_keypair_c);
	LC_SELFTEST_COMPLETED(LC_ALG_STATUS_MLKEM_KEYGEN);

	return lc_kyber_keypair_c(pk, sk, rng_ctx);
}

LC_INTERFACE_FUNCTION(int, lc_kyber_pk_from_sk, struct lc_kyber_pk *pk,
		      const struct lc_kyber_sk *sk)
{
	/* No self test needed, as there is no crypto operation involved */
	return lc_kyber_pk_from_sk_c(pk, sk);
}

int lc_kyber_enc_internal(struct lc_kyber_ct *ct, struct lc_kyber_ss *ss,
			  const struct lc_kyber_pk *pk,
			  struct lc_rng_ctx *rng_ctx)
{
	if (lc_cpu_feature_available() & LC_CPU_FEATURE_INTEL_AVX2) {
		kyber_kem_enc_selftest_fallback(lc_kyber_enc_avx,
						lc_kyber_enc_c);
		LC_SELFTEST_COMPLETED(LC_ALG_STATUS_MLKEM_ENC);

		return lc_kyber_enc_avx(ct, ss, pk, rng_ctx);
	}

	kyber_kem_enc_selftest(lc_kyber_enc_c);
	LC_SELFTEST_COMPLETED(LC_ALG_STATUS_MLKEM_ENC);

	return lc_kyber_enc_c(ct, ss, pk, rng_ctx);
}

LC_INTERFACE_FUNCTION(int, lc_kyber_enc, struct lc_kyber_ct *ct,
		      struct lc_kyber_ss *ss, const struct lc_kyber_pk *pk)
{
	return lc_kyber_enc_internal(ct, ss, pk, lc_seeded_rng);
}

int lc_kyber_enc_kdf_internal(struct lc_kyber_ct *ct, uint8_t *ss,
			      size_t ss_len, const struct lc_kyber_pk *pk,
			      struct lc_rng_ctx *rng_ctx)
{
	if (lc_cpu_feature_available() & LC_CPU_FEATURE_INTEL_AVX2) {
		kyber_kem_enc_kdf_selftest_fallback(lc_kyber_enc_kdf_avx,
						    lc_kyber_enc_kdf_c);
		LC_SELFTEST_COMPLETED(LC_ALG_STATUS_MLKEM_ENC_KDF);

		return lc_kyber_enc_kdf_avx(ct, ss, ss_len, pk, rng_ctx);
	}

	kyber_kem_enc_kdf_selftest(lc_kyber_enc_kdf_c);
	LC_SELFTEST_COMPLETED(LC_ALG_STATUS_MLKEM_ENC_KDF);

	return lc_kyber_enc_kdf_c(ct, ss, ss_len, pk, rng_ctx);
}

LC_INTERFACE_FUNCTION(int, lc_kyber_enc_kdf, struct lc_kyber_ct *ct,
		      uint8_t *ss, size_t ss_len, const struct lc_kyber_pk *pk)
{
	return lc_kyber_enc_kdf_internal(ct, ss, ss_len, pk, lc_seeded_rng);
}

LC_INTERFACE_FUNCTION(int, lc_kyber_dec, struct lc_kyber_ss *ss,
		      const struct lc_kyber_ct *ct,
		      const struct lc_kyber_sk *sk)
{
	if (lc_cpu_feature_available() & LC_CPU_FEATURE_INTEL_AVX2) {
		kyber_kem_dec_selftest_fallback(lc_kyber_dec_avx,
						lc_kyber_dec_c);
		LC_SELFTEST_COMPLETED(LC_ALG_STATUS_MLKEM_DEC);

		return lc_kyber_dec_avx(ss, ct, sk);
	}

	kyber_kem_dec_selftest(lc_kyber_dec_c);
	LC_SELFTEST_COMPLETED(LC_ALG_STATUS_MLKEM_DEC);

	return lc_kyber_dec_c(ss, ct, sk);
}

LC_INTERFACE_FUNCTION(int, lc_kyber_dec_kdf, uint8_t *ss, size_t ss_len,
		      const struct lc_kyber_ct *ct,
		      const struct lc_kyber_sk *sk)
{
	if (lc_cpu_feature_available() & LC_CPU_FEATURE_INTEL_AVX2) {
		kyber_kem_dec_kdf_selftest_fallback(lc_kyber_dec_kdf_avx,
						    lc_kyber_dec_kdf_c);
		LC_SELFTEST_COMPLETED(LC_ALG_STATUS_MLKEM_DEC_KDF);

		return lc_kyber_dec_kdf_avx(ss, ss_len, ct, sk);
	}

	kyber_kem_dec_kdf_selftest(lc_kyber_dec_kdf_c);
	LC_SELFTEST_COMPLETED(LC_ALG_STATUS_MLKEM_DEC_KDF);

	return lc_kyber_dec_kdf_c(ss, ss_len, ct, sk);
}
