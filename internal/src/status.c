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

#include "aes_aesni.h"
#include "aes_armce.h"
#include "aes_c.h"
#include "aes_riscv64.h"
#include "chacha20_c.h"
#include "chacha20_neon.h"
#include "chacha20_riscv64_v_zbb.h"
#include "chacha20_avx2.h"
#include "chacha20_avx512.h"
#include "cpufeatures.h"
#include "ext_headers_internal.h"
#include "fips_mode.h"
#include "helper.h"
#include "lc_memory_support.h"
#include "lc_status.h"
#include "ret_checkers.h"
#include "seeded_rng.h"
#include "sha256_arm_ce.h"
#include "sha256_arm_neon.h"
#include "sha256_avx2.h"
#include "sha256_c.h"
#include "sha256_riscv.h"
#include "sha256_riscv_zbb.h"
#include "sha256_shani.h"
#include "sha3_c.h"
#include "sha3_arm_asm.h"
#include "sha3_arm_ce.h"
#include "sha3_arm_neon.h"
#include "sha3_avx2.h"
#include "sha3_avx512.h"
#include "sha3_riscv_asm.h"
#include "sha512_arm_ce.h"
#include "sha512_arm_neon.h"
#include "sha512_avx2.h"
#include "sha512_c.h"
#include "sha512_riscv.h"
#include "sha512_riscv_zbb.h"
#include "sha512_shani.h"
#include "status_algorithms.h"
#include "visibility.h"

#include "../src/riscv64/kyber_rvv_vlen_selector.h"

LC_INTERFACE_FUNCTION(int, lc_status, char *outbuf, size_t outlen)
{
	const char __maybe_unused *avx2 =
#if defined(LC_HOST_X86_64) || defined(CONFIG_X86_64)
		(lc_cpu_feature_available() & LC_CPU_FEATURE_INTEL_AVX2) ?
			", \"AVX2\"" :
			"";
#else
		"";
#endif
	const char __maybe_unused *avx512 =
#if defined(LC_HOST_X86_64) || defined(CONFIG_X86_64)
		((lc_cpu_feature_available() & LC_CPU_FEATURE_INTEL_AVX512) &&
		 (lc_cpu_feature_available() & LC_CPU_FEATURE_INTEL_VPCLMUL)) ?
			", \"AVX512\"" :
			"";
#else
		"";
#endif
	const char __maybe_unused *pclmulqdq =
#if defined(LC_HOST_X86_64) || defined(CONFIG_X86_64)
		(lc_cpu_feature_available() & LC_CPU_FEATURE_INTEL_PCLMUL) ?
			", \"PCLMULQDQ\"" :
			"";
#else
		"";
#endif
	const char __maybe_unused *pmull =
#if defined(LC_HOST_AARCH64) || defined(CONFIG_ARM64)
		(lc_cpu_feature_available() & LC_CPU_FEATURE_ARM_PMULL) ?
			", \"PMULL\"" :
			"";
#else
		"";
#endif
	const char __maybe_unused *riscv64_rvv =
#if defined(LC_HOST_RISCV64) || defined(CONFIG_RISCV)
		(lc_cpu_feature_available() & LC_CPU_FEATURE_RISCV_ASM_RVV) ?
			", \"RISCV64-RVV\"" :
			"";
#else
		"";
#endif
	const char __maybe_unused *riscv64_rvv_zbb =
#if defined(LC_HOST_RISCV64) || defined(CONFIG_RISCV)
		(lc_cpu_feature_available() & LC_CPU_FEATURE_RISCV) ?
			(lc_cpu_feature_available() &
			 LC_CPU_FEATURE_RISCV_ASM_ZBB) ?
			", \"RISCV64-Zbb\"" :
			", \"RISCV64\"" :
			"";
#else
		"";
#endif
	const char __maybe_unused *riscv64_rvv_vlen =
#if defined(LC_KYBER) && (defined(LC_HOST_RISCV64) || defined(CONFIG_RISCV))
		lc_riscv_rvv_is_vlen128() ? ", \"RISV64-RVV128\"" :
		lc_riscv_rvv_is_vlen256() ? ", \"RISV64-RVV256\"" :
					    "";
#else
		"";
#endif

	LC_FIPS_RODATA_SECTION
	static const char __maybe_unused armv8[] =
#if defined(LC_HOST_AARCH64) || defined(CONFIG_ARM64)
		", \"ARMv8\"";
#else
		"";
#endif
	LC_FIPS_RODATA_SECTION
	static const char __maybe_unused armv7[] =
#if defined(LC_HOST_ARM32_NEON) || defined(CONFIG_ARM)
		", \"ARMv7\"";
#else
		"";
#endif
	LC_FIPS_RODATA_SECTION
	static const char __maybe_unused riscv64[] =
#if defined(LC_HOST_RISCV64) || defined(CONFIG_RISCV)
		", \"RISCV64\"";
#else
		"";
#endif

#ifdef __clang__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wembedded-directive"
#endif

	char *status_pass = NULL, *status_error, *status_untested;
	size_t len, alg_size = alg_status_print_size();
	int ret = 0, printed;

	/*
	 * Prevent strlen on an empty buffer which reads caller memory till
	 * finding NULL.
	 *
	 * Do not use ret_checkers in here to avoid causing errors with
	 * status_tester_json.sh
	 */
	if (!outbuf || !outlen)
		return -EINVAL;
	if (alg_size == 0)
		return -EFAULT;

	outbuf[0] = '\0';

	/*
	 * Each list must be able to hold all algorithms as in the worst case
	 * all of them are in the same state.
	 */
	CKINT(lc_alloc_aligned((void **)&status_pass, sizeof(uint64_t),
			       3 * alg_size));
	/* Shut up compiler warning on string overflow */
	CKNULL(status_pass, -EFAULT);

	status_error = status_pass + alg_size;
	status_untested = status_error + alg_size;
	/* A list without entries is not written by alg_status_print */
	status_pass[0] = '\0';
	status_error[0] = '\0';
	status_untested[0] = '\0';

	printed = snprintf(outbuf, outlen,
			   "{\n  \"version\": \"leancrypto %u.%u.%u\",\n",
			   MAJVERSION, MINVERSION, PATCHLEVEL);
	if (printed < 0 || (size_t)printed >= outlen) {
		ret = -EOVERFLOW;
		goto out;
	}

	if (alg_status_print((uint64_t)-1, status_pass, alg_size,
			     status_untested, alg_size, status_error,
			     alg_size)) {
		ret = -EOVERFLOW;
		goto out;
	}

	len = strlen(outbuf);
	printed = snprintf(outbuf + len, outlen - len,
			   "  \"selfTestPassed\": [ %s ],\n"
			   "  \"selfTestNotExecuted\": [ %s ],\n"
			   "  \"selfTestFailed\": [ %s ],\n",
			   status_pass, status_untested, status_error);
	if (printed < 0 || (size_t)printed >= outlen - len) {
		ret = -EOVERFLOW;
		goto out;
	}

	len = strlen(outbuf);
	lc_seeded_rng_status(outbuf + len, outlen - len);

	/* Keep len below outlen so that outlen - len cannot wrap */
	outbuf[outlen - 1] = '\0';
	len = strlen(outbuf);
	/*
	 * This always prints data. Thus, it also detects when an earlier part
	 * of the output, such as the entropy source, filled the buffer.
	 */
	printed = snprintf(
		outbuf + len, outlen - len,
		"  \"seededRNGInstances\": %u,\n"
		"  \"FIPS140Mode\": %s,\n"
		"  \"accelerationSupport\": {\n"
#ifdef LC_AES
		"    \"AES\": [ %s%s%s%s ],\n"
#endif
#ifdef LC_CHACHA20
		"    \"ChaCha20\": [ %s%s%s%s%s ],\n"
#endif
#ifdef LC_SHA2_256
		"    \"SHA2-256\": [ %s%s%s%s%s%s%s ],\n"
#endif
#ifdef LC_SHA2_512
		"    \"SHA2-512\": [ %s%s%s%s%s%s%s ],\n"
#endif
#ifdef LC_SHA3
		"    \"SHA3 family\": [ %s%s%s%s%s%s%s%s ],\n"
#endif
#ifdef LC_KYBER
		"    \"ML-KEM\": [ %s%s%s%s%s%s ],\n"
#endif
#ifdef LC_DILITHIUM
		"    \"ML-DSA\": [ %s%s%s%s%s%s ],\n"
#endif
#ifdef LC_SPHINCS
		"    \"SLH-DSA\": [ %s%s%s ],\n"
#endif
#ifdef LC_BIKE
		"    \"BIKE\": [ %s%s%s ],\n"
#endif
#ifdef LC_HQC
		"    \"HQC\": [ %s%s ],\n"
#endif
#ifdef LC_SNTRUP
		"    \"SNTRUP\": [ %s%s ],\n"
#endif
#ifdef LC_CURVE25519
		"    \"Curve25519\": [ %s%s%s%s ],\n"
#endif
#ifdef LC_CURVE448
		"    \"Curve448\": [ %s%s ],\n"
#endif
		"    \"GF\": [ %s%s%s%s ]\n"
		"  }\n"
		"}\n",
		LC_SEEDED_RNG_INSTANCES,
		fips140_mode_enabled() ? "true" : "false"

	/* AES */
#ifdef LC_AES
		,
		(lc_aes_c == lc_aes_sbox) ? "\"C=SBox\"" : "\"C=CT\"",
		(lc_aes_aesni && lc_aes_aesni != lc_aes_c) ? ", \"AESNI\"" : "",
		(lc_aes_armce && lc_aes_armce != lc_aes_c) ? ", \"ARM-CE\"" : "",
		(lc_aes_riscv64 && lc_aes_riscv64 != lc_aes_c) ? ", \"RISCV64\"" : ""
#endif

	/* ChaCha20 */
#ifdef LC_CHACHA20
		,
		"\"C\"",
		(lc_chacha20_neon && lc_chacha20_neon != lc_chacha20_c) ?
			", \"Neon\"" :
			"",
		(lc_chacha20_avx512 && lc_chacha20_avx512 != lc_chacha20_c) ?
			", \"AVX512\"" :
			"",
		(lc_chacha20_avx2 && lc_chacha20_avx2 != lc_chacha20_c) ?
			", \"AVX2\"" :
			"",
		(lc_chacha20_riscv64_v_zbb &&
		 lc_chacha20_riscv64_v_zbb != lc_chacha20_c) ?
			", \"RISCV64-Zbb\"" :
			""
#endif

	/* SHA2-256 */
#ifdef LC_SHA2_256
		,
		"\"C\"",
		(lc_sha256_shani && lc_sha256_shani != lc_sha256_c) ?
			", \"SHANI\"" :
			"",
		(lc_sha256_avx2 && lc_sha256_avx2 != lc_sha256_c) ?
			", \"AVX2\"" :
			"",
		(lc_sha256_arm_ce && lc_sha256_arm_ce != lc_sha256_c) ?
			", \"ARM-CE\"" :
			"",
		(lc_sha256_arm_neon && lc_sha256_arm_neon != lc_sha256_c) ?
			", \"ARM-Neon\"" :
			"",
		(lc_sha256_riscv && lc_sha256_riscv != lc_sha256_c) ?
			", \"RISCV64\"" :
			"",
		(lc_sha256_riscv_zbb && lc_sha256_riscv_zbb != lc_sha256_c) ?
			", \"RISCV64-Zbb\"" :
			""
#endif

	/* SHA2-512 */
#ifdef LC_SHA2_512
		,
		"\"C\"",
		(lc_sha512_shani && lc_sha512_shani != lc_sha512_c) ?
			", \"SHANI-512\"" :
			"",
		(lc_sha512_avx2 && lc_sha512_avx2 != lc_sha512_c) ?
			", \"AVX2\"" :
			"",
		(lc_sha512_arm_ce && lc_sha512_arm_ce != lc_sha512_c) ?
			", \"ARM-CE\"" :
			"",
		(lc_sha512_arm_neon && lc_sha512_arm_neon != lc_sha512_c) ?
			", \"ARM-Neon\"" :
			"",
		(lc_sha512_riscv && lc_sha512_riscv != lc_sha512_c) ?
			", \"RISCV64\"" :
			"",
		(lc_sha512_riscv_zbb && lc_sha512_riscv_zbb != lc_sha512_c) ?
			", \"RISCV64-Zbb\"" :
			""
#endif

	/* SHA3 */
#ifdef LC_SHA3
		,
		"\"C\"",
		(lc_sha3_256_avx512 && lc_sha3_256_avx512 != lc_sha3_256_c) ?
			", \"AVX512\"" :
			"",
		(lc_sha3_256_avx2 && lc_sha3_256_avx2 != lc_sha3_256_c) ?
			", \"AVX2\", \"AVX2-4x\"" :
			"",
		(lc_sha3_256_arm_neon &&
		 lc_sha3_256_arm_neon != lc_sha3_256_c) ?
			", \"ARM-Neon\"" :
			"",
		(lc_sha3_256_arm_ce && lc_sha3_256_arm_ce != lc_sha3_256_c) ?
			", \"ARM-CE\"" :
			"",
		(lc_sha3_256_arm_asm && lc_sha3_256_arm_asm != lc_sha3_256_c) ?
			", \"ARMv8\", \"ARMv8-2x\"" :
			"",
		(lc_sha3_256_riscv_asm_zbb &&
		 lc_sha3_256_riscv_asm_zbb != lc_sha3_256_c) ?
			", \"RISCV64-Zbb\"" :
			"",
		(lc_sha3_256_riscv_asm &&
		 lc_sha3_256_riscv_asm != lc_sha3_256_c) ?
			", \"RISCV64\"" :
			""
#endif

	/* Kyber */
#ifdef LC_KYBER
		,
		"\"C\"",
		avx2, armv7, armv8, riscv64, riscv64_rvv_vlen

#endif /* LC_KYBER */

	/* Dilithium */
#ifdef LC_DILITHIUM
		,
		"\"C\"",
		avx2, armv7, armv8, riscv64, riscv64_rvv
#endif /* LC_DILITHIUM */

	/* Sphincs+ */
#ifdef LC_SPHINCS
		,
		"\"C\"",
		avx2, armv8
#endif /* LC_DILITHIUM */

	/* Bike */
#ifdef LC_BIKE
		,
		"\"C\"",
		avx2, avx512
#endif /* LC_BIKE */

	/* HQC */
#ifdef LC_HQC
		,
		"\"C\"",
		avx2
#endif /* LC_HQC */

	/* SNTRUP */
#ifdef LC_SNTRUP
		,
		"\"C\"",
		avx2
#endif /* LC_SNTRUP */

	/* Curve25519 */
#ifdef LC_CURVE25519
		,
		"\"C\"",
		avx2, armv7, armv8
#endif /* LC_CURVE25519 */

	/* Curve448 */
#ifdef LC_CURVE448
		,
		"\"C\"",
		avx2
#endif /* LC_CURVE448 */

		/* GF */
		,
		"\"C\"",
		pclmulqdq, pmull, riscv64_rvv_zbb);
	if (printed < 0 || (size_t)printed >= outlen - len) {
		ret = -EOVERFLOW;
		goto out;
	}

#ifdef __clang__
#pragma GCC diagnostic pop
#endif

out:
	lc_free(status_pass);
	return ret;
}
