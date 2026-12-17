/*
 * Copyright (C) 2024 - 2026, Stephan Mueller <smueller@chronox.de>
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

#ifndef ED448_PCT_H
#define ED448_PCT_H

#include "ed448_ctx.h"
#include "fips_mode.h"
#include "ret_checkers.h"
#include "small_stack_support.h"
#include "visibility.h"

#ifdef __cplusplus
extern "C" {
#endif

static inline int _lc_ed448_pct_fips(const struct lc_ed448_pk *pk,
				     const struct lc_ed448_sk *sk)
{
	struct workspace {
		uint8_t m[32];
		struct lc_ed448_sig sig;
	};
	int ret;
	LC_DECLARE_MEM(ws, struct workspace, sizeof(uint64_t));

	/*
	 * Not lc_ed448_sign/lc_ed448_verify: they refuse to operate unless
	 * non-PQC algorithms are enabled, which would fail the PCT of the
	 * ML-DSA-Ed448 key generation.
	 */
	CKINT(lc_ed448_sign_ctx(&ws->sig, ws->m, sizeof(ws->m), sk,
				lc_seeded_rng, NULL));
	CKINT(lc_ed448_verify_ctx(&ws->sig, ws->m, sizeof(ws->m), pk, NULL));

out:
	LC_RELEASE_MEM(ws);
	return ret;
}

static inline int lc_ed448_pct_fips(const struct lc_ed448_pk *pk,
				    const struct lc_ed448_sk *sk)
{
	FIPS140_PCT_LOOP(_lc_ed448_pct_fips(pk, sk), LC_ALG_STATUS_ED448_KEYGEN)

	return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* ED448_PCT_H */
