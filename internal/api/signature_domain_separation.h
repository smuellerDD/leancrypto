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

#ifndef SIGNATURE_DOMAIN_SEPARATION_H
#define SIGNATURE_DOMAIN_SEPARATION_H

#include "helper.h"
#include "lc_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Values of the composite parameter: the traditional algorithm that is paired
 * with ML-DSA, if any. The composite label depends on both, the ML-DSA NIST
 * category and the traditional algorithm.
 */
#define LC_COMPOSITE_NONE 0
#define LC_COMPOSITE_ED25519 1
#define LC_COMPOSITE_ED448 2

/* Obtain the composite type from a struct lc_dilithium_ctx */
#define LC_DILITHIUM_COMPOSITE_TYPE(ctx)                                       \
	((ctx)->composite_algorithm ?                                          \
		 ((ctx)->composite_ed448 ? LC_COMPOSITE_ED448 :                \
					   LC_COMPOSITE_ED25519) :             \
		 LC_COMPOSITE_NONE)

int signature_domain_separation(struct lc_hash_ctx *hash_ctx,
				unsigned int ml_dsa_internal,
				const struct lc_hash *signature_prehash_type,
				const uint8_t *userctx, size_t userctxlen,
				const uint8_t *m, size_t mlen,
				uint8_t composite, uint8_t nist_category);
int signature_ph_oids(struct lc_hash_ctx *hash_ctx,
		      const struct lc_hash *signature_prehash_type,
		      const uint8_t *m, size_t mlen, uint8_t nist_category);
int signature_ph_xof_digestsize(struct lc_hash_ctx *hash_ctx,
				const struct lc_hash *signature_prehash_type);
int composite_signature_domain_separation(struct lc_hash_ctx *hash_ctx,
					  const uint8_t *userctx,
					  size_t userctxlen,
					  uint8_t nist_category,
					  uint8_t composite);

#ifdef __cplusplus
}
#endif

#endif /* SIGNATURE_DOMAIN_SEPARATION_H */
