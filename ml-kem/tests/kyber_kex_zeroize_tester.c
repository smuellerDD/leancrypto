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

/*
 * The generic KEX initiator APIs, plain and hybrid, must erase the preceding
 * ephemeral key and transport key, also when the request fails or uses a
 * smaller parameter set than the one previously held in the union.
 */

#include "ext_headers_internal.h"
#include "lc_kyber.h"
#include "lc_rng.h"
#include "ret_checkers.h"
#include "small_stack_support.h"
#include "visibility.h"

static int buf_is_zero(const void *buf, size_t len, const char *name)
{
	const uint8_t *p = buf;
	size_t i;

	for (i = 0; i < len; i++) {
		if (p[i]) {
			printf("%s: non-zero byte at offset %zu\n", name, i);
			return 1;
		}
	}

	return 0;
}

#define KEX_ZEROIZE_TEST(curve, typ, kex)                                      \
	static int kex_##curve##_zeroize_tester(void)                          \
	{                                                                      \
		struct workspace {                                             \
			struct lc_##typ##_pk pk_r, pk_e_i;                     \
			struct lc_##typ##_sk sk_r, sk_e;                       \
			struct lc_##typ##_ct ct_e_i;                           \
			struct lc_##typ##_ss tk;                               \
		};                                                             \
		int ret = 0, rc;                                               \
		LC_DECLARE_MEM(ws, struct workspace, sizeof(uint64_t));        \
                                                                               \
		/* Rejected parameter set: old secrets must be erased */       \
		memset(&ws->sk_e, 0xff, sizeof(ws->sk_e));                     \
		memset(&ws->tk, 0xff, sizeof(ws->tk));                         \
		ws->pk_r.kyber_type = LC_KYBER_UNKNOWN;                        \
		rc = lc_##kex##_uake_initiator_init(&ws->pk_e_i, &ws->ct_e_i,  \
						    &ws->tk, &ws->sk_e,        \
						    &ws->pk_r);                \
		if (rc != -EOPNOTSUPP) {                                       \
			printf(#curve " UAKE: unexpected return %d\n", rc);    \
			ret = 1;                                               \
		}                                                              \
		ret += buf_is_zero(&ws->sk_e, sizeof(ws->sk_e),                \
				   #curve " UAKE sk_e on error");              \
		ret += buf_is_zero(&ws->tk, sizeof(ws->tk),                    \
				   #curve " UAKE tk on error");                \
                                                                               \
		memset(&ws->sk_e, 0xff, sizeof(ws->sk_e));                     \
		memset(&ws->tk, 0xff, sizeof(ws->tk));                         \
		rc = lc_##kex##_ake_initiator_init(&ws->pk_e_i, &ws->ct_e_i,   \
						   &ws->tk, &ws->sk_e,         \
						   &ws->pk_r);                 \
		if (rc != -EOPNOTSUPP) {                                       \
			printf(#curve " AKE: unexpected return %d\n", rc);     \
			ret = 1;                                               \
		}                                                              \
		ret += buf_is_zero(&ws->sk_e, sizeof(ws->sk_e),                \
				   #curve " AKE sk_e on error");               \
		ret += buf_is_zero(&ws->tk, sizeof(ws->tk),                    \
				   #curve " AKE tk on error");                 \
                                                                               \
		KEX_ZEROIZE_TAIL_TEST(curve, typ, kex)                         \
                                                                               \
		LC_RELEASE_MEM(ws);                                            \
		return ret;                                                    \
	}

#ifdef LC_KYBER_512_ENABLED
/*
 * Successful request with the smallest parameter set after the union was
 * filled: the bytes beyond the used member must not keep old secrets.
 */
#define KEX_ZEROIZE_TAIL_TEST(curve, typ, kex)                                 \
	memset(&ws->sk_e, 0xff, sizeof(ws->sk_e));                             \
	memset(&ws->tk, 0xff, sizeof(ws->tk));                                 \
	CKINT(lc_##typ##_keypair(&ws->pk_r, &ws->sk_r, lc_seeded_rng,          \
				 LC_KYBER_512));                               \
	CKINT(lc_##kex##_uake_initiator_init(&ws->pk_e_i, &ws->ct_e_i,         \
					     &ws->tk, &ws->sk_e, &ws->pk_r));  \
	ret += buf_is_zero((uint8_t *)&ws->sk_e.key.sk_512 +                   \
				   sizeof(ws->sk_e.key.sk_512),                \
			   sizeof(ws->sk_e) -                                  \
				   (size_t)((uint8_t *)&ws->sk_e.key.sk_512 -  \
					    (uint8_t *)&ws->sk_e) -            \
				   sizeof(ws->sk_e.key.sk_512),                \
			   #curve " UAKE sk_e union tail");                    \
	ret += buf_is_zero((uint8_t *)&ws->tk.key.ss_512 +                     \
				   sizeof(ws->tk.key.ss_512),                  \
			   sizeof(ws->tk) -                                    \
				   (size_t)((uint8_t *)&ws->tk.key.ss_512 -    \
					    (uint8_t *)&ws->tk) -              \
				   sizeof(ws->tk.key.ss_512),                  \
			   #curve " UAKE tk union tail");                      \
	out:
#else
#define KEX_ZEROIZE_TAIL_TEST(curve, typ, kex)
#endif

KEX_ZEROIZE_TEST(plain, kyber, kex)

#ifdef LC_KYBER_X25519_KEM
KEX_ZEROIZE_TEST(x25519, kyber_x25519, kex_x25519)
#endif

#ifdef LC_KYBER_X448_KEM
KEX_ZEROIZE_TEST(x448, kyber_x448, kex_x448)
#endif

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	int ret = 0;

	(void)argc;
	(void)argv;

	ret += kex_plain_zeroize_tester();
#ifdef LC_KYBER_X25519_KEM
	ret += kex_x25519_zeroize_tester();
#endif
#ifdef LC_KYBER_X448_KEM
	ret += kex_x448_zeroize_tester();
#endif

	return !!ret;
}
