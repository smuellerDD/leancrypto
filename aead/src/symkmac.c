/* AEAD cipher based on arbitrary symmetric algorithm and KMAC
 *
 * Copyright (C) 2023 - 2026, Stephan Mueller <smueller@chronox.de>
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

#include "alignment.h"
#include "compare.h"
#include "fips_mode.h"
#include "lc_aes.h"
#include "lc_kmac.h"
#include "lc_memcmp_secure.h"
#include "lc_symkmac.h"
#include "math_helper.h"
#include "ret_checkers.h"
#include "sym_internal.h"
#include "timecop.h"
#include "visibility.h"

static int lc_kh_setkey_nocheck(void *state, const uint8_t *key, size_t keylen,
				const uint8_t *iv, size_t ivlen);
static void lc_kh_selftest(void)
{
	LC_FIPS_RODATA_SECTION
	static const uint8_t in[] = {
		FIPS140_MOD(0x00),
		0x01,
		0x02,
		0x03,
		0x04,
		0x05,
		0x06,
		0x07,
		0x08,
		0x09,
		0x0a,
		0x0b,
		0x0c,
		0x0d,
		0x0e,
		0x0f,
		0x10,
		0x11,
		0x12,
		0x13,
		0x14,
		0x15,
		0x16,
		0x17,
		0x18,
		0x19,
		0x1a,
		0x1b,
		0x1c,
		0x1d,
		0x1e,
		0x1f,
		0x20,
		0x21,
		0x22,
		0x23,
		0x24,
		0x25,
		0x26,
		0x27,
		0x28,
		0x29,
		0x2a,
		0x2b,
		0x2c,
		0x2d,
		0x2e,
		0x2f,
		0x30,
		0x31,
		0x32,
		0x33,
		0x34,
		0x35,
		0x36,
		0x37,
		0x38,
		0x39,
		0x3a,
		0x3b,
		0x3c,
		0x3d,
		0x3e,
		0x3f,
	};
	LC_FIPS_RODATA_SECTION
	static const uint8_t key[] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
		0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13,
		0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
		0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
		0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31,
		0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b,
		0x3c, 0x3d, 0x3e, 0x3f,
	};
	LC_FIPS_RODATA_SECTION
	static const uint8_t exp_ct[] = {
		0xe1, 0xe3, 0x2f, 0x24, 0xee, 0x4c, 0x9b, 0x47, 0xa1, 0x31,
		0xb5, 0xbd, 0xc6, 0x36, 0x0f, 0x2a, 0x72, 0x6e, 0xc0, 0x43,
		0x89, 0xf7, 0x91, 0xba, 0x34, 0x87, 0xce, 0x1d, 0xe1, 0x38,
		0x91, 0x61, 0x40, 0x2a, 0x2c, 0xb7, 0xe9, 0x76, 0x80, 0xc3,
		0xc4, 0x40, 0x45, 0x16, 0x2e, 0xbd, 0xd2, 0x69, 0x15, 0x59,
		0xba, 0x9c, 0xd4, 0xae, 0x00, 0x59, 0x49, 0x27, 0x2d, 0x50,
		0xd9, 0xd8, 0x04, 0xeb
	};
	LC_FIPS_RODATA_SECTION
	static const uint8_t exp_tag[] = {
		0xfa, 0x3c, 0xc4, 0x08, 0x17, 0xa4, 0x61, 0xfa, 0xa3, 0x78,
		0x63, 0x58, 0xef, 0x1e, 0xe0, 0x92, 0xf8, 0xf4, 0xe3, 0xfc,
		0xb6, 0xf7, 0xa1, 0xa1, 0x90, 0xc6, 0x33, 0xf0, 0x49, 0x0a,
		0x64, 0x58, 0x56, 0x51, 0x72, 0x58, 0x94, 0xf6, 0xc5, 0xb3,
		0x0d, 0x08, 0x2d, 0xc5, 0x97, 0x99, 0xd5, 0x52, 0x8a, 0x2a,
		0x9d, 0xd4, 0x0d, 0x00, 0x06, 0xcd, 0x72, 0x39, 0x8c, 0x03,
		0xb2, 0xeb, 0x6a, 0xa4
	};
	uint8_t act_ct[sizeof(exp_ct)] __align(sizeof(uint32_t));
	uint8_t act_tag[sizeof(exp_tag)] __align(sizeof(uint32_t));

	LC_SELFTEST_RUN(lc_symkmac_aead->algorithm_type);

	LC_KH_CTX_ON_STACK(sh, lc_aes_cbc, lc_cshake256);

	if (lc_kh_setkey_nocheck(sh->aead_state, key, sizeof(key), in, 16))
		goto out;
	lc_aead_encrypt(sh, in, act_ct, sizeof(in), in, sizeof(in), act_tag,
			sizeof(act_tag));
	if (lc_compare_selftest(lc_symkmac_aead->algorithm_type, act_ct, exp_ct,
				sizeof(exp_ct), "Sym/KMAC AEAD encrypt"))
		goto out;
	if (lc_compare_selftest(lc_symkmac_aead->algorithm_type, act_tag,
				exp_tag, sizeof(exp_tag), "Sym/KMAC AEAD tag"))
		goto out;
	lc_aead_zero(sh);

	if (lc_kh_setkey_nocheck(sh->aead_state, key, sizeof(key), in, 16))
		goto out;
	lc_aead_decrypt(sh, act_ct, act_ct, sizeof(act_ct), in, sizeof(in),
			act_tag, sizeof(act_tag));

out:
	lc_compare_selftest(lc_symkmac_aead->algorithm_type, act_ct, in,
			    sizeof(in), "Sym/KMAC AEAD decrypt");
	lc_aead_zero(sh);
}

/**
 * @brief Set the key for the encryption or decryption operation
 *
 * @param [in] state symmetric/KMAC crypt cipher handle
 * @param [in] key Buffer with key
 * @param [in] keylen Length of key buffer
 * @param [in] iv initialization vector to be used - only the IV size of the
 *		  underlying symmetric algorithm is supported
 * @param [in] ivlen length of initialization vector
 *
 * The algorithm supports a key of arbitrary size. The only requirement is that
 * the same key is used for decryption as for encryption.
 */
static int lc_kh_setkey_nocheck(void *state, const uint8_t *key, size_t keylen,
				const uint8_t *iv, size_t ivlen)
{
	struct lc_kh_cryptor *kh = state;
	struct lc_sym_ctx *sym = &kh->sym;
	struct lc_kmac_ctx *auth_ctx = &kh->auth_ctx;
	struct lc_hash_ctx *hash_ctx = &auth_ctx->hash_ctx;
	const struct lc_hash *hash_algo = hash_ctx->hash;
	uint8_t keystream[(256 / 8) * 2];
	int ret = 0;

	CKRET(!iv && !key, -EINVAL);
	CKRET(!iv && ivlen, -EINVAL);

	/*
	 * A key without an IV does not key the state: lc_aead_setkey keeps
	 * the key, and the IV-only lc_aead_setkey that follows sets both.
	 * Until then the cipher and the tag refuse to work instead of using
	 * a zero IV.
	 */
	if (key && !iv)
		goto out;

	if (key) {
		CKINT(lc_kmac_xof(hash_algo, key, keylen, NULL, 0, NULL, 0,
				  keystream, sizeof(keystream)));

		/* Initialize the symmetric algorithm */
		CKINT(lc_sym_init(sym));
		CKINT(lc_sym_setkey(sym, keystream, sizeof(keystream) / 2));

		/* Initialize the authentication algorithm */
		CKINT(lc_kmac_init(auth_ctx, keystream + sizeof(keystream) / 2,
				   sizeof(keystream) / 2, NULL, 0));
	}

	if (iv)
		CKINT(lc_sym_setiv(sym, iv, ivlen));

out:
	lc_memset_secure(keystream, 0, sizeof(keystream));
	return ret;
}

static int lc_kh_setkey(void *state, const uint8_t *key, size_t keylen,
			const uint8_t *iv, size_t ivlen)
{
	lc_kh_selftest();
	LC_SELFTEST_COMPLETED(lc_symkmac_aead->algorithm_type);

	return lc_kh_setkey_nocheck(state, key, keylen, iv, ivlen);
}

static int lc_kh_add_aad(void *state, const uint8_t *aad, size_t aadlen)
{
	struct lc_kh_cryptor *kh = state;
	struct lc_kmac_ctx *auth_ctx = &kh->auth_ctx;

	/*
	 * A key without an IV leaves the state unkeyed: the
	 * KMAC state is not usable until the IV is set.
	 */
	if (!lc_sym_ctx_has_key(&kh->sym))
		return -ENOKEY;

	/* Add the AAD data into the CSHAKE context */
	lc_kmac_update(auth_ctx, aad, aadlen);

	return 0;
}

static int lc_kh_encrypt_tag(void *state, uint8_t *tag, size_t taglen)
{
	struct lc_kh_cryptor *kh = state;
	struct lc_kmac_ctx *auth_ctx = &kh->auth_ctx;
	int ret;

	if (taglen < 8)
		return -EINVAL;

	/* AAD-only input never reaches the cipher: check the key here. */
	if (!lc_sym_ctx_has_key(&kh->sym)) {
		lc_memset_secure(tag, 0, taglen);
		return -ENOKEY;
	}

	/* Generate authentication tag */
	ret = lc_kmac_final_xof(auth_ctx, tag, taglen);
	if (ret < 0)
		lc_memset_secure(tag, 0, taglen);

	return ret;
}

static int lc_kh_decrypt_authenticate(void *state, const uint8_t *tag,
				      size_t taglen)
{
	struct lc_kh_cryptor *kh = state;
	uint8_t calctag[128] __align(sizeof(uint64_t));
	int ret;

	/*
	 * A tag longer than the buffer for the calculated tag is refused, not
	 * cut to its length.
	 */
	if (taglen < 8 || taglen > sizeof(calctag))
		return -EINVAL;

	CKINT(lc_kh_encrypt_tag(kh, calctag, taglen));

	CKRET_HARDENED(lc_memcmp_secure(calctag, taglen, tag, taglen),
		       -EBADMSG);

out:
	lc_memset_secure(calctag, 0, sizeof(calctag));
	return ret;
}

static int lc_kh_encrypt(void *state, const uint8_t *plaintext,
			 uint8_t *ciphertext, size_t datalen)
{
	struct lc_kh_cryptor *kh = state;
	struct lc_kmac_ctx *auth_ctx = &kh->auth_ctx;
	struct lc_sym_ctx *sym = &kh->sym;
	const struct lc_sym *sym_algo = sym->sym;
	size_t trailing_bytes = datalen % sym_algo->blocksize;
	int ret;

	CKINT(lc_sym_encrypt(sym, plaintext, ciphertext, datalen));

	/* Safety-measure to avoid leaking data */
	if (trailing_bytes) {
		lc_memset_secure(ciphertext + datalen - trailing_bytes, 0,
				 trailing_bytes);
	}

	/*
	 * Calculate the authentication MAC over the ciphertext
	 * Perform an Encrypt-Then-MAC operation.
	 */
	lc_kmac_update(auth_ctx, ciphertext, datalen);

out:
	return ret;
}

static int lc_kh_decrypt(void *state, const uint8_t *ciphertext,
			 uint8_t *plaintext, size_t datalen)
{
	struct lc_kh_cryptor *kh = state;
	struct lc_kmac_ctx *auth_ctx = &kh->auth_ctx;
	struct lc_sym_ctx *sym = &kh->sym;
	const struct lc_sym *sym_algo = sym->sym;
	size_t trailing_bytes = datalen % sym_algo->blocksize;
	int ret;

	/*
	 * Calculate the authentication tag over the ciphertext
	 * Perform the reverse of an Encrypt-Then-MAC operation.
	 */
	if (!lc_sym_ctx_has_key(sym)) {
		if (plaintext)
			lc_memset_secure(plaintext, 0, datalen);
		return -ENOKEY;
	}
	lc_kmac_update(auth_ctx, ciphertext, datalen);
	CKINT(lc_sym_decrypt(sym, ciphertext, plaintext, datalen));

	/* Safety-measure to avoid leaking data */
	if (trailing_bytes) {
		lc_memset_secure(plaintext + datalen - trailing_bytes, 0,
				 trailing_bytes);
	}

out:
	return ret;
}

static int lc_kh_encrypt_oneshot(void *state, const uint8_t *plaintext,
				 uint8_t *ciphertext, size_t datalen,
				 const uint8_t *aad, size_t aadlen,
				 uint8_t *tag, size_t taglen)
{
	struct lc_kh_cryptor *kh = state;
	int ret;

	/* Insert the AAD */
	CKINT(lc_kh_add_aad(state, aad, aadlen));

	/* Confidentiality protection: Encrypt data */
	CKINT(lc_kh_encrypt(kh, plaintext, ciphertext, datalen));

	/* Integrity protection: KMAC data */
	CKINT(lc_kh_encrypt_tag(kh, tag, taglen));

out:
	return ret;
}

static int lc_kh_decrypt_oneshot(void *state, const uint8_t *ciphertext,
				 uint8_t *plaintext, size_t datalen,
				 const uint8_t *aad, size_t aadlen,
				 const uint8_t *tag, size_t taglen)
{
	struct lc_kh_cryptor *kh = state;
	int ret;

	/* Insert the AAD */
	CKINT(lc_kh_add_aad(state, aad, aadlen));

	/*
	 * To ensure constant time between passing and failing decryption,
	 * this code first performs the decryption. The decryption results
	 * will need to be discarded if there is an authentication error. Yet,
	 * in case of an authentication error, an attacker cannot deduct that
	 * there is such an error from the timing analysis of this function.
	 */
	/* Confidentiality protection: decrypt data */
	CKINT(lc_kh_decrypt(kh, ciphertext, plaintext, datalen));

	/* Integrity protection: verify MAC of data */
	CKINT_HARDENED(lc_kh_decrypt_authenticate(kh, tag, taglen));

out:
	return ret;
}

LC_INTERFACE_FUNCTION(int, lc_kh_alloc, const struct lc_sym *sym,
		      const struct lc_hash *hash, struct lc_aead_ctx **ctx)
{
	struct lc_aead_ctx *tmp = NULL;
	int ret;

	ret = lc_alloc_aligned((void **)&tmp, LC_HASH_COMMON_ALIGNMENT,
			       LC_KH_CTX_SIZE);
	if (ret)
		return ret;

	LC_KH_SET_CTX(tmp, sym, hash);

	*ctx = tmp;

	return 0;
}

static void lc_kh_zero(void *state)
{
	struct lc_kh_cryptor *kh = state;

	if (!kh)
		return;
	lc_kmac_zero(&kh->auth_ctx);
	lc_sym_zero(&kh->sym);
}

static const struct lc_aead _lc_symkmac_aead = {
	.setkey = lc_kh_setkey,
	.encrypt = lc_kh_encrypt_oneshot,
	.enc_init = lc_kh_add_aad,
	.enc_update = lc_kh_encrypt,
	.enc_final = lc_kh_encrypt_tag,
	.decrypt = lc_kh_decrypt_oneshot,
	.dec_init = lc_kh_add_aad,
	.dec_update = lc_kh_decrypt,
	.dec_final = lc_kh_decrypt_authenticate,
	.zero = lc_kh_zero,
	.algorithm_type = LC_ALG_STATUS_SYM_KMAC,
};
LC_INTERFACE_SYMBOL(const struct lc_aead *,
		    lc_symkmac_aead) = &_lc_symkmac_aead;
