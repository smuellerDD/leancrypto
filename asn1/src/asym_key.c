/*
 * Copyright (C) 2024 - 2026, Stephan Mueller <smueller@chronox.de>
 *
 * License: see LICENSE file in root directory
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ALL OF
 * WHICH ARE HEREBY DISCLAIMED.  NO EVENT SHALL THE AUTHOR BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING ANY WAY OF THE
 * USE OF THIS SOFTWARE, EVEN IF NOT ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 */

#include "asn1.h"
#include "asn1_debug.h"
#include "asym_key_dilithium.h"
#include "asym_key_dilithium_ed25519.h"
#include "asym_key_dilithium_ed448.h"
#include "asym_key_ed25519.h"
#include "asym_key_ed448.h"
#include "asym_key_sphincs.h"
#include "ext_headers_internal.h"
#include "lc_hash.h"
#include "lc_x509_generator.h"
#include "math_helper.h"
#include "ret_checkers.h"
#include "small_stack_support.h"
#include "x509_algorithm_mapper.h"

/*
 * Zeroize a public key signature.
 */
void lc_public_key_signature_clear(struct lc_public_key_signature *sig)
{
	if (!sig)
		return;

	lc_memset_secure(sig, 0, sizeof(struct lc_public_key_signature));
}

/*
 * Zeroize a public key algorithm key.
 */
void lc_public_key_clear(struct lc_public_key *key)
{
	if (!key)
		return;

	lc_memset_secure(key, 0, sizeof(struct lc_public_key));
}

/*
 * Verify a signature using a public key.
 */
int lc_public_key_verify_signature(const struct lc_public_key *pkey,
				   const struct lc_public_key_signature *sig)
{
	int ret;

	printf_debug("==>%s()\n", __func__);

	CKNULL(pkey, -EFAULT);
	CKNULL(sig, -EFAULT);
	if (!sig->s)
		return -EFAULT;

	/*
	 * If the signature specifies a public key algorithm, it *must* match
	 * the key's actual public key algorithm.
	 */
	if (sig->pkey_algo > LC_SIG_UNKNOWN &&
	    (pkey->pkey_algo != sig->pkey_algo))
		return -EKEYREJECTED;

	/*
	 * Check that the used hashing algorithm is of sufficient size.
	 * But that check is only needed if we received a hash algorithm.
	 */
	if (sig->hash_algo)
		CKINT(lc_x509_sig_check_hash(pkey->pkey_algo, sig->hash_algo));

	switch (pkey->pkey_algo) {
	case LC_SIG_DILITHIUM_44:
	case LC_SIG_DILITHIUM_65:
	case LC_SIG_DILITHIUM_87:
		CKINT_HARDENED(
			public_key_verify_signature_dilithium(pkey, sig));
		break;
	case LC_SIG_DILITHIUM_44_ED25519:
	case LC_SIG_DILITHIUM_65_ED25519:
	case LC_SIG_DILITHIUM_87_ED25519:
		CKINT_HARDENED(public_key_verify_signature_dilithium_ed25519(
			pkey, sig));
		break;
	case LC_SIG_DILITHIUM_44_ED448:
	case LC_SIG_DILITHIUM_65_ED448:
	case LC_SIG_DILITHIUM_87_ED448:
		CKINT_HARDENED(
			public_key_verify_signature_dilithium_ed448(pkey, sig));
		break;
	case LC_SIG_SPHINCS_SHAKE_128F:
	case LC_SIG_SPHINCS_SHAKE_192F:
	case LC_SIG_SPHINCS_SHAKE_256F:
		CKINT_HARDENED(
			public_key_verify_signature_sphincs(pkey, sig, 1));
		break;
	case LC_SIG_SPHINCS_SHAKE_128S:
	case LC_SIG_SPHINCS_SHAKE_192S:
	case LC_SIG_SPHINCS_SHAKE_256S:
		CKINT_HARDENED(
			public_key_verify_signature_sphincs(pkey, sig, 0));
		break;

	case LC_SIG_ED25519:
		CKINT_HARDENED(public_key_verify_signature_ed25519(pkey, sig));
		break;

	case LC_SIG_ED448:
		CKINT_HARDENED(public_key_verify_signature_ed448(pkey, sig));
		break;

	case LC_SIG_RSA_PKCS1:
	case LC_SIG_RSA_PKCS1_SHA2_256:
	case LC_SIG_RSA_PKCS1_SHA2_384:
	case LC_SIG_RSA_PKCS1_SHA2_512:
	case LC_SIG_RSA_PKCS1_SHA3_256:
	case LC_SIG_RSA_PKCS1_SHA3_384:
	case LC_SIG_RSA_PKCS1_SHA3_512:
	case LC_SIG_ECDSA_X963:
	case LC_SIG_ECDSA_X963_SHA2_256:
	case LC_SIG_ECDSA_X963_SHA2_384:
	case LC_SIG_ECDSA_X963_SHA2_512:
	case LC_SIG_ECDSA_X963_SHA3_256:
	case LC_SIG_ECDSA_X963_SHA3_384:
	case LC_SIG_ECDSA_X963_SHA3_512:
	case LC_SIG_ECRDSA_PKCS1:
	case LC_SIG_SM2:
	case LC_SIG_UNKNOWN:
		printf_debug("Unimplemented asymmetric algorithm %u\n",
			     pkey->pkey_algo);
		fallthrough;
	default:
		/* Unknown public key algorithm */
		ret = -ENOPKG;
	}

out:
	printf_debug("<==%s() = %d\n", __func__, ret);
	return ret;
}

/*
 * Generate a signature using a secret key.
 */
int lc_public_key_generate_signature(const struct lc_x509_key_data *key,
				     const struct lc_public_key_signature *sig,
				     uint8_t *sig_data, size_t *available_len)
{
	int ret;

	printf_debug("==>%s()\n", __func__);

	CKNULL(key, -EFAULT);
	CKNULL(sig, -EFAULT);
	CKNULL(sig_data, -EFAULT);
	CKNULL(available_len, -EFAULT);

	switch (key->sig_type) {
	case LC_SIG_DILITHIUM_44:
	case LC_SIG_DILITHIUM_65:
	case LC_SIG_DILITHIUM_87:
		CKINT(public_key_generate_signature_dilithium(
			key, sig, sig_data, available_len));
		break;
	case LC_SIG_DILITHIUM_44_ED25519:
	case LC_SIG_DILITHIUM_65_ED25519:
	case LC_SIG_DILITHIUM_87_ED25519:
		CKINT(public_key_generate_signature_dilithium_ed25519(
			key, sig, sig_data, available_len));
		break;
	case LC_SIG_DILITHIUM_44_ED448:
	case LC_SIG_DILITHIUM_65_ED448:
	case LC_SIG_DILITHIUM_87_ED448:
		CKINT(public_key_generate_signature_dilithium_ed448(
			key, sig, sig_data, available_len));
		break;
	case LC_SIG_SPHINCS_SHAKE_128F:
	case LC_SIG_SPHINCS_SHAKE_192F:
	case LC_SIG_SPHINCS_SHAKE_256F:
		CKINT(public_key_generate_signature_sphincs(key, sig, sig_data,
							    available_len, 1));
		break;
	case LC_SIG_SPHINCS_SHAKE_128S:
	case LC_SIG_SPHINCS_SHAKE_192S:
	case LC_SIG_SPHINCS_SHAKE_256S:
		CKINT(public_key_generate_signature_sphincs(key, sig, sig_data,
							    available_len, 0));
		break;

	case LC_SIG_ED25519:
		CKINT(public_key_generate_signature_ed25519(key, sig, sig_data,
							    available_len));
		break;

	case LC_SIG_ED448:
		CKINT(public_key_generate_signature_ed448(key, sig, sig_data,
							  available_len));
		break;

	case LC_SIG_RSA_PKCS1:
	case LC_SIG_RSA_PKCS1_SHA2_256:
	case LC_SIG_RSA_PKCS1_SHA2_384:
	case LC_SIG_RSA_PKCS1_SHA2_512:
	case LC_SIG_RSA_PKCS1_SHA3_256:
	case LC_SIG_RSA_PKCS1_SHA3_384:
	case LC_SIG_RSA_PKCS1_SHA3_512:
	case LC_SIG_ECDSA_X963:
	case LC_SIG_ECDSA_X963_SHA2_256:
	case LC_SIG_ECDSA_X963_SHA2_384:
	case LC_SIG_ECDSA_X963_SHA2_512:
	case LC_SIG_ECDSA_X963_SHA3_256:
	case LC_SIG_ECDSA_X963_SHA3_384:
	case LC_SIG_ECDSA_X963_SHA3_512:
	case LC_SIG_ECRDSA_PKCS1:
	case LC_SIG_SM2:
	case LC_SIG_UNKNOWN:
		printf_debug("Unimplemented asymmetric algorithm %u\n",
			     key->sig_type);
		fallthrough;
	default:
		/* Unknown public key algorithm */
		ret = -ENOPKG;
	}

out:
	printf_debug("<==%s() = %d\n", __func__, ret);
	return ret;
}

/*
 * Find the location of the public key in the X.509 data stream and store them
 * in the context.
 *
 * NOTE, only pointers to the DER data stream are set.
 */
int lc_public_key_extract_from_keys(const struct lc_x509_key_data *key,
				    uint8_t *dst_data, size_t *available_len)
{
#ifdef LC_X509_GENERATOR
	size_t pklen = 0;
	uint8_t *ptr;
	int ret;

	if (key->pk.dilithium_pk) {
		/*
		 * The caller provided the key data, e.g. from a key generation
		 * call.
		 */

		switch (key->sig_type) {
		case LC_SIG_DILITHIUM_44:
		case LC_SIG_DILITHIUM_65:
		case LC_SIG_DILITHIUM_87:
#ifdef LC_DILITHIUM
			CKINT(lc_dilithium_pk_ptr(&ptr, &pklen,
						  key->pk.dilithium_pk));
#else
			return -ENOPKG;
#endif
			break;
		case LC_SIG_SPHINCS_SHAKE_128F:
		case LC_SIG_SPHINCS_SHAKE_128S:
		case LC_SIG_SPHINCS_SHAKE_192F:
		case LC_SIG_SPHINCS_SHAKE_192S:
		case LC_SIG_SPHINCS_SHAKE_256F:
		case LC_SIG_SPHINCS_SHAKE_256S:
#ifdef LC_SPHINCS
			CKINT(lc_sphincs_pk_ptr(&ptr, &pklen,
						key->pk.sphincs_pk));
#else
			return -ENOPKG;
#endif
			break;
		case LC_SIG_DILITHIUM_44_ED25519:
		case LC_SIG_DILITHIUM_65_ED25519:
		case LC_SIG_DILITHIUM_87_ED25519:
			CKINT(public_key_encode_dilithium_ed25519(
				dst_data, available_len, key));
			goto out;
			break;
		case LC_SIG_DILITHIUM_44_ED448:
		case LC_SIG_DILITHIUM_65_ED448:
		case LC_SIG_DILITHIUM_87_ED448:
			CKINT(public_key_encode_dilithium_ed448(
				dst_data, available_len, key));
			goto out;
			break;

		case LC_SIG_ED25519:
#ifdef LC_DILITHIUM_ED25519
			CKINT(lc_ed25519_pk_ptr(&ptr, &pklen,
						key->pk.ed25519_pk));
#else
			return -ENOPKG;
#endif
			break;

		case LC_SIG_ED448:
#ifdef LC_DILITHIUM_ED448
			CKINT(lc_ed448_pk_ptr(&ptr, &pklen, key->pk.ed448_pk));
#else
			return -ENOPKG;
#endif
			break;

		case LC_SIG_RSA_PKCS1:
		case LC_SIG_RSA_PKCS1_SHA2_256:
		case LC_SIG_RSA_PKCS1_SHA2_384:
		case LC_SIG_RSA_PKCS1_SHA2_512:
		case LC_SIG_RSA_PKCS1_SHA3_256:
		case LC_SIG_RSA_PKCS1_SHA3_384:
		case LC_SIG_RSA_PKCS1_SHA3_512:
		case LC_SIG_ECDSA_X963:
		case LC_SIG_ECDSA_X963_SHA2_256:
		case LC_SIG_ECDSA_X963_SHA2_384:
		case LC_SIG_ECDSA_X963_SHA2_512:
		case LC_SIG_ECDSA_X963_SHA3_256:
		case LC_SIG_ECDSA_X963_SHA3_384:
		case LC_SIG_ECDSA_X963_SHA3_512:
		case LC_SIG_ECRDSA_PKCS1:
		case LC_SIG_SM2:
		case LC_SIG_UNKNOWN:
		default:
			return -ENOPKG;
		}
	} else {
		ret = -ENOENT;
		goto out;
	}

	CKINT(lc_x509_sufficient_size(available_len, pklen));

	/* Set the BIT STRING metadata */
	if (pklen) {
		memcpy(dst_data, ptr, pklen);
		*available_len -= pklen;
	}

out:
	return ret;
#else
	(void)key;
	(void)dst_data;
	(void)available_len;
	return -EOPNOTSUPP;
#endif
}

int lc_public_key_extract(struct x509_generate_context *ctx, uint8_t *dst_data,
			  size_t *available_len)
{
#ifdef LC_X509_GENERATOR
	const struct lc_x509_certificate *cert = ctx->cert;
	const struct lc_x509_key_data *key = &cert->pub_gen_data;
	int ret = lc_public_key_extract_from_keys(key, dst_data, available_len);

	if (ret == -ENOENT) {
		size_t pklen = 0;
		uint8_t *ptr;

		/*
		 * The caller may, however, also provide a public key straight
		 * from a parsed certificate where decoded key is present.
		 */
		const struct lc_public_key *pub = &cert->pub;

		/* unconstify harmless as pointer is only read */
		ptr = (uint8_t *)pub->key;
		pklen = pub->keylen;

		CKINT(lc_x509_sufficient_size(available_len, pklen));

		/* Set the BIT STRING metadata */
		if (pklen) {
			memcpy(dst_data, ptr, pklen);
			*available_len -= pklen;
		}
	}

out:
	return ret;

#else
	(void)ctx;
	(void)dst_data;
	(void)available_len;
	return -EOPNOTSUPP;
#endif
}

/*
 * Return the signature size of a given signature type
 */
int lc_public_key_signature_size(size_t *siglen, enum lc_sig_types sig_type)
{
	int ret = 0;

	switch (sig_type) {
	case LC_SIG_DILITHIUM_44:
#ifdef LC_DILITHIUM_44_ENABLED
		*siglen = lc_dilithium_sig_size(LC_DILITHIUM_44);
#else
		*siglen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_DILITHIUM_65:
#ifdef LC_DILITHIUM_65_ENABLED
		*siglen = lc_dilithium_sig_size(LC_DILITHIUM_65);
#else
		*siglen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_DILITHIUM_87:
#ifdef LC_DILITHIUM_87_ENABLED
		*siglen = lc_dilithium_sig_size(LC_DILITHIUM_87);
#else
		*siglen = 0;
		return -ENOPKG;
#endif
		break;

	case LC_SIG_SPHINCS_SHAKE_128F:
#ifdef LC_SPHINCS_SHAKE_128f_ENABLED
		*siglen = lc_sphincs_sig_size(LC_SPHINCS_SHAKE_128f);
#else
		*siglen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_128S:
#ifdef LC_SPHINCS_SHAKE_128s_ENABLED
		*siglen = lc_sphincs_sig_size(LC_SPHINCS_SHAKE_128s);
#else
		*siglen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_192F:
#ifdef LC_SPHINCS_SHAKE_192f_ENABLED
		*siglen = lc_sphincs_sig_size(LC_SPHINCS_SHAKE_192f);
#else
		*siglen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_192S:
#ifdef LC_SPHINCS_SHAKE_192s_ENABLED
		*siglen = lc_sphincs_sig_size(LC_SPHINCS_SHAKE_192s);
#else
		*siglen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_256F:
#ifdef LC_SPHINCS_SHAKE_256f_ENABLED
		*siglen = lc_sphincs_sig_size(LC_SPHINCS_SHAKE_256f);
#else
		*siglen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_256S:
#ifdef LC_SPHINCS_SHAKE_256s_ENABLED
		*siglen = lc_sphincs_sig_size(LC_SPHINCS_SHAKE_256s);
#else
		*siglen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;

	case LC_SIG_DILITHIUM_44_ED25519:
#if defined(LC_DILITHIUM_ED25519) && defined(LC_DILITHIUM_44_ENABLED)
		CKINT(public_key_signature_size_dilithium_ed25519(
			LC_DILITHIUM_44, siglen));
#else
		*siglen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;
	case LC_SIG_DILITHIUM_65_ED25519:
#if defined(LC_DILITHIUM_ED25519) && defined(LC_DILITHIUM_65_ENABLED)
		CKINT(public_key_signature_size_dilithium_ed25519(
			LC_DILITHIUM_65, siglen));
#else
		*siglen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;
	case LC_SIG_DILITHIUM_87_ED25519:
#if defined(LC_DILITHIUM_ED25519) && defined(LC_DILITHIUM_87_ENABLED)
		CKINT(public_key_signature_size_dilithium_ed25519(
			LC_DILITHIUM_87, siglen));
#else
		*siglen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;
	case LC_SIG_DILITHIUM_44_ED448:
#if defined(LC_DILITHIUM_ED448) && defined(LC_DILITHIUM_44_ENABLED)
		CKINT(public_key_signature_size_dilithium_ed448(LC_DILITHIUM_44,
								siglen));
#else
		*siglen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;
	case LC_SIG_DILITHIUM_65_ED448:
#if defined(LC_DILITHIUM_ED448) && defined(LC_DILITHIUM_65_ENABLED)
		CKINT(public_key_signature_size_dilithium_ed448(LC_DILITHIUM_65,
								siglen));
#else
		*siglen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;
	case LC_SIG_DILITHIUM_87_ED448:
#if defined(LC_DILITHIUM_ED448) && defined(LC_DILITHIUM_87_ENABLED)
		CKINT(public_key_signature_size_dilithium_ed448(LC_DILITHIUM_87,
								siglen));
#else
		*siglen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;

	case LC_SIG_ED25519:
#ifdef LC_DILITHIUM_ED25519
		*siglen = lc_ed25519_sig_size();
#else
		*siglen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_ED448:
#ifdef LC_DILITHIUM_ED448
		*siglen = lc_ed448_sig_size();
#else
		*siglen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;

	case LC_SIG_RSA_PKCS1:
	case LC_SIG_RSA_PKCS1_SHA2_256:
	case LC_SIG_RSA_PKCS1_SHA2_384:
	case LC_SIG_RSA_PKCS1_SHA2_512:
	case LC_SIG_RSA_PKCS1_SHA3_256:
	case LC_SIG_RSA_PKCS1_SHA3_384:
	case LC_SIG_RSA_PKCS1_SHA3_512:
	case LC_SIG_ECDSA_X963:
	case LC_SIG_ECDSA_X963_SHA2_256:
	case LC_SIG_ECDSA_X963_SHA2_384:
	case LC_SIG_ECDSA_X963_SHA2_512:
	case LC_SIG_ECDSA_X963_SHA3_256:
	case LC_SIG_ECDSA_X963_SHA3_384:
	case LC_SIG_ECDSA_X963_SHA3_512:
	case LC_SIG_ECRDSA_PKCS1:
	case LC_SIG_SM2:
	case LC_SIG_UNKNOWN:
	default:
		return -ENOPKG;
	}

out:
	return ret;
}

/*
 * Return the signature size of a given signature type
 */
int lc_public_key_size(size_t *keylen, enum lc_sig_types sig_type)
{
	int ret = 0;

	switch (sig_type) {
	case LC_SIG_DILITHIUM_44:
#ifdef LC_DILITHIUM_44_ENABLED
		*keylen = lc_dilithium_pk_size(LC_DILITHIUM_44);
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_DILITHIUM_65:
#ifdef LC_DILITHIUM_65_ENABLED
		*keylen = lc_dilithium_pk_size(LC_DILITHIUM_65);
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_DILITHIUM_87:
#ifdef LC_DILITHIUM_87_ENABLED
		*keylen = lc_dilithium_pk_size(LC_DILITHIUM_87);
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;

	case LC_SIG_SPHINCS_SHAKE_128F:
#ifdef LC_SPHINCS_SHAKE_128f_ENABLED
		*keylen = lc_sphincs_pk_size(LC_SPHINCS_SHAKE_128f);
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_128S:
#ifdef LC_SPHINCS_SHAKE_128s_ENABLED
		*keylen = lc_sphincs_pk_size(LC_SPHINCS_SHAKE_128s);
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_192F:
#ifdef LC_SPHINCS_SHAKE_192f_ENABLED
		*keylen = lc_sphincs_pk_size(LC_SPHINCS_SHAKE_192f);
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_192S:
#ifdef LC_SPHINCS_SHAKE_192s_ENABLED
		*keylen = lc_sphincs_pk_size(LC_SPHINCS_SHAKE_192s);
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_256F:
#ifdef LC_SPHINCS_SHAKE_256f_ENABLED
		*keylen = lc_sphincs_pk_size(LC_SPHINCS_SHAKE_256f);
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_256S:
#ifdef LC_SPHINCS_SHAKE_256s_ENABLED
		*keylen = lc_sphincs_pk_size(LC_SPHINCS_SHAKE_256s);
#else
		*keylen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;

	case LC_SIG_DILITHIUM_44_ED25519:
#if defined(LC_DILITHIUM_ED25519) && defined(LC_DILITHIUM_44_ENABLED)
		CKINT(public_key_size_dilithium_ed25519(LC_DILITHIUM_44,
							keylen));
#else
		*keylen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;
	case LC_SIG_DILITHIUM_65_ED25519:
#if defined(LC_DILITHIUM_ED25519) && defined(LC_DILITHIUM_65_ENABLED)
		CKINT(public_key_size_dilithium_ed25519(LC_DILITHIUM_65,
							keylen));
#else
		*keylen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;
	case LC_SIG_DILITHIUM_87_ED25519:
#if defined(LC_DILITHIUM_ED25519) && defined(LC_DILITHIUM_87_ENABLED)
		CKINT(public_key_size_dilithium_ed25519(LC_DILITHIUM_87,
							keylen));
#else
		*keylen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;
	case LC_SIG_DILITHIUM_44_ED448:
#if defined(LC_DILITHIUM_ED448) && defined(LC_DILITHIUM_44_ENABLED)
		CKINT(public_key_size_dilithium_ed448(LC_DILITHIUM_44, keylen));
#else
		*keylen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;
	case LC_SIG_DILITHIUM_65_ED448:
#if defined(LC_DILITHIUM_ED448) && defined(LC_DILITHIUM_65_ENABLED)
		CKINT(public_key_size_dilithium_ed448(LC_DILITHIUM_65, keylen));
#else
		*keylen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;
	case LC_SIG_DILITHIUM_87_ED448:
#if defined(LC_DILITHIUM_ED448) && defined(LC_DILITHIUM_87_ENABLED)
		CKINT(public_key_size_dilithium_ed448(LC_DILITHIUM_87, keylen));
#else
		*keylen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;

	case LC_SIG_ED25519:
#ifdef LC_DILITHIUM_ED25519
		*keylen = lc_ed25519_pk_size();
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_ED448:
#ifdef LC_DILITHIUM_ED448
		*keylen = lc_ed448_pk_size();
#else
		*keylen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;

	case LC_SIG_RSA_PKCS1:
	case LC_SIG_RSA_PKCS1_SHA2_256:
	case LC_SIG_RSA_PKCS1_SHA2_384:
	case LC_SIG_RSA_PKCS1_SHA2_512:
	case LC_SIG_RSA_PKCS1_SHA3_256:
	case LC_SIG_RSA_PKCS1_SHA3_384:
	case LC_SIG_RSA_PKCS1_SHA3_512:
	case LC_SIG_ECDSA_X963:
	case LC_SIG_ECDSA_X963_SHA2_256:
	case LC_SIG_ECDSA_X963_SHA2_384:
	case LC_SIG_ECDSA_X963_SHA2_512:
	case LC_SIG_ECDSA_X963_SHA3_256:
	case LC_SIG_ECDSA_X963_SHA3_384:
	case LC_SIG_ECDSA_X963_SHA3_512:
	case LC_SIG_ECRDSA_PKCS1:
	case LC_SIG_SM2:
	case LC_SIG_UNKNOWN:
	default:
		return -ENOPKG;
	}

out:
	return ret;
}

/*
 * Return the signature size of a given signature type
 */
int lc_private_key_size(size_t *keylen, enum lc_sig_types sig_type)
{
	int ret = 0;

	switch (sig_type) {
	case LC_SIG_DILITHIUM_44:
#ifdef LC_DILITHIUM_44_ENABLED
		*keylen = lc_dilithium_sk_size(LC_DILITHIUM_44);
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_DILITHIUM_65:
#ifdef LC_DILITHIUM_65_ENABLED
		*keylen = lc_dilithium_sk_size(LC_DILITHIUM_65);
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_DILITHIUM_87:
#ifdef LC_DILITHIUM_87_ENABLED
		*keylen = lc_dilithium_sk_size(LC_DILITHIUM_87);
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;

	case LC_SIG_SPHINCS_SHAKE_128F:
#ifdef LC_SPHINCS_SHAKE_128f_ENABLED
		*keylen = lc_sphincs_sk_size(LC_SPHINCS_SHAKE_128f);
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_128S:
#ifdef LC_SPHINCS_SHAKE_128s_ENABLED
		*keylen = lc_sphincs_sk_size(LC_SPHINCS_SHAKE_128s);
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_192F:
#ifdef LC_SPHINCS_SHAKE_192f_ENABLED
		*keylen = lc_sphincs_sk_size(LC_SPHINCS_SHAKE_192f);
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_192S:
#ifdef LC_SPHINCS_SHAKE_192s_ENABLED
		*keylen = lc_sphincs_sk_size(LC_SPHINCS_SHAKE_192s);
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_256F:
#ifdef LC_SPHINCS_SHAKE_256f_ENABLED
		*keylen = lc_sphincs_sk_size(LC_SPHINCS_SHAKE_256f);
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_256S:
#ifdef LC_SPHINCS_SHAKE_256s_ENABLED
		*keylen = lc_sphincs_sk_size(LC_SPHINCS_SHAKE_256s);
#else
		*keylen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;

	case LC_SIG_DILITHIUM_44_ED25519:
#if defined(LC_DILITHIUM_ED25519) && defined(LC_DILITHIUM_44_ENABLED)
		CKINT(public_key_size_dilithium_ed25519(LC_DILITHIUM_44,
							keylen));
#else
		*keylen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;
	case LC_SIG_DILITHIUM_65_ED25519:
#if defined(LC_DILITHIUM_ED25519) && defined(LC_DILITHIUM_65_ENABLED)
		CKINT(public_key_size_dilithium_ed25519(LC_DILITHIUM_65,
							keylen));
#else
		*keylen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;
	case LC_SIG_DILITHIUM_87_ED25519:
#if defined(LC_DILITHIUM_ED25519) && defined(LC_DILITHIUM_87_ENABLED)
		CKINT(public_key_size_dilithium_ed25519(LC_DILITHIUM_87,
							keylen));
#else
		*keylen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;
	case LC_SIG_DILITHIUM_44_ED448:
#if defined(LC_DILITHIUM_ED448) && defined(LC_DILITHIUM_44_ENABLED)
		CKINT(public_key_size_dilithium_ed448(LC_DILITHIUM_44, keylen));
#else
		*keylen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;
	case LC_SIG_DILITHIUM_65_ED448:
#if defined(LC_DILITHIUM_ED448) && defined(LC_DILITHIUM_65_ENABLED)
		CKINT(public_key_size_dilithium_ed448(LC_DILITHIUM_65, keylen));
#else
		*keylen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;
	case LC_SIG_DILITHIUM_87_ED448:
#if defined(LC_DILITHIUM_ED448) && defined(LC_DILITHIUM_87_ENABLED)
		CKINT(public_key_size_dilithium_ed448(LC_DILITHIUM_87, keylen));
#else
		*keylen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;

	case LC_SIG_ED25519:
#ifdef LC_DILITHIUM_ED25519
		*keylen = lc_ed25519_sk_size();
#else
		*keylen = 0;
		return -ENOPKG;
#endif
		break;
	case LC_SIG_ED448:
#ifdef LC_DILITHIUM_ED448
		*keylen = lc_ed448_sk_size();
#else
		*keylen = 0;
		ret = -ENOPKG;
		goto out;
#endif
		break;

	case LC_SIG_RSA_PKCS1:
	case LC_SIG_RSA_PKCS1_SHA2_256:
	case LC_SIG_RSA_PKCS1_SHA2_384:
	case LC_SIG_RSA_PKCS1_SHA2_512:
	case LC_SIG_RSA_PKCS1_SHA3_256:
	case LC_SIG_RSA_PKCS1_SHA3_384:
	case LC_SIG_RSA_PKCS1_SHA3_512:
	case LC_SIG_ECDSA_X963:
	case LC_SIG_ECDSA_X963_SHA2_256:
	case LC_SIG_ECDSA_X963_SHA2_384:
	case LC_SIG_ECDSA_X963_SHA2_512:
	case LC_SIG_ECDSA_X963_SHA3_256:
	case LC_SIG_ECDSA_X963_SHA3_384:
	case LC_SIG_ECDSA_X963_SHA3_512:
	case LC_SIG_ECRDSA_PKCS1:
	case LC_SIG_SM2:
	case LC_SIG_UNKNOWN:
	default:
		return -ENOPKG;
	}

out:
	return ret;
}

/*
 * Encode a private key into DER
 */
int lc_privkey_key_encode(struct x509_generate_privkey_context *ctx,
			  uint8_t *dst_data, size_t *available_len)
{
	const struct lc_x509_key_data *keys = ctx->keys;
	int ret = 0;

	switch (keys->sig_type) {
	case LC_SIG_DILITHIUM_44:
	case LC_SIG_DILITHIUM_65:
	case LC_SIG_DILITHIUM_87:
		CKINT(private_key_encode_dilithium(dst_data, available_len,
						   ctx));
		break;
	case LC_SIG_DILITHIUM_44_ED25519:
	case LC_SIG_DILITHIUM_65_ED25519:
	case LC_SIG_DILITHIUM_87_ED25519:
		CKINT(private_key_encode_dilithium_ed25519(dst_data,
							   available_len, ctx));
		break;
	case LC_SIG_DILITHIUM_44_ED448:
	case LC_SIG_DILITHIUM_65_ED448:
	case LC_SIG_DILITHIUM_87_ED448:
		CKINT(private_key_encode_dilithium_ed448(dst_data,
							 available_len, ctx));
		break;
	case LC_SIG_SPHINCS_SHAKE_256S:
	case LC_SIG_SPHINCS_SHAKE_256F:
	case LC_SIG_SPHINCS_SHAKE_192S:
	case LC_SIG_SPHINCS_SHAKE_192F:
	case LC_SIG_SPHINCS_SHAKE_128S:
	case LC_SIG_SPHINCS_SHAKE_128F:
		CKINT(private_key_encode_sphincs(dst_data, available_len, ctx));
		break;

	case LC_SIG_ED25519:
		CKINT(private_key_encode_ed25519(dst_data, available_len, ctx));
		break;

	case LC_SIG_ED448:
		CKINT(private_key_encode_ed448(dst_data, available_len, ctx));
		break;

	case LC_SIG_RSA_PKCS1:
	case LC_SIG_RSA_PKCS1_SHA2_256:
	case LC_SIG_RSA_PKCS1_SHA2_384:
	case LC_SIG_RSA_PKCS1_SHA2_512:
	case LC_SIG_RSA_PKCS1_SHA3_256:
	case LC_SIG_RSA_PKCS1_SHA3_384:
	case LC_SIG_RSA_PKCS1_SHA3_512:
	case LC_SIG_ECDSA_X963:
	case LC_SIG_ECDSA_X963_SHA2_256:
	case LC_SIG_ECDSA_X963_SHA2_384:
	case LC_SIG_ECDSA_X963_SHA2_512:
	case LC_SIG_ECDSA_X963_SHA3_256:
	case LC_SIG_ECDSA_X963_SHA3_384:
	case LC_SIG_ECDSA_X963_SHA3_512:
	case LC_SIG_SM2:
	case LC_SIG_ECRDSA_PKCS1:
	case LC_SIG_UNKNOWN:
	default:
		ret = -ENOPKG;
		goto out;
	}

out:
	return ret;
}

/*
 * Decode a private key from DER into the internal data buffer
 *
 * NOTE, only pointers to the DER data stream are set.
 */
/* Size of the secret key structure the decoder writes for a key type */
static size_t lc_privkey_sk_size(enum lc_sig_types sig_type)
{
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wswitch-enum"
	switch (sig_type) {
#ifdef LC_DILITHIUM
	case LC_SIG_DILITHIUM_44:
	case LC_SIG_DILITHIUM_65:
	case LC_SIG_DILITHIUM_87:
		return sizeof(struct lc_dilithium_sk);
#endif
#ifdef LC_DILITHIUM_ED25519
	case LC_SIG_DILITHIUM_44_ED25519:
	case LC_SIG_DILITHIUM_65_ED25519:
	case LC_SIG_DILITHIUM_87_ED25519:
		return sizeof(struct lc_dilithium_ed25519_sk);
	case LC_SIG_ED25519:
		return sizeof(struct lc_ed25519_sk);
#endif
#ifdef LC_DILITHIUM_ED448
	case LC_SIG_DILITHIUM_44_ED448:
	case LC_SIG_DILITHIUM_65_ED448:
	case LC_SIG_DILITHIUM_87_ED448:
		return sizeof(struct lc_dilithium_ed448_sk);
	case LC_SIG_ED448:
		return sizeof(struct lc_ed448_sk);
#endif
#ifdef LC_SPHINCS
	case LC_SIG_SPHINCS_SHAKE_256S:
	case LC_SIG_SPHINCS_SHAKE_192S:
	case LC_SIG_SPHINCS_SHAKE_128S:
	case LC_SIG_SPHINCS_SHAKE_256F:
	case LC_SIG_SPHINCS_SHAKE_192F:
	case LC_SIG_SPHINCS_SHAKE_128F:
		return sizeof(struct lc_sphincs_sk);
#endif
	default:
		return 0;
	}
#pragma GCC diagnostic pop
}

/*
 * The key type comes from the encoded key's OID, not from the caller.  When
 * the secret key buffer lies inside the allocation described by
 * data_struct_size (the lc_x509_*keys*_alloc functions and ON_STACK macros),
 * refuse a key type whose secret key does not fit in it.  A buffer linked in
 * from elsewhere (LC_PKCS8_LINK_PRIVKEY_DATA) carries no size and is not
 * checked here.
 */
static int lc_privkey_sk_fits(const struct lc_x509_key_data *keys)
{
	uintptr_t base = (uintptr_t)keys;
	uintptr_t sk = (uintptr_t)keys->sk.dilithium_sk;
	uintptr_t end = base + keys->data_struct_size;
	size_t needed = lc_privkey_sk_size(keys->sig_type);

	if (!needed || keys->data_struct_size <= sizeof(*keys) ||
	    sk < base + sizeof(*keys) || sk >= end)
		return 0;

	if (end - sk < needed) {
		printf_debug("Secret key buffer too small for key type %u\n",
			     keys->sig_type);
		return -EINVAL;
	}

	return 0;
}

static int lc_privkey_key_decode_internal(struct lc_x509_key_data *keys,
					  const uint8_t *data, size_t datalen)
{
	int ret = 0;

	CKINT(lc_privkey_sk_fits(keys));

	switch (keys->sig_type) {
	case LC_SIG_DILITHIUM_44:
	case LC_SIG_DILITHIUM_65:
	case LC_SIG_DILITHIUM_87:
		CKINT(private_key_decode_dilithium(keys, data, datalen));
		break;
	case LC_SIG_DILITHIUM_44_ED25519:
	case LC_SIG_DILITHIUM_65_ED25519:
	case LC_SIG_DILITHIUM_87_ED25519:
		CKINT(private_key_decode_dilithium_ed25519(keys, data,
							   datalen));
		break;
	case LC_SIG_DILITHIUM_44_ED448:
	case LC_SIG_DILITHIUM_65_ED448:
	case LC_SIG_DILITHIUM_87_ED448:
		CKINT(private_key_decode_dilithium_ed448(keys, data, datalen));
		break;
	case LC_SIG_SPHINCS_SHAKE_256S:
	case LC_SIG_SPHINCS_SHAKE_192S:
	case LC_SIG_SPHINCS_SHAKE_128S:
		CKINT(private_key_decode_sphincs(keys, data, datalen));
#ifdef LC_SPHINCS
		CKINT(lc_sphincs_sk_set_keytype_small(keys->sk.sphincs_sk));
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_256F:
	case LC_SIG_SPHINCS_SHAKE_192F:
	case LC_SIG_SPHINCS_SHAKE_128F:
		CKINT(private_key_decode_sphincs(keys, data, datalen));
#ifdef LC_SPHINCS
		CKINT(lc_sphincs_sk_set_keytype_fast(keys->sk.sphincs_sk));
#endif
		break;

	case LC_SIG_ED25519:
		CKINT(private_key_decode_ed25519(keys, data, datalen));
		break;

	case LC_SIG_ED448:
		CKINT(private_key_decode_ed448(keys, data, datalen));
		break;

	case LC_SIG_RSA_PKCS1:
	case LC_SIG_RSA_PKCS1_SHA2_256:
	case LC_SIG_RSA_PKCS1_SHA2_384:
	case LC_SIG_RSA_PKCS1_SHA2_512:
	case LC_SIG_RSA_PKCS1_SHA3_256:
	case LC_SIG_RSA_PKCS1_SHA3_384:
	case LC_SIG_RSA_PKCS1_SHA3_512:
	case LC_SIG_ECDSA_X963:
	case LC_SIG_ECDSA_X963_SHA2_256:
	case LC_SIG_ECDSA_X963_SHA2_384:
	case LC_SIG_ECDSA_X963_SHA2_512:
	case LC_SIG_ECDSA_X963_SHA3_256:
	case LC_SIG_ECDSA_X963_SHA3_384:
	case LC_SIG_ECDSA_X963_SHA3_512:
	case LC_SIG_SM2:
	case LC_SIG_ECRDSA_PKCS1:
	case LC_SIG_UNKNOWN:
	default:
		ret = -ENOPKG;
		goto out;
	}

	/*
	 * Verify the parsing succeeded in obtaining the intended key data
	 */
	switch (keys->sig_type) {
#ifdef LC_DILITHIUM
	case LC_SIG_DILITHIUM_44:
		if (keys->sk.dilithium_sk->dilithium_type != LC_DILITHIUM_44)
			return -EINVAL;
		break;
	case LC_SIG_DILITHIUM_65:
		if (keys->sk.dilithium_sk->dilithium_type != LC_DILITHIUM_65)
			return -EINVAL;
		break;
	case LC_SIG_DILITHIUM_87:
		if (keys->sk.dilithium_sk->dilithium_type != LC_DILITHIUM_87)
			return -EINVAL;
		break;
#else
	case LC_SIG_DILITHIUM_44:
	case LC_SIG_DILITHIUM_65:
	case LC_SIG_DILITHIUM_87:
		return -ENOPKG;
#endif
#ifdef LC_SPHINCS
	case LC_SIG_SPHINCS_SHAKE_128F:
		if (keys->sk.sphincs_sk->sphincs_type != LC_SPHINCS_SHAKE_128f)
			return -EINVAL;
		break;
	case LC_SIG_SPHINCS_SHAKE_192F:
		if (keys->sk.sphincs_sk->sphincs_type != LC_SPHINCS_SHAKE_192f)
			return -EINVAL;
		break;
	case LC_SIG_SPHINCS_SHAKE_256F:
		if (keys->sk.sphincs_sk->sphincs_type != LC_SPHINCS_SHAKE_256f)
			return -EINVAL;
		break;
	case LC_SIG_SPHINCS_SHAKE_128S:
		if (keys->sk.sphincs_sk->sphincs_type != LC_SPHINCS_SHAKE_128s)
			return -EINVAL;
		break;
	case LC_SIG_SPHINCS_SHAKE_192S:
		if (keys->sk.sphincs_sk->sphincs_type != LC_SPHINCS_SHAKE_192s)
			return -EINVAL;
		break;
	case LC_SIG_SPHINCS_SHAKE_256S:
		if (keys->sk.sphincs_sk->sphincs_type != LC_SPHINCS_SHAKE_256s)
			return -EINVAL;
		break;
#else
	case LC_SIG_SPHINCS_SHAKE_128F:
	case LC_SIG_SPHINCS_SHAKE_128S:
	case LC_SIG_SPHINCS_SHAKE_192F:
	case LC_SIG_SPHINCS_SHAKE_192S:
	case LC_SIG_SPHINCS_SHAKE_256F:
	case LC_SIG_SPHINCS_SHAKE_256S:
		return -ENOPKG;
#endif

#ifdef LC_DILITHIUM_ED25519
	case LC_SIG_DILITHIUM_44_ED25519:
		if (keys->sk.dilithium_ed25519_sk->dilithium_type !=
		    LC_DILITHIUM_44)
			return -EINVAL;
		break;
	case LC_SIG_DILITHIUM_65_ED25519:
		if (keys->sk.dilithium_ed25519_sk->dilithium_type !=
		    LC_DILITHIUM_65)
			return -EINVAL;
		break;
	case LC_SIG_DILITHIUM_87_ED25519:
		if (keys->sk.dilithium_ed25519_sk->dilithium_type !=
		    LC_DILITHIUM_87)
			return -EINVAL;
		break;

	case LC_SIG_ED25519:
		break;
#else
	case LC_SIG_DILITHIUM_44_ED25519:
	case LC_SIG_DILITHIUM_65_ED25519:
	case LC_SIG_DILITHIUM_87_ED25519:
	case LC_SIG_ED25519:
		return -ENOPKG;
#endif

#ifdef LC_DILITHIUM_ED448
	case LC_SIG_DILITHIUM_44_ED448:
		if (keys->sk.dilithium_ed448_sk->dilithium_type !=
		    LC_DILITHIUM_44)
			return -EINVAL;
		break;
	case LC_SIG_DILITHIUM_65_ED448:
		if (keys->sk.dilithium_ed448_sk->dilithium_type !=
		    LC_DILITHIUM_65)
			return -EINVAL;
		break;
	case LC_SIG_DILITHIUM_87_ED448:
		if (keys->sk.dilithium_ed448_sk->dilithium_type !=
		    LC_DILITHIUM_87)
			return -EINVAL;
		break;
	case LC_SIG_ED448:
		break;
#else
	case LC_SIG_DILITHIUM_44_ED448:
	case LC_SIG_DILITHIUM_65_ED448:
	case LC_SIG_DILITHIUM_87_ED448:
	case LC_SIG_ED448:
		return -ENOPKG;
#endif

	case LC_SIG_RSA_PKCS1:
	case LC_SIG_RSA_PKCS1_SHA2_256:
	case LC_SIG_RSA_PKCS1_SHA2_384:
	case LC_SIG_RSA_PKCS1_SHA2_512:
	case LC_SIG_RSA_PKCS1_SHA3_256:
	case LC_SIG_RSA_PKCS1_SHA3_384:
	case LC_SIG_RSA_PKCS1_SHA3_512:
	case LC_SIG_ECDSA_X963:
	case LC_SIG_ECDSA_X963_SHA2_256:
	case LC_SIG_ECDSA_X963_SHA2_384:
	case LC_SIG_ECDSA_X963_SHA2_512:
	case LC_SIG_ECDSA_X963_SHA3_256:
	case LC_SIG_ECDSA_X963_SHA3_384:
	case LC_SIG_ECDSA_X963_SHA3_512:
	case LC_SIG_ECRDSA_PKCS1:
	case LC_SIG_SM2:
	case LC_SIG_UNKNOWN:
	default:
		return -ENOPKG;
	}

out:
	return ret;
}

/*
 * A failed decode must not leave partially decoded secrets in the key
 * container. The secret key buffer is only erased when it lies inside the
 * allocation described by data_struct_size: the size of a buffer linked in
 * from elsewhere (LC_PKCS8_LINK_PRIVKEY_DATA) is unknown, its owner must
 * erase it.
 */
static void lc_privkey_sk_erase(struct lc_x509_key_data *keys)
{
	uintptr_t base = (uintptr_t)keys;
	uintptr_t sk = (uintptr_t)keys->sk.dilithium_sk;
	uintptr_t end = base + keys->data_struct_size;
	size_t needed = lc_privkey_sk_size(keys->sig_type);

	lc_memset_secure(keys->sk_seed, 0, sizeof(keys->sk_seed));
	keys->sk_seed_set = 0;

	if (!needed || keys->data_struct_size <= sizeof(*keys) ||
	    sk < base + sizeof(*keys) || sk >= end)
		return;

	lc_memset_secure(keys->sk.dilithium_sk, 0,
			 min_size(needed, (size_t)(end - sk)));
}

int lc_privkey_key_decode(struct lc_x509_key_data *keys, const uint8_t *data,
			  size_t datalen)
{
	int ret;

	if (!keys)
		return -EINVAL;

	ret = lc_privkey_key_decode_internal(keys, data, datalen);
	if (ret)
		lc_privkey_sk_erase(keys);

	return ret;
}

/*
 * Decode a public key from DER into the internal data buffer
 *
 * NOTE, only pointers to the DER data stream are set.
 */
int lc_pubkey_key_decode(struct lc_x509_key_data *keys, const uint8_t *data,
			 size_t datalen)
{
	int ret = 0;

	switch (keys->sig_type) {
	case LC_SIG_DILITHIUM_44:
	case LC_SIG_DILITHIUM_65:
	case LC_SIG_DILITHIUM_87:
#ifdef LC_DILITHIUM
		CKINT(lc_dilithium_pk_load(keys->pk.dilithium_pk, data,
					   datalen));
#else
		ret = -ENOPKG;
#endif
		break;
	case LC_SIG_DILITHIUM_44_ED25519:
	case LC_SIG_DILITHIUM_65_ED25519:
	case LC_SIG_DILITHIUM_87_ED25519:
#ifdef LC_DILITHIUM_ED25519
		if (datalen < LC_ED25519_PUBLICKEYBYTES)
			return -EINVAL;
		CKINT(lc_dilithium_ed25519_pk_load(
			keys->pk.dilithium_ed25519_pk, data,
			datalen - LC_ED25519_PUBLICKEYBYTES,
			data + LC_ED25519_PUBLICKEYBYTES,
			LC_ED25519_PUBLICKEYBYTES));
#else
		ret = -ENOPKG;
#endif
		break;
	case LC_SIG_DILITHIUM_44_ED448:
	case LC_SIG_DILITHIUM_65_ED448:
	case LC_SIG_DILITHIUM_87_ED448:
#ifdef LC_DILITHIUM_ED448
		if (datalen < LC_ED448_PUBLICKEYBYTES)
			return -EINVAL;
		CKINT(lc_dilithium_ed448_pk_load(
			keys->pk.dilithium_ed448_pk, data,
			datalen - LC_ED448_PUBLICKEYBYTES,
			data + LC_ED448_PUBLICKEYBYTES,
			LC_ED448_PUBLICKEYBYTES));
#else
		ret = -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_256S:
	case LC_SIG_SPHINCS_SHAKE_192S:
	case LC_SIG_SPHINCS_SHAKE_128S:
#ifdef LC_SPHINCS
		CKINT(lc_sphincs_pk_load(keys->pk.sphincs_pk, data, datalen));
		CKINT(lc_sphincs_pk_set_keytype_small(keys->pk.sphincs_pk));
#else
		ret = -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_256F:
	case LC_SIG_SPHINCS_SHAKE_192F:
	case LC_SIG_SPHINCS_SHAKE_128F:
#ifdef LC_SPHINCS
		CKINT(lc_sphincs_pk_load(keys->pk.sphincs_pk, data, datalen));
		CKINT(lc_sphincs_pk_set_keytype_fast(keys->pk.sphincs_pk));
#else
		ret = -ENOPKG;
#endif
		break;

	case LC_SIG_ED25519:
#ifdef LC_DILITHIUM_ED25519
		CKINT(lc_ed25519_pk_load(keys->pk.ed25519_pk, data, datalen));
#else
		ret = -ENOPKG;
#endif
		break;

	case LC_SIG_ED448:
#ifdef LC_DILITHIUM_ED448
		CKINT(lc_ed448_pk_load(keys->pk.ed448_pk, data, datalen));
#else
		ret = -ENOPKG;
#endif
		break;

	case LC_SIG_RSA_PKCS1:
	case LC_SIG_RSA_PKCS1_SHA2_256:
	case LC_SIG_RSA_PKCS1_SHA2_384:
	case LC_SIG_RSA_PKCS1_SHA2_512:
	case LC_SIG_RSA_PKCS1_SHA3_256:
	case LC_SIG_RSA_PKCS1_SHA3_384:
	case LC_SIG_RSA_PKCS1_SHA3_512:
	case LC_SIG_ECDSA_X963:
	case LC_SIG_ECDSA_X963_SHA2_256:
	case LC_SIG_ECDSA_X963_SHA2_384:
	case LC_SIG_ECDSA_X963_SHA2_512:
	case LC_SIG_ECDSA_X963_SHA3_256:
	case LC_SIG_ECDSA_X963_SHA3_384:
	case LC_SIG_ECDSA_X963_SHA3_512:
	case LC_SIG_SM2:
	case LC_SIG_ECRDSA_PKCS1:
	case LC_SIG_UNKNOWN:
	default:
		ret = -ENOPKG;
		goto out;
	}

	/*
	 * Verify the parsing succeeded in obtaining the intended key data
	 */
	switch (keys->sig_type) {
#ifdef LC_DILITHIUM
	case LC_SIG_DILITHIUM_44:
		if (keys->pk.dilithium_pk->dilithium_type != LC_DILITHIUM_44)
			return -EINVAL;
		break;
	case LC_SIG_DILITHIUM_65:
		if (keys->pk.dilithium_pk->dilithium_type != LC_DILITHIUM_65)
			return -EINVAL;
		break;
	case LC_SIG_DILITHIUM_87:
		if (keys->pk.dilithium_pk->dilithium_type != LC_DILITHIUM_87)
			return -EINVAL;
		break;
#else
	case LC_SIG_DILITHIUM_44:
	case LC_SIG_DILITHIUM_65:
	case LC_SIG_DILITHIUM_87:
		return -ENOPKG;
#endif
#ifdef LC_SPHINCS
	case LC_SIG_SPHINCS_SHAKE_128F:
		if (keys->pk.sphincs_pk->sphincs_type != LC_SPHINCS_SHAKE_128f)
			return -EINVAL;
		break;
	case LC_SIG_SPHINCS_SHAKE_192F:
		if (keys->pk.sphincs_pk->sphincs_type != LC_SPHINCS_SHAKE_192f)
			return -EINVAL;
		break;
	case LC_SIG_SPHINCS_SHAKE_256F:
		if (keys->pk.sphincs_pk->sphincs_type != LC_SPHINCS_SHAKE_256f)
			return -EINVAL;
		break;
	case LC_SIG_SPHINCS_SHAKE_128S:
		if (keys->pk.sphincs_pk->sphincs_type != LC_SPHINCS_SHAKE_128s)
			return -EINVAL;
		break;
	case LC_SIG_SPHINCS_SHAKE_192S:
		if (keys->pk.sphincs_pk->sphincs_type != LC_SPHINCS_SHAKE_192s)
			return -EINVAL;
		break;
	case LC_SIG_SPHINCS_SHAKE_256S:
		if (keys->pk.sphincs_pk->sphincs_type != LC_SPHINCS_SHAKE_256s)
			return -EINVAL;
		break;
#else
	case LC_SIG_SPHINCS_SHAKE_128F:
	case LC_SIG_SPHINCS_SHAKE_128S:
	case LC_SIG_SPHINCS_SHAKE_192F:
	case LC_SIG_SPHINCS_SHAKE_192S:
	case LC_SIG_SPHINCS_SHAKE_256F:
	case LC_SIG_SPHINCS_SHAKE_256S:
		return -ENOPKG;
#endif

#ifdef LC_DILITHIUM_ED25519
	case LC_SIG_DILITHIUM_44_ED25519:
		if (keys->pk.dilithium_ed25519_pk->dilithium_type !=
		    LC_DILITHIUM_44)
			return -EINVAL;
		break;
	case LC_SIG_DILITHIUM_65_ED25519:
		if (keys->pk.dilithium_ed25519_pk->dilithium_type !=
		    LC_DILITHIUM_65)
			return -EINVAL;
		break;
	case LC_SIG_DILITHIUM_87_ED25519:
		if (keys->pk.dilithium_ed25519_pk->dilithium_type !=
		    LC_DILITHIUM_87)
			return -EINVAL;
		break;
	case LC_SIG_ED25519:
		break;
#else
	case LC_SIG_DILITHIUM_44_ED25519:
	case LC_SIG_DILITHIUM_65_ED25519:
	case LC_SIG_DILITHIUM_87_ED25519:
	case LC_SIG_ED25519:
		return -ENOPKG;
#endif

#ifdef LC_DILITHIUM_ED448
	case LC_SIG_DILITHIUM_44_ED448:
		if (keys->pk.dilithium_ed448_pk->dilithium_type !=
		    LC_DILITHIUM_44)
			return -EINVAL;
		break;
	case LC_SIG_DILITHIUM_65_ED448:
		if (keys->pk.dilithium_ed448_pk->dilithium_type !=
		    LC_DILITHIUM_65)
			return -EINVAL;
		break;
	case LC_SIG_DILITHIUM_87_ED448:
		if (keys->pk.dilithium_ed448_pk->dilithium_type !=
		    LC_DILITHIUM_87)
			return -EINVAL;
		break;
	case LC_SIG_ED448:
		break;
#else
	case LC_SIG_DILITHIUM_44_ED448:
	case LC_SIG_DILITHIUM_65_ED448:
	case LC_SIG_DILITHIUM_87_ED448:
	case LC_SIG_ED448:
		return -ENOPKG;
#endif

	case LC_SIG_RSA_PKCS1:
	case LC_SIG_RSA_PKCS1_SHA2_256:
	case LC_SIG_RSA_PKCS1_SHA2_384:
	case LC_SIG_RSA_PKCS1_SHA2_512:
	case LC_SIG_RSA_PKCS1_SHA3_256:
	case LC_SIG_RSA_PKCS1_SHA3_384:
	case LC_SIG_RSA_PKCS1_SHA3_512:
	case LC_SIG_ECDSA_X963:
	case LC_SIG_ECDSA_X963_SHA2_256:
	case LC_SIG_ECDSA_X963_SHA2_384:
	case LC_SIG_ECDSA_X963_SHA2_512:
	case LC_SIG_ECDSA_X963_SHA3_256:
	case LC_SIG_ECDSA_X963_SHA3_384:
	case LC_SIG_ECDSA_X963_SHA3_512:
	case LC_SIG_ECRDSA_PKCS1:
	case LC_SIG_SM2:
	case LC_SIG_UNKNOWN:
	default:
		return -ENOPKG;
	}

out:
	return ret;
}

/*
 * Set a signer to a certificate
 *
 * @param [out] signed_x509 X.509 certificate that shall be signed by the
 *		signer
 * @param [in] signer_key_data Private key of the signer
 * @param [in] signer_x509 X.509 certificate of the signer
 */
int lc_asym_set_signer(struct lc_x509_certificate *signed_x509,
		       const struct lc_x509_key_data *signer_key_data,
		       const struct lc_x509_certificate *signer_x509)
{
	size_t pk_len;
	const uint8_t *pk_ptr;
	enum lc_sig_types pkey_type;
	int ret;

	/* Get the signature type based on the signer key */
	CKINT(lc_x509_cert_get_pubkey(signer_x509, &pk_ptr, &pk_len,
				      &pkey_type));

	signed_x509->sig.pkey_algo = signer_key_data->sig_type;

	switch (pkey_type) {
	case LC_SIG_DILITHIUM_44:
	case LC_SIG_DILITHIUM_65:
	case LC_SIG_DILITHIUM_87:
#ifdef LC_DILITHIUM
		CKINT_LOG(
			lc_dilithium_pk_load(signer_key_data->pk.dilithium_pk,
					     pk_ptr, pk_len),
			"Loading X.509 signer public key from certificate failed: %d\n",
			ret);
		CKINT_LOG(asym_set_dilithium_keypair(
				  &signed_x509->sig_gen_data,
				  signer_key_data->pk.dilithium_pk,
				  signer_key_data->sk.dilithium_sk),
			  "Setting X.509 key pair for signing failed: %d\n",
			  ret);
#else
		return -ENOPKG;
#endif
		break;

	case LC_SIG_SPHINCS_SHAKE_128F:
	case LC_SIG_SPHINCS_SHAKE_192F:
	case LC_SIG_SPHINCS_SHAKE_256F:
#ifdef LC_SPHINCS
		CKINT_LOG(
			lc_sphincs_pk_load(signer_key_data->pk.sphincs_pk,
					   pk_ptr, pk_len),
			"Loading X.509 signer public key from certificate failed: %d\n",
			ret);
		CKINT(lc_sphincs_pk_set_keytype_fast(
			signer_key_data->pk.sphincs_pk));
		goto load_sphincs;
#else
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_128S:
	case LC_SIG_SPHINCS_SHAKE_192S:
	case LC_SIG_SPHINCS_SHAKE_256S:
#ifdef LC_SPHINCS
		CKINT_LOG(
			lc_sphincs_pk_load(signer_key_data->pk.sphincs_pk,
					   pk_ptr, pk_len),
			"Loading X.509 signer public key from certificate failed: %d\n",
			ret);
		CKINT(lc_sphincs_pk_set_keytype_small(
			signer_key_data->pk.sphincs_pk));
	load_sphincs:
		CKINT_LOG(asym_set_sphincs_keypair(
				  &signed_x509->sig_gen_data,
				  signer_key_data->pk.sphincs_pk,
				  signer_key_data->sk.sphincs_sk),
			  "Setting X.509 key pair for signing\n");
#else
		return -ENOPKG;
#endif
		break;

	case LC_SIG_DILITHIUM_44_ED25519:
	case LC_SIG_DILITHIUM_65_ED25519:
	case LC_SIG_DILITHIUM_87_ED25519:
#ifdef LC_DILITHIUM_ED25519
		CKINT_LOG(
			lc_x509_cert_load_pk_dilithium_ed25519(
				signer_key_data->pk.dilithium_ed25519_pk,
				pk_ptr, pk_len),
			"Loading X.509 signer public key from certificate failed: %d\n",
			ret);
		CKINT_LOG(asym_set_dilithium_ed25519_keypair(
				  &signed_x509->sig_gen_data,
				  signer_key_data->pk.dilithium_ed25519_pk,
				  signer_key_data->sk.dilithium_ed25519_sk),
			  "Setting X.509 key pair for signing\n");
#else
		return -ENOPKG;
#endif
		break;

	case LC_SIG_DILITHIUM_44_ED448:
	case LC_SIG_DILITHIUM_65_ED448:
	case LC_SIG_DILITHIUM_87_ED448:
#ifdef LC_DILITHIUM_ED448
		CKINT_LOG(
			lc_x509_cert_load_pk_dilithium_ed448(
				signer_key_data->pk.dilithium_ed448_pk, pk_ptr,
				pk_len),
			"Loading X.509 signer public key from certificate failed: %d\n",
			ret);
		CKINT_LOG(asym_set_dilithium_ed448_keypair(
				  &signed_x509->sig_gen_data,
				  signer_key_data->pk.dilithium_ed448_pk,
				  signer_key_data->sk.dilithium_ed448_sk),
			  "Setting X.509 key pair for signing\n");
#else
		return -ENOPKG;
#endif
		break;

	case LC_SIG_ED25519:
#ifdef LC_DILITHIUM_ED25519
		CKINT_LOG(
			lc_ed25519_pk_load(signer_key_data->pk.ed25519_pk,
					   pk_ptr, pk_len),
			"Loading X.509 signer public key from certificate failed: %d\n",
			ret);
		CKINT_LOG(asym_set_ed25519_keypair(
				  &signed_x509->sig_gen_data,
				  signer_key_data->pk.ed25519_pk,
				  signer_key_data->sk.ed25519_sk),
			  "Setting X.509 key pair for signing failed: %d\n",
			  ret);
#else
		ret = -ENOPKG;
#endif
		break;

	case LC_SIG_ED448:
#ifdef LC_DILITHIUM_ED448
		CKINT_LOG(
			lc_ed448_pk_load(signer_key_data->pk.ed448_pk, pk_ptr,
					 pk_len),
			"Loading X.509 signer public key from certificate failed: %d\n",
			ret);
		CKINT_LOG(asym_set_ed448_keypair(&signed_x509->sig_gen_data,
						 signer_key_data->pk.ed448_pk,
						 signer_key_data->sk.ed448_sk),
			  "Setting X.509 key pair for signing failed: %d\n",
			  ret);
#else
		ret = -ENOPKG;
#endif
		break;

	case LC_SIG_RSA_PKCS1:
	case LC_SIG_RSA_PKCS1_SHA2_256:
	case LC_SIG_RSA_PKCS1_SHA2_384:
	case LC_SIG_RSA_PKCS1_SHA2_512:
	case LC_SIG_RSA_PKCS1_SHA3_256:
	case LC_SIG_RSA_PKCS1_SHA3_384:
	case LC_SIG_RSA_PKCS1_SHA3_512:
	case LC_SIG_ECDSA_X963:
	case LC_SIG_ECDSA_X963_SHA2_256:
	case LC_SIG_ECDSA_X963_SHA2_384:
	case LC_SIG_ECDSA_X963_SHA2_512:
	case LC_SIG_ECDSA_X963_SHA3_256:
	case LC_SIG_ECDSA_X963_SHA3_384:
	case LC_SIG_ECDSA_X963_SHA3_512:
	case LC_SIG_ECRDSA_PKCS1:
	case LC_SIG_SM2:
	case LC_SIG_UNKNOWN:
	default:
		return -ENOPKG;
	}

out:
	return ret;
}

int lc_asym_keypair_gen_seed(struct lc_x509_key_data *keys,
			     const char *addtl_input, size_t addtl_input_len)
{
	int ret;

	CKINT(lc_rng_generate(lc_seeded_rng, (uint8_t *)addtl_input,
			      addtl_input_len, keys->sk_seed,
			      LC_X509_PQC_SK_SEED_SIZE));
	keys->sk_seed_set = 1;

out:
	return ret;
}

/*
 * Generate key pair and set it to the X.509 certificate structure. This implies
 * that when generating a signature, the certificate would be self-signed.
 */
int lc_asym_keypair_gen(struct lc_x509_certificate *cert,
			struct lc_x509_key_data *keys,
			enum lc_sig_types create_keypair_algo)
{
	unsigned int generate_sk_seed;
	int ret;

	/*
	 * We allow cert to be NULL - must be handled in subordinate functions
	 */
	CKNULL(keys, -EINVAL);

	/*
	 * The sk_seed_set variable is overloaded at this point: when a caller
	 * sets it, he requests the generation of a seed key. On the other
	 * hand, this value indicates of any of the key generation operations
	 * indeed generated a seed key which later on is used by the PKCS#8
	 * generator to only store the seed key. Thus, we must reset it here
	 * to avoid the caller interfering with the internal logic.
	 */
	generate_sk_seed = keys->sk_seed_set;
	keys->sk_seed_set = 0;

	switch (create_keypair_algo) {
	case LC_SIG_DILITHIUM_44:
		CKINT(asym_keypair_gen_dilithium(cert, keys, LC_DILITHIUM_44,
						 generate_sk_seed));
		break;
	case LC_SIG_DILITHIUM_65:
		CKINT(asym_keypair_gen_dilithium(cert, keys, LC_DILITHIUM_65,
						 generate_sk_seed));
		break;
	case LC_SIG_DILITHIUM_87:
		CKINT(asym_keypair_gen_dilithium(cert, keys, LC_DILITHIUM_87,
						 generate_sk_seed));
		break;

	case LC_SIG_SPHINCS_SHAKE_128F:
		CKINT(asym_keypair_gen_sphincs(cert, keys,
					       LC_SPHINCS_SHAKE_128f));
		break;
	case LC_SIG_SPHINCS_SHAKE_128S:
		CKINT(asym_keypair_gen_sphincs(cert, keys,
					       LC_SPHINCS_SHAKE_128s));
		break;
	case LC_SIG_SPHINCS_SHAKE_192F:
		CKINT(asym_keypair_gen_sphincs(cert, keys,
					       LC_SPHINCS_SHAKE_192f));
		break;
	case LC_SIG_SPHINCS_SHAKE_192S:
		CKINT(asym_keypair_gen_sphincs(cert, keys,
					       LC_SPHINCS_SHAKE_192s));
		break;
	case LC_SIG_SPHINCS_SHAKE_256F:
		CKINT(asym_keypair_gen_sphincs(cert, keys,
					       LC_SPHINCS_SHAKE_256f));
		break;
	case LC_SIG_SPHINCS_SHAKE_256S:
		CKINT(asym_keypair_gen_sphincs(cert, keys,
					       LC_SPHINCS_SHAKE_256s));
		break;

	case LC_SIG_DILITHIUM_44_ED25519:
		CKINT(asym_keypair_gen_dilithium_ed25519(cert, keys,
							 LC_DILITHIUM_44));
		break;
	case LC_SIG_DILITHIUM_65_ED25519:
		CKINT(asym_keypair_gen_dilithium_ed25519(cert, keys,
							 LC_DILITHIUM_65));
		break;
	case LC_SIG_DILITHIUM_87_ED25519:
		CKINT(asym_keypair_gen_dilithium_ed25519(cert, keys,
							 LC_DILITHIUM_87));
		break;

	case LC_SIG_DILITHIUM_44_ED448:
		CKINT(asym_keypair_gen_dilithium_ed448(cert, keys,
						       LC_DILITHIUM_44));
		break;
	case LC_SIG_DILITHIUM_65_ED448:
		CKINT(asym_keypair_gen_dilithium_ed448(cert, keys,
						       LC_DILITHIUM_65));
		break;
	case LC_SIG_DILITHIUM_87_ED448:
		CKINT(asym_keypair_gen_dilithium_ed448(cert, keys,
						       LC_DILITHIUM_87));
		break;

	case LC_SIG_ED25519:
		CKINT(asym_keypair_gen_ed25519(cert, keys));
		break;

	case LC_SIG_ED448:
		CKINT(asym_keypair_gen_ed448(cert, keys));
		break;

	case LC_SIG_RSA_PKCS1:
	case LC_SIG_RSA_PKCS1_SHA2_256:
	case LC_SIG_RSA_PKCS1_SHA2_384:
	case LC_SIG_RSA_PKCS1_SHA2_512:
	case LC_SIG_RSA_PKCS1_SHA3_256:
	case LC_SIG_RSA_PKCS1_SHA3_384:
	case LC_SIG_RSA_PKCS1_SHA3_512:
	case LC_SIG_ECDSA_X963:
	case LC_SIG_ECDSA_X963_SHA2_256:
	case LC_SIG_ECDSA_X963_SHA2_384:
	case LC_SIG_ECDSA_X963_SHA2_512:
	case LC_SIG_ECDSA_X963_SHA3_256:
	case LC_SIG_ECDSA_X963_SHA3_384:
	case LC_SIG_ECDSA_X963_SHA3_512:
	case LC_SIG_ECRDSA_PKCS1:
	case LC_SIG_SM2:
	case LC_SIG_UNKNOWN:
	default:
		return -ENOPKG;
	}

	if (cert) {
		cert->sig.pkey_algo = create_keypair_algo;
		cert->pub.pkey_algo = create_keypair_algo;
	}
	keys->sig_type = create_keypair_algo;

out:
	return ret;
}

/*
 * Load an externally provided key pair into the certificate. This implies
 * that when generating a signature, the certificate would be self-signed.
 */
int lc_asym_keypair_load(struct lc_x509_certificate *cert,
			 const struct lc_x509_key_data *keys)
{
	int ret;

	switch (keys->sig_type) {
	case LC_SIG_DILITHIUM_44:
	case LC_SIG_DILITHIUM_65:
	case LC_SIG_DILITHIUM_87:
#ifdef LC_DILITHIUM
		CKINT(asym_set_dilithium_keypair(&cert->sig_gen_data,
						 keys->pk.dilithium_pk,
						 keys->sk.dilithium_sk));
#else
		return -ENOPKG;
#endif
		break;
	case LC_SIG_SPHINCS_SHAKE_128F:
	case LC_SIG_SPHINCS_SHAKE_192F:
	case LC_SIG_SPHINCS_SHAKE_256F:
	case LC_SIG_SPHINCS_SHAKE_128S:
	case LC_SIG_SPHINCS_SHAKE_192S:
	case LC_SIG_SPHINCS_SHAKE_256S:
#ifdef LC_SPHINCS
		CKINT(asym_set_sphincs_keypair(&cert->sig_gen_data,
					       keys->pk.sphincs_pk,
					       keys->sk.sphincs_sk));
#else
		return -ENOPKG;
#endif
		break;
	case LC_SIG_DILITHIUM_44_ED25519:
	case LC_SIG_DILITHIUM_65_ED25519:
	case LC_SIG_DILITHIUM_87_ED25519:
#ifdef LC_DILITHIUM_ED25519
		CKINT(asym_set_dilithium_ed25519_keypair(
			&cert->sig_gen_data, keys->pk.dilithium_ed25519_pk,
			keys->sk.dilithium_ed25519_sk));
#else
		return -ENOPKG;
#endif
		break;

	case LC_SIG_DILITHIUM_44_ED448:
	case LC_SIG_DILITHIUM_65_ED448:
	case LC_SIG_DILITHIUM_87_ED448:
#ifdef LC_DILITHIUM_ED448
		CKINT(asym_set_dilithium_ed448_keypair(
			&cert->sig_gen_data, keys->pk.dilithium_ed448_pk,
			keys->sk.dilithium_ed448_sk));
#else
		return -ENOPKG;
#endif
		break;

	case LC_SIG_ED25519:
#ifdef LC_ED25519
		CKINT(asym_set_ed25519_keypair(&cert->sig_gen_data,
					       keys->pk.ed25519_pk,
					       keys->sk.ed25519_sk));
#else
		return -ENOPKG;
#endif
		break;

	case LC_SIG_ED448:
#ifdef LC_ED448
		CKINT(asym_set_ed448_keypair(&cert->sig_gen_data,
					     keys->pk.ed448_pk,
					     keys->sk.ed448_sk));
#else
		return -ENOPKG;
#endif
		break;

	case LC_SIG_RSA_PKCS1:
	case LC_SIG_RSA_PKCS1_SHA2_256:
	case LC_SIG_RSA_PKCS1_SHA2_384:
	case LC_SIG_RSA_PKCS1_SHA2_512:
	case LC_SIG_RSA_PKCS1_SHA3_256:
	case LC_SIG_RSA_PKCS1_SHA3_384:
	case LC_SIG_RSA_PKCS1_SHA3_512:
	case LC_SIG_ECDSA_X963:
	case LC_SIG_ECDSA_X963_SHA2_256:
	case LC_SIG_ECDSA_X963_SHA2_384:
	case LC_SIG_ECDSA_X963_SHA2_512:
	case LC_SIG_ECDSA_X963_SHA3_256:
	case LC_SIG_ECDSA_X963_SHA3_384:
	case LC_SIG_ECDSA_X963_SHA3_512:
	case LC_SIG_ECRDSA_PKCS1:
	case LC_SIG_SM2:
	case LC_SIG_UNKNOWN:
	default:
		return -ENOPKG;
	}

	cert->sig.pkey_algo = keys->sig_type;
	cert->pub.pkey_algo = keys->sig_type;

out:
	return ret;
}

int lc_asym_key_type(enum lc_sig_types *type,
		     const struct lc_x509_key_data *keys)
{
	int ret = 0;

	CKNULL(keys, -EINVAL);
	*type = keys->sig_type;

out:
	return ret;
}
