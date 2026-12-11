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
/*
 * This code is derived in parts from the Linux kernel
 * License: SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Copyright (C) 2012 Red Hat, Inc. All Rights Reserved.
 * Written by David Howells (dhowells@redhat.com)
 */
/*
 * Red Hat granted the following additional license to the leancrypto project:
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "asn1.h"
#include "asn1_debug.h"
#include "asym_key.h"
#include "build_bug_on.h"
#include "lc_memcmp_secure.h"
#include "lc_sha256.h"
#include "lc_sha3.h"
#include "lc_sha512.h"
#include "pkcs7_internal.h"
#include "ret_checkers.h"
#include "visibility.h"
#include "x509_cert_parser.h"

/*
 * Digest the relevant parts of the PKCS#7 data
 */
static int pkcs7_digest(struct lc_pkcs7_message *pkcs7,
			struct lc_pkcs7_signed_info *sinfo)
{
	struct lc_public_key_signature *sig = &sinfo->sig;
	int ret = 0;

	printf_debug("==> %s(), %u\n", __func__, sinfo->index);

	/* The digest was calculated already. */
	if (sig->digest_size)
		return 0;

	if (!sig->hash_algo)
		return -ENOPKG;

	LC_HASH_CTX_ON_STACK(hash_ctx, sig->hash_algo);

	/* Digest the message [RFC5652 5.4] */
	CKINT(lc_hash_init(hash_ctx));
	sig->digest_size = sizeof(sig->digest);
	CKINT(lc_x509_set_digestsize(&sig->digest_size, hash_ctx));
	lc_hash_update(hash_ctx, pkcs7->data, pkcs7->data_len);
	lc_hash_final(hash_ctx, sig->digest);
	lc_hash_zero(hash_ctx);

	bin2print_debug(sig->digest, sig->digest_size, stdout, "messageDigest");

	/*
	 * However, if there are authenticated attributes, there must be a
	 * message digest attribute amongst them which corresponds to the
	 * digest we just calculated.
	 */
	if (sinfo->authattrs) {
		/*
		 * A authenticated attribute must contain a message digest.
		 */
		if (!sinfo->msgdigest) {
			printf_debug("Sig %u: No messageDigest\n",
				     sinfo->index);
			ret = -EKEYREJECTED;
			goto out;
		}

		if (lc_memcmp_secure(sig->digest, sig->digest_size,
				     sinfo->msgdigest,
				     sinfo->msgdigest_len) != 0) {
			printf_debug("Sig %u: Message digest doesn't match\n",
				     sinfo->index);
			bin2print_debug(sinfo->msgdigest, sinfo->msgdigest_len,
					stdout, "signerInfos messageDigest");
			ret = -EKEYREJECTED;
			goto out;
		}

#ifdef LC_PKCS7_AUTHATTRS_PREHASH
		/*
		 * We then calculate anew, using the authenticated attributes
		 * as the contents of the digest instead. Note that we need to
		 * convert the attributes from a CONT.0 into a SET before we
		 * hash it.
		 */
		lc_memset_secure(sig->digest, 0, sig->digest_size);
		CKINT(lc_hash_init(hash_ctx));
		sig->digest_size = sizeof(sig->digest);
		CKINT(x509_set_digestsize(&sig->digest_size, hash_ctx));
		lc_hash_update(hash_ctx, &lc_pkcs7_authattr_tag,
			       sizeof(lc_pkcs7_authattr_tag));
		lc_hash_update(hash_ctx, sinfo->authattrs,
			       sinfo->authattrs_len);
		lc_hash_final(hash_ctx, sig->digest);
		lc_hash_zero(hash_ctx);

		bin2print_debug(sig->digest, sig->digest_size, stdout,
				"signerInfos AADigest");
#endif

		/*
		 * Authenticated attributes are valid, let us use them for
		 * signature verification.
		 */
		sig->authattrs = sinfo->authattrs;
		sig->authattrs_size = sinfo->authattrs_len;
	}

out:
	printf_debug("<== %s(), = %d\n", __func__, ret);
	return ret;
}

/*
 * Find the key (X.509 certificate) to use to verify a PKCS#7 message.  PKCS#7
 * uses the issuer's name and the issuing certificate serial number for
 * matching purposes.  These must match the certificate issuer's name (not
 * subject's name) and the certificate serial number [RFC 2315 6.7].
 */
static int pkcs7_find_key(struct lc_pkcs7_message *pkcs7,
			  struct lc_pkcs7_signed_info *sinfo)
{
	struct lc_x509_certificate *x509;
	struct lc_public_key_signature *sig = &sinfo->sig;
	struct lc_asymmetric_key_id *sig_auth_id = &sig->auth_ids[0];

	unsigned int certix = 1;

	printf_debug("==> %s(), %u\n", __func__, sinfo->index);

	for (x509 = pkcs7->certs; x509; x509 = x509->next, certix++) {
		/* I'm _assuming_ that the generator of the PKCS#7 message will
		 * encode the fields from the X.509 cert in the same way in the
		 * PKCS#7 message - but I can't be 100% sure of that.  It's
		 * possible this will need element-by-element comparison.
		 */
		if (!lc_asymmetric_key_id_same(&x509->id, sig_auth_id) &&
		    !lc_asymmetric_key_id_same(&x509->skid, sig_auth_id))
			continue;
		printf_debug("Sig %u: Found cert serial match X.509[%u]\n",
			     sinfo->index, certix);
		(void)certix;

		sinfo->signer = x509;
		return 0;
	}
	/*
	 * The relevant X.509 cert isn't found here, but it might be found in
	 * the trust database.
	 */
	bin2print_debug(sig_auth_id->data, sig_auth_id->len, stdout,
			"Sig: Issuing X.509 cert not found in local keyring");

	return -ENOKEY;
}

/*
 * Two certificate structures refer to the same certificate if they are the
 * same structure or hold the same encoded certificate. Identifiers found in
 * a certificate, such as the SKID or the serial number, are chosen by its
 * issuer and thus must not be used to establish that two certificates are
 * the same.
 */
static int lc_pkcs7_cert_same(const struct lc_x509_certificate *cert1,
			      const struct lc_x509_certificate *cert2)
{
	if (cert1 == cert2)
		return 1;

	if (!cert1->raw_cert || !cert2->raw_cert || !cert1->raw_cert_size)
		return 0;

	return !lc_memcmp_secure(cert1->raw_cert, cert1->raw_cert_size,
				 cert2->raw_cert, cert2->raw_cert_size);
}

static int lc_pkcs7_verify_pathlen(struct lc_x509_certificate *leaf,
				   const struct lc_x509_certificate *signer)
{
	int ret;

	BUILD_BUG_ON(LC_PATHLEN_MAXSIZE < LC_KEY_CA_MAXLEN);

	/* Prevent overflowing the path length */
	if (leaf->consumed_pathlen >= LC_PATHLEN_MAXSIZE)
		return -EOVERFLOW;

	/*
	 * According to RFC5280 section 4.2.1.9, only the intermediate
	 * certificates are counted for the pathlen verification.
	 */

	/*
	 * Check for a self-signed certificate (thus an end of a certificate
	 * chain): If the signer is self-signed, the pathlen validation is not
	 * relevant compliant to RFC5280 4.2.1.9.
	*/
	CKINT(lc_x509_policy_is_selfsigned(signer));
	if (ret == LC_X509_POL_TRUE)
		return 0;

	/*
	 * Check for a leaf certificate we validate here: that can only happen
	 * if the leaf and signer are the same. Otherwise we always have an
	 * intermediate.
	 */
	if (lc_pkcs7_cert_same(leaf, signer))
		return 0;

	leaf->consumed_pathlen++;

	/*
	 * Only check the maximum path length allowed by the current signer
	 * if it was set (i.e. its value is > 0). A value of 0 implies
	 * an unlimited path length.
	 */
	if (signer->pub.ca_pathlen &&
	    (leaf->consumed_pathlen >= signer->pub.ca_pathlen)) {
		printf_debug(
			"- certificate path length too large (current length: %u, allowed length %u)\n",
			leaf->consumed_pathlen, signer->pub.ca_pathlen - 1);
		return -EKEYREJECTED;
	}

out:
	return ret;
}

static int lc_pkcs7_verify_pathlen_truststore(
	struct lc_x509_certificate *leaf,
	const struct lc_x509_certificate *signer_truststore)
{
	/*
	 * As we do not validate the full chain of the trust store, we simply
	 * add the path length incurred during building the trust store.
	 */
	if ((size_t)((size_t)leaf->consumed_pathlen +
		     (size_t)signer_truststore->consumed_pathlen) >=
	    (size_t)LC_PATHLEN_MAXSIZE)
		return -EOVERFLOW;

	leaf->consumed_pathlen += signer_truststore->consumed_pathlen;
	return lc_pkcs7_verify_pathlen(leaf, signer_truststore);
}

/*
 * Verify the internal certificate chain as best we can.
 */
int lc_pkcs7_verify_sig_chain(struct lc_x509_certificate *certificate_chain,
			      const struct lc_pkcs7_trust_store *trust_store,
			      struct lc_x509_certificate *x509,
			      struct lc_pkcs7_signed_info *sinfo)
{
	const struct lc_public_key_signature *sig;
	struct lc_x509_certificate *p, *start_cert = x509;
	const struct lc_x509_certificate *trusted;
	const struct lc_asymmetric_key_id *auth0, *auth1;
	int ret = 0;

	printf_debug("==> %s()\n", __func__);

	for (p = certificate_chain; p; p = p->next)
		p->seen = 0;

	/*
	 * We start a new chain validation, thus we can reset any path length
	 * validations that may or may not have been done before.
	 *
	 * The counting starts with 1 as the start_cert is already the first
	 * entry in the path.
	 */
	start_cert->consumed_pathlen = 0;

	for (;;) {
		bin2print_debug(x509->raw_serial, x509->raw_serial_size, stdout,
				"verify");
		x509->seen = 1;

		if (x509->blacklisted) {
			/*
			 * If this cert is blacklisted, then mark everything
			 * that depends on this as blacklisted too.
			 */
			if (sinfo) {
				sinfo->blacklisted = 1;
				for (p = sinfo->signer; p != x509;
				     p = p->signer)
					p->blacklisted = 1;
			}
			printf_debug("- blacklisted\n");
			return -EKEYREJECTED;
		}

		printf_debug("- issuer %s\n", x509->issuer_segments.cn.value);
		sig = &x509->sig;
		auth0 = &sig->auth_ids[0];
		auth1 = &sig->auth_ids[1];
		if (auth0->len) {
			bin2print_debug(auth0->data, auth0->len, stdout,
					"- authkeyid.id");
		}
		if (auth1->len) {
			bin2print_debug(auth1->data, auth1->len, stdout,
					"- authkeyid.skid");
		}

		/* Look through the X.509 certificates in the PKCS#7 message's
		 * list to see if the next one is there.
		 */
		if (auth0->len) {
			bin2print_debug(auth0->data, auth0->len, stdout,
					"- want");
			for (p = certificate_chain; p; p = p->next) {
				printf_debug("- cmp [%u] ", p->index);
				bin2print_debug(p->id.data, p->id.len, stdout,
						"");

				if (lc_asymmetric_key_id_same(&p->id, auth0))
					goto found_issuer_check_skid;
			}
		} else if (auth1->len) {
			bin2print_debug(auth1->data, auth1->len, stdout,
					"- want");
			for (p = certificate_chain; p; p = p->next) {
				if (!p->skid.len)
					continue;
				printf_debug("- cmp [%u] ", p->index);
				bin2print_debug(p->skid.data, p->skid.len,
						stdout, "");
				if (lc_asymmetric_key_id_same(&p->skid, auth1))
					goto found_issuer;
			}
		}

		/*
		 * The certificate is not in our local certificate chain, check
		 * the trust store as a last effort. If it is in the trust store
		 * we do not need to check further as we know a-priori that
		 * the found certificate will lead to the root in the trust
		 * store, because the trust store requires that even in case of
		 * intermediate certificates being find, their root must be
		 * in the trust store.
		 */
		printf_debug("- searching certificate in trust store\n");
		ret = lc_pkcs7_find_asymmetric_key(&trusted, trust_store, auth0,
						   auth1);
		if (!ret) {
			CKINT(lc_pkcs7_verify_pathlen_truststore(start_cert,
								 trusted));
			CKINT_HARDENED(lc_x509_policy_verify_cert(&trusted->pub,
								  x509, 0));
			return 0;
		}

		/* We didn't find the root of this chain */
		printf_debug(
			"- top of the certificate reached without match\n");
		return -EKEYREJECTED;

	found_issuer_check_skid:
		/*
		 * We matched issuer + serialNumber, but if there's an
		 * authKeyId.keyId, that must match the CA subjKeyId also.
		 */
		if (auth1->len && !lc_asymmetric_key_id_same(&p->skid, auth1)) {
			printf_debug(
				"SignatureInfo: X.509 chain contains auth-skid nonmatch (%u->%u)\n",
				x509->index, p->index);
			return -EKEYREJECTED;
		}
	found_issuer:
		printf_debug("- subject %s\n", p->subject_segments.cn.value);

		CKINT(lc_pkcs7_verify_pathlen(start_cert, p));

		/* Check the key usage contains keyCertSign */
		CKINT(lc_x509_policy_match_key_usage(p,
						     LC_KEY_USAGE_KEYCERTSIGN));
		if (ret != LC_X509_POL_TRUE) {
			printf_debug("- policy rejected\n");
			return -EKEYREJECTED;
		}

		/* RFC 5280 section 6.1.4 (k): an issuer must be a CA */
		CKINT(lc_x509_policy_is_ca(p));
		if (ret != LC_X509_POL_TRUE) {
			printf_debug(&quot;- issuer is no CA\n&quot;);
			return -EKEYREJECTED;
		}

		CKINT(lc_x509_policy_is_root_ca(p));
		if (ret == LC_X509_POL_TRUE) {
			printf_debug("- root CA\n");
			p->signer = x509;

			/*
			 * If we have a trust store, the CA certificate must be
			 * in the trust store to establish full trust. Thus,
			 * search for it in the trust store and use THAT
			 * certificate for the signature verification of the
			 * checked certificate.
			 */
			if (trust_store) {
				auth0 = &p->id;
				auth1 = &p->skid;

				printf_debug(
					"- searching root CA in trust store\n");
				CKINT(lc_pkcs7_find_asymmetric_key(
					&trusted, trust_store, auth0, auth1));

				/*
				 * The trust store lookup matches identifiers
				 * the root CA certificate of the message
				 * declares about itself. If the certificate
				 * found is this very root CA certificate, the
				 * lookup only resolves the already validated
				 * certificate with its applied path length in
				 * the trust store. Any other certificate is a
				 * separate new level of chain validation whose
				 * path length must be checked, as it is used
				 * as the issuer instead of the root CA
				 * certificate of the message.
				 */
				if (!lc_pkcs7_cert_same(p, trusted)) {
					CKINT(lc_pkcs7_verify_pathlen_truststore(
						start_cert, trusted));
				}

				CKINT_HARDENED(lc_x509_policy_verify_cert(
					&trusted->pub, x509, 0));
				return 0;
			}

			/*
			 * If we have a root CA, but no trust store, use the
			 * provided root certificate to verify and accept it
			 * as trust anchor.
			 */
			CKINT_HARDENED(
				lc_x509_policy_verify_cert(&p->pub, x509, 0));
			return 0;
		}

		/*
		 * If at this stage we have seen the certificate, we have a
		 * loop.
		 */
		if (p->seen) {
			printf_debug(
				"SignatureInfo: X.509 chain contains loop\n");
			return -EKEYREJECTED;
		}

		CKINT_HARDENED(lc_x509_policy_verify_cert(&p->pub, x509, 0));
		x509->signer = p;

		x509 = p;
	}

	/*
	 * By default, we reject everything.
	 */
	ret = -EKEYREJECTED;

out:
	return ret;
}

/*
 * Verify one signed information block from a PKCS#7 message.
 */
static int pkcs7_verify_one(struct lc_pkcs7_message *pkcs7,
			    const struct lc_pkcs7_trust_store *trust_store,
			    struct lc_pkcs7_signed_info *sinfo,
			    const struct lc_verify_rules *verify_rules)
{
	int ret;

	printf_debug("==> %s(), %u\n", __func__, sinfo->index);

	/*
	 * First of all, digest the data in the PKCS#7 message and the
	 * signed information block
	 */
	CKINT(pkcs7_digest(pkcs7, sinfo));

	/*
	 * Find the key for the signature if there is one. If the resolution
	 * does not find a signer, it will return and error which will be
	 * returned to the caller.
	 */
	CKINT(pkcs7_find_key(pkcs7, sinfo));

	/*
	 * Insist on a signer being present in the PKCS#7 message to ensure
	 * message's signature can be verified.
	 */
	CKNULL(sinfo->signer, -EKEYREJECTED);

	printf_debug("Using X.509[%u] for sig %u\n", sinfo->signer->index,
		     sinfo->index);

	/*
	 * Check that the PKCS#7 signing time is valid according to the X.509
	 * certificate. We can't, however, check against the system clock
	 * since that may not have been set yet and may be wrong.
	 */
	if (sinfo->aa_set & sinfo_has_signing_time) {
		if (sinfo->signing_time < sinfo->signer->valid_from ||
		    sinfo->signing_time > sinfo->signer->valid_to) {
			printf_debug(
				"Message signed outside of X.509 validity window\n");
			return -EKEYREJECTED;
		}
	}

	if (verify_rules) {
		/* Validate the required key usage and EKU flags */
		CKINT(lc_x509_policy_match_key_usage(
			sinfo->signer, verify_rules->required_keyusage));
		if (ret != LC_X509_POL_TRUE)
			return -EKEYREJECTED;

		CKINT(lc_x509_policy_match_extended_key_usage(
			sinfo->signer, verify_rules->required_eku));
		if (ret != LC_X509_POL_TRUE)
			return -EKEYREJECTED;
	}

	/* Verify the PKCS#7 binary against the key */
	CKINT_SIGCHECK(lc_public_key_verify_signature(&sinfo->signer->pub,
						      &sinfo->sig));

	printf_debug("Verified signature %u\n", sinfo->index);

	/* Verify the certificate chain */
	CKINT_HARDENED(lc_pkcs7_verify_sig_chain(pkcs7->certs, trust_store,
						 sinfo->signer, sinfo));

out:
	return ret;
}

/******************************************************************************
 * API functions
 ******************************************************************************/

LC_INTERFACE_FUNCTION(int, lc_pkcs7_get_digest, struct lc_pkcs7_message *pkcs7,
		      const uint8_t **message_digest,
		      size_t *message_digest_len,
		      const struct lc_hash **hash_algo)
{
	struct lc_pkcs7_signed_info *sinfo = pkcs7->list_head_sinfo;
	int ret;

	CKNULL(message_digest, -EBADMSG);
	CKNULL(message_digest_len, -EBADMSG);

	/*
	 * This function doesn't support messages with more than one signature.
	 */
	CKNULL(sinfo, -EBADMSG);
	if (sinfo->next != NULL)
		return -EBADMSG;

	CKINT(pkcs7_digest(pkcs7, sinfo));

	*message_digest = sinfo->sig.digest;
	*message_digest_len = sinfo->sig.digest_size;

	if (hash_algo)
		*hash_algo = sinfo->sig.hash_algo;

out:
	return ret;
}

LC_INTERFACE_FUNCTION(int, lc_pkcs7_verify, struct lc_pkcs7_message *pkcs7,
		      const struct lc_pkcs7_trust_store *trust_store,
		      const struct lc_verify_rules *verify_rules)
{
	struct lc_pkcs7_signed_info *sinfo;
	int ret, cached_ret = -ENOKEY;

	if (!pkcs7)
		return -EINVAL;

	printf_debug("==> %s(), ", __func__);

	if (pkcs7->data_type != OID_data &&
	    pkcs7->data_type != OID_messageDigest) {
		printf_debug("Invalid sig (not pkcs7-data)\n");
		return -EKEYREJECTED;
	}

	if (!pkcs7->data) {
		printf_debug("EncapsulatedContent missing\n");
		return -ENODATA;
	}

	for (sinfo = pkcs7->list_head_sinfo; sinfo; sinfo = sinfo->next) {
		//TODO apply checks as in CKINT_HARDENED?
		ret = pkcs7_verify_one(pkcs7, trust_store, sinfo, verify_rules);
		switch (ret) {
		case -ENOKEY:
			continue;
		case -ENOPKG:
			if (cached_ret == -ENOKEY)
				cached_ret = -ENOPKG;
			continue;
		case 0:
			cached_ret = 0;
			continue;
		default:
			printf_debug("<== %s() = %d\n", __func__, ret);
			return ret;
		}
	}

	printf_debug("<== %s() = %d\n", __func__, cached_ret);
	return cached_ret;
}

LC_INTERFACE_FUNCTION(int, lc_pkcs7_supply_detached_data,
		      struct lc_pkcs7_message *pkcs7, const uint8_t *data,
		      size_t datalen)
{
	if (!pkcs7)
		return -EINVAL;

	if (pkcs7->data) {
		printf_debug("Data already supplied\n");
		return -EEXIST;
	}

	pkcs7->data = data;
	pkcs7->data_len = datalen;

	return 0;
}
