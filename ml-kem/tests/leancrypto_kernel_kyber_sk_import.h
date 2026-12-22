/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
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

#ifndef LEANCRYPTO_KERNEL_KYBER_SK_IMPORT_H
#define LEANCRYPTO_KERNEL_KYBER_SK_IMPORT_H

#include <crypto/kpp.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>

#ifdef LC_KYBER_TYPE_768
#include "../ml-kem/tests/kyber_kem_tester_vectors_768.h"
#elif defined LC_KYBER_TYPE_512
#include "../ml-kem/tests/kyber_kem_tester_vectors_512.h"
#else
#include "../ml-kem/tests/kyber_kem_tester_vectors_1024.h"
#endif

/*
 * Import a decapsulation key with crypto_kpp_set_secret.
 *
 * The ML-KEM key comes from the test vector. For a hybrid, sklen covers the
 * whole hybrid key: the bytes after the ML-KEM key form the classical key.
 *
 * A key whose H(ek) does not match its ek must be refused (FIPS 203 input
 * check). With check_pk, the public key exported after a valid import must be
 * the one of the test vector, and no public key may be exported after a
 * refused import.
 */
static int lc_kyber_sk_import(const char *algname, unsigned int sklen,
			      bool check_pk)
{
	struct crypto_kpp *tfm;
	struct kpp_request *req = NULL;
	struct scatterlist dst;
	DECLARE_CRYPTO_WAIT(wait);
	u8 *sk = NULL, *pk = NULL;
	int err;

	if (sklen < LC_CRYPTO_SECRETKEYBYTES)
		return -EINVAL;

	tfm = crypto_alloc_kpp(algname, 0, 0);
	if (IS_ERR(tfm)) {
		pr_info("could not allocate kpp handle for %s %ld\n", algname,
			PTR_ERR(tfm));
		return PTR_ERR(tfm);
	}

	sk = kmalloc(sklen, GFP_KERNEL);
	pk = kmalloc(LC_CRYPTO_PUBLICKEYBYTES, GFP_KERNEL);
	req = kpp_request_alloc(tfm, GFP_KERNEL);
	if (!sk || !pk || !req) {
		err = -ENOMEM;
		goto out;
	}

	memcpy(sk, kyber_testvectors[0].sk, LC_CRYPTO_SECRETKEYBYTES);
	memset(sk + LC_CRYPTO_SECRETKEYBYTES, 0x42,
	       sklen - LC_CRYPTO_SECRETKEYBYTES);

	kpp_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG,
				 crypto_req_done, &wait);
	sg_init_one(&dst, pk, LC_CRYPTO_PUBLICKEYBYTES);
	kpp_request_set_input(req, NULL, 0);
	kpp_request_set_output(req, &dst, LC_CRYPTO_PUBLICKEYBYTES);

	/* A valid key is accepted */
	err = crypto_kpp_set_secret(tfm, sk, sklen);
	if (err) {
		pr_err("Import of a valid secret key failed: %d\n", err);
		goto out;
	}

	if (check_pk) {
		err = crypto_wait_req(crypto_kpp_generate_public_key(req),
				      &wait);
		if (err) {
			pr_err("Public key export after import failed: %d\n",
			       err);
			goto out;
		}
		if (memcmp(pk, kyber_testvectors[0].pk,
			   LC_CRYPTO_PUBLICKEYBYTES)) {
			pr_err("Exported public key does not match\n");
			err = -EFAULT;
			goto out;
		}
	}

	/* A key whose H(ek) does not match ek is refused */
	sk[LC_CRYPTO_SECRETKEYBYTES - 2 * LC_KYBER_SYMBYTES] ^= 0x01;
	err = crypto_kpp_set_secret(tfm, sk, sklen);
	if (err != -EINVAL) {
		pr_err("Import of a secret key with a wrong H(ek) returned %d\n",
		       err);
		err = -EFAULT;
		goto out;
	}

	if (check_pk) {
		err = crypto_wait_req(crypto_kpp_generate_public_key(req),
				      &wait);
		if (!err) {
			pr_err("Public key exported after a refused import\n");
			err = -EFAULT;
			goto out;
		}
	}

	err = 0;
	pr_info("Kyber secret key import test successful\n");

out:
	kpp_request_free(req);
	if (sk)
		memzero_explicit(sk, sklen);
	kfree(sk);
	kfree(pk);
	crypto_free_kpp(tfm);
	return err;
}

#endif /* LEANCRYPTO_KERNEL_KYBER_SK_IMPORT_H */
