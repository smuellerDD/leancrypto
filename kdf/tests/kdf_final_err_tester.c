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
 * A KDF context initialized before the hash self test fails must not return
 * derived key material: generate / expand report the error of the HMAC final
 * operation and clear the output buffer instead of returning an all-zero key
 * with success.
 */

#include "compare.h"
#include "lc_hkdf.h"
#include "lc_hmac.h"
#include "lc_kdf_ctr.h"
#include "lc_kdf_dpi.h"
#include "lc_kdf_fb.h"
#include "lc_memset_secure.h"
#include "lc_sha256.h"
#include "ret_checkers.h"
#include "status_algorithms.h"
#include "test_helper_common.h"
#include "visibility.h"

#define KDF_ERR_OUTLEN 48

static const uint8_t key[32] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
				 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
				 0x0d, 0x0e, 0x0f, 0x10 };
static const uint8_t iv[LC_SHA256_SIZE_DIGEST] = { 0xaa };
static const uint8_t label[] = { 0x6c, 0x61, 0x62, 0x65, 0x6c };

static int kdf_final_err_check(const char *name, int ret, const uint8_t *out)
{
	static const uint8_t zero[KDF_ERR_OUTLEN] = { 0 };

	if (ret != -EOPNOTSUPP) {
		printf("%s after hash self test failure returned %d, expected %d\n",
		       name, ret, -EOPNOTSUPP);
		return 1;
	}

	return !!lc_compare(out, zero, KDF_ERR_OUTLEN, name);
}

static int kdf_final_err_tester(void)
{
	uint8_t out[KDF_ERR_OUTLEN];
	LC_HMAC_CTX_ON_STACK(ctr, lc_sha256);
	LC_HMAC_CTX_ON_STACK(fb, lc_sha256);
	LC_HMAC_CTX_ON_STACK(dpi, lc_sha256);
	LC_HKDF_CTX_ON_STACK(hkdf, lc_sha256);
	int ret, err = 0;

	/* Operational: initialize every KDF. */
	CKINT(lc_kdf_ctr_init(ctr, key, sizeof(key)));
	CKINT(lc_kdf_fb_init(fb, key, sizeof(key)));
	CKINT(lc_kdf_dpi_init(dpi, key, sizeof(key)));
	CKINT(lc_hkdf_extract(hkdf, key, sizeof(key), NULL, 0));

	/* The hash self test fails while the KDF contexts are in use. */
	alg_status_set_result(lc_alg_status_result_failed,
			      LC_ALG_STATUS_SHA256);

	memset(out, 0xa5, sizeof(out));
	err += kdf_final_err_check(
		"KDF CTR generate",
		lc_kdf_ctr_generate(ctr, label, sizeof(label), out,
				    sizeof(out)),
		out);

	memset(out, 0xa5, sizeof(out));
	err += kdf_final_err_check("KDF FB generate",
				   lc_kdf_fb_generate(fb, iv, sizeof(iv), label,
						      sizeof(label), out,
						      sizeof(out)),
				   out);

	memset(out, 0xa5, sizeof(out));
	err += kdf_final_err_check(
		"KDF DPI generate",
		lc_kdf_dpi_generate(dpi, label, sizeof(label), out,
				    sizeof(out)),
		out);

	memset(out, 0xa5, sizeof(out));
	err += kdf_final_err_check(
		"HKDF expand",
		lc_hkdf_expand(hkdf, label, sizeof(label), out, sizeof(out)),
		out);

	ret = err ? -EFAULT : 0;

out:
	lc_hmac_zero(ctr);
	lc_hmac_zero(fb);
	lc_hmac_zero(dpi);
	lc_hkdf_zero(hkdf);
	return !!ret;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	int ret;

	(void)argc;
	(void)argv;

	ret = kdf_final_err_tester();
	ret += test_print_status();

	return ret;
}
