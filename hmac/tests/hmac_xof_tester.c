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
 * HMAC needs a fixed-size digest: an XOF must be rejected by HMAC and the
 * HMAC-based KDFs (which would otherwise loop forever on a zero MAC size),
 * and must not be reported as FIPS approved by their indicators.
 */

#include "compare.h"
#include "lc_hkdf.h"
#include "lc_hmac.h"
#include "lc_kdf_ctr.h"
#include "lc_kdf_dpi.h"
#include "lc_kdf_fb.h"
#include "lc_pbkdf2.h"
#include "lc_sha256.h"
#include "lc_sha3.h"
#include "lc_status.h"
#include "test_helper_common.h"
#include "visibility.h"

#define CHECK_EINVAL(name, call)                                               \
	do {                                                                   \
		int __r = (call);                                              \
		if (__r != -EINVAL) {                                          \
			printf("%s with an XOF returned %d, expected %d\n",    \
			       name, __r, -EINVAL);                            \
			ret = 1;                                               \
		}                                                              \
	} while (0)

#define CHECK_APPROVED(name, status, expected)                                 \
	do {                                                                   \
		int __a = !!((status) & lc_alg_status_fips_approved);          \
		if (__a != (expected)) {                                       \
			printf("%s indicator: approved %d, expected %d\n",     \
			       name, __a, (expected));                         \
			ret = 1;                                               \
		}                                                              \
	} while (0)

static int hmac_xof_tester(void)
{
	static const uint8_t key[32] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
					 0x07, 0x08, 0x09, 0x0a };
	static const uint8_t salt[16] = { 0x11, 0x12, 0x13, 0x14 };
	static const uint8_t msg[] = { 0x61, 0x62, 0x63 };
	uint8_t out[32];
	int ret = 0;

	CHECK_EINVAL("lc_hmac", lc_hmac(lc_shake256, key, sizeof(key), msg,
					sizeof(msg), out));
	CHECK_EINVAL("lc_hmac cSHAKE", lc_hmac(lc_cshake256, key, sizeof(key),
					       msg, sizeof(msg), out));
	CHECK_EINVAL("lc_kdf_ctr",
		     lc_kdf_ctr(lc_shake256, key, sizeof(key), msg, sizeof(msg),
				out, sizeof(out)));
	CHECK_EINVAL("lc_kdf_fb",
		     lc_kdf_fb(lc_shake256, key, sizeof(key), out, sizeof(out),
			       msg, sizeof(msg), out, sizeof(out)));
	CHECK_EINVAL("lc_kdf_dpi",
		     lc_kdf_dpi(lc_shake256, key, sizeof(key), msg, sizeof(msg),
				out, sizeof(out)));
	CHECK_EINVAL("lc_pbkdf2",
		     lc_pbkdf2(lc_shake256, key, sizeof(key), salt, sizeof(salt),
			       1000, out, sizeof(out)));
	CHECK_EINVAL("lc_hkdf",
		     lc_hkdf(lc_shake256, key, sizeof(key), salt, sizeof(salt),
			     msg, sizeof(msg), out, sizeof(out)));

	/* A fixed-size digest still works. */
	if (lc_hmac(lc_sha256, key, sizeof(key), msg, sizeof(msg), out)) {
		printf("lc_hmac with SHA2-256 failed\n");
		ret = 1;
	}

	CHECK_APPROVED("HMAC SHA2-256", lc_hmac_alg_status(lc_sha256), 1);
	CHECK_APPROVED("HMAC SHAKE256", lc_hmac_alg_status(lc_shake256), 0);
	CHECK_APPROVED("HMAC SHAKE128", lc_hmac_alg_status(lc_shake128), 0);
	CHECK_APPROVED("KDF CTR SHA2-256", lc_kdf_ctr_alg_status(lc_sha256), 1);
	CHECK_APPROVED("KDF CTR SHAKE256", lc_kdf_ctr_alg_status(lc_shake256),
		       0);
	CHECK_APPROVED("KDF FB SHAKE256", lc_kdf_fb_alg_status(lc_shake256),
		       0);
	CHECK_APPROVED("KDF DPI SHAKE256", lc_kdf_dpi_alg_status(lc_shake256),
		       0);
	CHECK_APPROVED("PBKDF2 SHAKE256", lc_pbkdf2_alg_status(lc_shake256), 0);
	CHECK_APPROVED("HKDF SHAKE256", lc_hkdf_alg_status(lc_shake256), 0);

	return ret;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	int ret;

	(void)argc;
	(void)argv;

	ret = hmac_xof_tester();
	ret += test_print_status();

	return ret;
}
