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
 * HMAC hashes a key longer than the block to the digest size, which must
 * then fit the block. A hash whose digest is larger than its block
 * (Ascon-Hash256: 8-byte rate, 32-byte digest) must be refused by HMAC and
 * the HMAC-based KDFs without touching memory past the key pads.
 */

#include "lc_ascon_hash.h"
#include "lc_hkdf.h"
#include "lc_hmac.h"
#include "lc_kdf_ctr.h"
#include "lc_pbkdf2.h"
#include "lc_sha256.h"
#include "test_helper_common.h"
#include "visibility.h"

#define CHECK_EINVAL(name, call)                                               \
	do {                                                                   \
		int __r = (call);                                              \
		if (__r != -EINVAL) {                                          \
			printf("%s with Ascon-Hash256 returned %d, "           \
			       "expected %d\n",                                \
			       name, __r, -EINVAL);                            \
			ret = 1;                                               \
		}                                                              \
	} while (0)

static int hmac_block_tester(void)
{
	static const uint8_t key[32] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
					 0x07, 0x08, 0x09, 0x0a };
	static const uint8_t salt[16] = { 0x11, 0x12, 0x13, 0x14 };
	static const uint8_t msg[] = { 0x61, 0x62, 0x63 };
	uint8_t out[32];
	int ret = 0;
	LC_HMAC_CTX_ON_STACK(hmac, lc_ascon_256);

	/* Key longer than the block: the path that overran the key pads */
	CHECK_EINVAL("lc_hmac", lc_hmac(lc_ascon_256, key, sizeof(key), msg,
					sizeof(msg), out));
	/* Key that fits the block is refused as well */
	CHECK_EINVAL("lc_hmac short key",
		     lc_hmac(lc_ascon_256, key, 8, msg, sizeof(msg), out));
	CHECK_EINVAL("lc_hmac_init", lc_hmac_init(hmac, key, sizeof(key)));
	lc_hmac_zero(hmac);

	CHECK_EINVAL("lc_kdf_ctr",
		     lc_kdf_ctr(lc_ascon_256, key, sizeof(key), msg,
				sizeof(msg), out, sizeof(out)));
	CHECK_EINVAL("lc_pbkdf2",
		     lc_pbkdf2(lc_ascon_256, key, sizeof(key), salt,
			       sizeof(salt), 1000, out, sizeof(out)));
	/* No salt: HKDF uses a zero key of the digest size */
	CHECK_EINVAL("lc_hkdf",
		     lc_hkdf(lc_ascon_256, key, sizeof(key), NULL, 0, msg,
			     sizeof(msg), out, sizeof(out)));

	/* A hash with a digest that fits the block still works */
	if (lc_hmac(lc_sha256, key, sizeof(key), msg, sizeof(msg), out)) {
		printf("lc_hmac with SHA2-256 failed\n");
		ret = 1;
	}

	return ret;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	int ret;

	(void)argc;
	(void)argv;

	ret = hmac_block_tester();
	ret += test_print_status();

	return ret;
}
