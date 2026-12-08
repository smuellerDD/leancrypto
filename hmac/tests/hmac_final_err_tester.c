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
 * An HMAC operation initialized before the hash self test fails must not
 * complete with success: lc_hmac_final_internal (used by the Linux kernel
 * crypto API .final op and by lc_hmac) returns the error and zero-fills the
 * MAC.
 */

#include "compare.h"
#include "hmac_internal.h"
#include "lc_hmac.h"
#include "lc_memset_secure.h"
#include "lc_sha256.h"
#include "ret_checkers.h"
#include "status_algorithms.h"
#include "test_helper_common.h"
#include "visibility.h"

static int hmac_final_err_tester(void)
{
	static const uint8_t key[32] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
					 0x07, 0x08, 0x09, 0x0a };
	static const uint8_t msg[] = { 0x61, 0x62, 0x63 };
	static const uint8_t zero[LC_SHA256_SIZE_DIGEST] = { 0 };
	uint8_t mac[LC_SHA256_SIZE_DIGEST];
	struct lc_hmac_key hmac_key;
	LC_HMAC_CTX_ON_STACK(hmac_ctx, lc_sha256);
	int ret;

	/* Operational: the internal final succeeds. */
	CKINT(lc_hmac_setkey(&hmac_key, lc_sha256, key, sizeof(key)));
	CKINT(lc_hmac_init_with_hmac_key(hmac_ctx, &hmac_key));
	lc_hmac_update(hmac_ctx, msg, sizeof(msg));
	CKINT(lc_hmac_final_internal(hmac_ctx, mac));
	if (!memcmp(mac, zero, sizeof(mac))) {
		printf("HMAC MAC unexpectedly zero\n");
		ret = -EFAULT;
		goto out;
	}

	/* The hash self test fails while an operation is in flight. */
	CKINT(lc_hmac_init_with_hmac_key(hmac_ctx, &hmac_key));
	lc_hmac_update(hmac_ctx, msg, sizeof(msg));

	alg_status_set_result(lc_alg_status_result_failed,
			      LC_ALG_STATUS_SHA256);

	memset(mac, 0xa5, sizeof(mac));
	ret = lc_hmac_final_internal(hmac_ctx, mac);
	if (ret != -EOPNOTSUPP) {
		printf("HMAC final after hash self test failure returned %d, expected %d\n",
		       ret, -EOPNOTSUPP);
		ret = -EFAULT;
		goto out;
	}
	ret = lc_compare(mac, zero, sizeof(mac), "HMAC MAC zero-filled");
	if (ret)
		goto out;

	/* A new operation is refused and leaves the output untouched. */
	memset(mac, 0xa5, sizeof(mac));
	if (lc_hmac(lc_sha256, key, sizeof(key), msg, sizeof(msg), mac) !=
	    -EOPNOTSUPP) {
		printf("lc_hmac after hash self test failure not refused\n");
		ret = -EFAULT;
		goto out;
	}
	if (mac[0] != 0xa5) {
		printf("lc_hmac after hash self test failure wrote output\n");
		ret = -EFAULT;
		goto out;
	}

	ret = 0;

out:
	lc_hmac_zero(hmac_ctx);
	lc_memset_secure(&hmac_key, 0, sizeof(hmac_key));
	return !!ret;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	int ret;

	(void)argc;
	(void)argv;

	ret = hmac_final_err_tester();
	ret += test_print_status();

	return ret;
}
