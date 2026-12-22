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
 * A KMAC context without a key, i.e. a new context or a zeroized context,
 * returns no MAC, and an unseeded KMAC RNG returns no output.
 */

#include "lc_kmac.h"
#include "lc_rng.h"
#include "lc_sha3.h"
#include "test_helper_common.h"
#include "visibility.h"

static int all_zero(const uint8_t *buf, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		if (buf[i])
			return 0;
	}
	return 1;
}

static int check_no_mac(struct lc_kmac_ctx *kmac, const char *name)
{
	static const uint8_t msg[] = { 0x61, 0x62, 0x63 };
	uint8_t mac[32];
	int ret = 0, rc;

	lc_kmac_update(kmac, msg, sizeof(msg));

	memset(mac, 0xff, sizeof(mac));
	rc = lc_kmac_final(kmac, mac, sizeof(mac));
	if (rc != -EINVAL || !all_zero(mac, sizeof(mac))) {
		printf("%s: lc_kmac_final returned %d\n", name, rc);
		ret = 1;
	}

	memset(mac, 0xff, sizeof(mac));
	rc = lc_kmac_final_xof(kmac, mac, sizeof(mac));
	if (rc != -EINVAL || !all_zero(mac, sizeof(mac))) {
		printf("%s: lc_kmac_final_xof returned %d\n", name, rc);
		ret = 1;
	}

	return ret;
}

static int kmac_nokey_tester(void)
{
	static const uint8_t key[32] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
					 0x07, 0x08, 0x09, 0x0a };
	uint8_t mac[32];
	int ret = 0, rc;
	LC_KMAC_CTX_ON_STACK(kmac, lc_cshake256);
	LC_KMAC_KDF_DRNG_CTX_ON_STACK(kmac_rng, lc_cshake256);

	/* A new context has no key */
	ret += check_no_mac(kmac, "new KMAC context");

	/* A zeroized context has no key */
	if (lc_kmac_init(kmac, key, sizeof(key), NULL, 0)) {
		printf("lc_kmac_init failed\n");
		return 1;
	}
	if (lc_kmac_final(kmac, mac, sizeof(mac))) {
		printf("lc_kmac_final with a key failed\n");
		ret = 1;
	}
	lc_kmac_zero(kmac);
	ret += check_no_mac(kmac, "zeroized KMAC context");

	/* An unseeded KMAC RNG has no key */
	memset(mac, 0xff, sizeof(mac));
	rc = lc_rng_generate(kmac_rng, NULL, 0, mac, sizeof(mac));
	if (rc != -EINVAL || !all_zero(mac, sizeof(mac))) {
		printf("unseeded KMAC RNG returned %d\n", rc);
		ret = 1;
	}

	lc_kmac_zero(kmac);
	lc_rng_zero(kmac_rng);

	return ret;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	int ret;

	(void)argc;
	(void)argv;

	ret = kmac_nokey_tester();
	ret += test_print_status();

	return ret;
}
