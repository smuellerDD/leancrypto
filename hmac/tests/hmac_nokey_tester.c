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
 * An HMAC context without a key, i.e. a new context, a zeroized context or
 * one whose init failed, returns no MAC, and the HMAC-based KDFs return no
 * output from it.
 */

#include "lc_ascon_hash.h"
#include "lc_hkdf.h"
#include "lc_hmac.h"
#include "lc_kdf_ctr.h"
#include "lc_sha256.h"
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

static int check_no_mac(struct lc_hmac_ctx *hmac, const char *name)
{
	static const uint8_t msg[] = { 0x61, 0x62, 0x63 };
	uint8_t mac[LC_SHA256_SIZE_DIGEST];

	memset(mac, 0xff, sizeof(mac));
	lc_hmac_update(hmac, msg, sizeof(msg));
	lc_hmac_final(hmac, mac);
	if (!all_zero(mac, lc_hmac_macsize(hmac))) {
		printf("%s: MAC returned without a key\n", name);
		return 1;
	}
	return 0;
}

static int hmac_nokey_tester(void)
{
	static const uint8_t key[32] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
					 0x07, 0x08, 0x09, 0x0a };
	static const uint8_t msg[] = { 0x61, 0x62, 0x63 };
	uint8_t out[32];
	int ret = 0, rc;
	LC_HMAC_CTX_ON_STACK(hmac, lc_sha256);
	LC_HMAC_CTX_ON_STACK(hmac_ascon, lc_ascon_256);
	LC_HKDF_CTX_ON_STACK(hkdf, lc_ascon_256);

	/* A new context has no key */
	ret += check_no_mac(hmac, "new HMAC context");

	/* A zeroized context has no key */
	if (lc_hmac_init(hmac, key, sizeof(key))) {
		printf("lc_hmac_init with SHA2-256 failed\n");
		return 1;
	}
	lc_hmac_zero(hmac);
	ret += check_no_mac(hmac, "zeroized HMAC context");

	/* A failed init leaves no key */
	if (!lc_hmac_init(hmac_ascon, key, sizeof(key))) {
		printf("lc_hmac_init with Ascon-Hash256 succeeded\n");
		ret = 1;
	}
	ret += check_no_mac(hmac_ascon, "HMAC context after a failed init");

	/* SP800-108 CTR KDF on a context whose init failed */
	memset(out, 0xff, sizeof(out));
	rc = lc_kdf_ctr_generate(hmac_ascon, msg, sizeof(msg), out,
				 sizeof(out));
	if (rc != -EINVAL || !all_zero(out, sizeof(out))) {
		printf("KDF CTR after a failed init returned %d\n", rc);
		ret = 1;
	}

	/* SP800-108 CTR KDF on a new context */
	lc_hmac_zero(hmac);
	memset(out, 0xff, sizeof(out));
	rc = lc_kdf_ctr_generate(hmac, msg, sizeof(msg), out, sizeof(out));
	if (rc != -EINVAL || !all_zero(out, sizeof(out))) {
		printf("KDF CTR on a context without a key returned %d\n", rc);
		ret = 1;
	}

	/* HKDF expand after a failed extract */
	if (!lc_hkdf_extract(hkdf, key, sizeof(key), NULL, 0)) {
		printf("lc_hkdf_extract with Ascon-Hash256 succeeded\n");
		ret = 1;
	}
	memset(out, 0xff, sizeof(out));
	rc = lc_hkdf_expand(hkdf, msg, sizeof(msg), out, sizeof(out));
	if (rc >= 0 || !all_zero(out, sizeof(out))) {
		printf("HKDF expand after a failed extract returned %d\n", rc);
		ret = 1;
	}

	lc_hmac_zero(hmac);
	lc_hmac_zero(hmac_ascon);
	lc_hkdf_zero(hkdf);

	return ret;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	int ret;

	(void)argc;
	(void)argv;

	ret = hmac_nokey_tester();
	ret += test_print_status();

	return ret;
}
