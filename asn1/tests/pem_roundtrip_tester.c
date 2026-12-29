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

#include "ext_headers.h"
#include "lc_pem.h"
#include "visibility.h"

/*
 * Encode and decode every input length from 1 to PEM_MAX_LEN octets. The range
 * spans several PEM lines, so that every combination of padding and of a full
 * or partial last line is covered.
 */
#define PEM_MAX_LEN 1024

static int pem_roundtrip_one(const uint8_t *in, size_t ilen,
			     enum lc_pem_flags flags)
{
	/* Base64 expansion, one LF per line and the PEM envelope */
	char pem[2 * PEM_MAX_LEN + 128];
	uint8_t out[PEM_MAX_LEN + 3];
	size_t plen, dlen;
	uint8_t blank_chars;
	int ret;

	ret = lc_pem_encode_len(ilen, &plen, flags);
	if (ret)
		return ret;
	if (plen > sizeof(pem))
		return -EOVERFLOW;

	ret = lc_pem_encode(in, ilen, pem, plen, flags);
	if (ret)
		return ret;

	ret = lc_pem_is_encoded(pem, plen, flags);
	if (ret)
		return ret;

	ret = lc_pem_decode_len(pem, plen, &dlen, &blank_chars, flags);
	if (ret)
		return ret;
	if (dlen != ilen)
		return -EINVAL;

	ret = lc_pem_decode(pem, plen, out, dlen, flags);
	if (ret)
		return ret;

	if (memcmp(in, out, ilen))
		return -EINVAL;

	return 0;
}

static int pem_buf_not_zero(const uint8_t *buf, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		if (buf[i])
			return 1;
	}
	return 0;
}

/*
 * A decoding that fails leaves no decoded data in the output buffer: the PEM
 * object may be a private key. Errors are checked after the Base64 body was
 * decoded (END label) and within the body (invalid character on line 2).
 */
static int pem_decode_error_clears(const uint8_t *in, size_t ilen)
{
	char pem[2 * PEM_MAX_LEN + 128];
	uint8_t out[PEM_MAX_LEN + 3];
	size_t plen, dlen, i;
	uint8_t blank_chars;
	char *end;
	int ret, fail = 0;

	if (lc_pem_encode_len(ilen, &plen, lc_pem_flag_priv_key) ||
	    plen > sizeof(pem) ||
	    lc_pem_encode(in, ilen, pem, plen, lc_pem_flag_priv_key) ||
	    lc_pem_decode_len(pem, plen, &dlen, &blank_chars,
			      lc_pem_flag_priv_key))
		return 1;

	/* Wrong label in the END marker */
	end = strstr(pem, "-----END PRIVATE KEY");
	if (!end)
		return 1;
	end[strlen("-----END ")] = 'Q';
	memset(out, 0xa5, sizeof(out));
	ret = lc_pem_decode(pem, plen, out, dlen, lc_pem_flag_priv_key);
	if (ret != -EINVAL || pem_buf_not_zero(out, dlen)) {
		printf("PEM decode with wrong END label: error %d, output %scleared\n",
		       ret, pem_buf_not_zero(out, dlen) ? "not " : "");
		fail++;
	}
	end[strlen("-----END ")] = 'P';

	/* Invalid Base64 character on the second line of the body */
	for (i = 0; i < plen && pem[i] != 0x0a; i++)
		;
	for (i++; i < plen && pem[i] != 0x0a; i++)
		;
	if (i + 5 >= plen)
		return 1;
	pem[i + 5] = '*';
	memset(out, 0xa5, sizeof(out));
	ret = lc_pem_decode(pem, plen, out, dlen, lc_pem_flag_priv_key);
	if (ret != -EINVAL || pem_buf_not_zero(out, dlen)) {
		printf("PEM decode with invalid Base64: error %d, output %scleared\n",
		       ret, pem_buf_not_zero(out, dlen) ? "not " : "");
		fail++;
	}

	return fail;
}

/* RFC 7468 section 3: a line ends with CR, LF or CR LF */
static int pem_decode_cr_only(const uint8_t *in, size_t ilen)
{
	char pem[2 * PEM_MAX_LEN + 128];
	uint8_t out[PEM_MAX_LEN + 3];
	size_t plen, dlen, i;
	uint8_t blank_chars;
	int ret;

	if (lc_pem_encode_len(ilen, &plen, lc_pem_flag_priv_key) ||
	    plen > sizeof(pem) ||
	    lc_pem_encode(in, ilen, pem, plen, lc_pem_flag_priv_key))
		return 1;
	for (i = 0; i < plen; i++) {
		if (pem[i] == 0x0a)
			pem[i] = 0x0d;
	}

	ret = lc_pem_decode_len(pem, plen, &dlen, &blank_chars,
				lc_pem_flag_priv_key);
	if (!ret && dlen == ilen)
		ret = lc_pem_decode(pem, plen, out, dlen,
				    lc_pem_flag_priv_key);
	if (ret || dlen != ilen || memcmp(in, out, ilen)) {
		printf("PEM decode with CR line breaks, length %zu: error %d\n",
		       ilen, ret);
		return 1;
	}

	return 0;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	static const enum lc_pem_flags flags[] = { lc_pem_flag_certificate,
						   lc_pem_flag_priv_key,
						   lc_pem_flag_cms,
						   lc_pem_flag_csr };
	uint8_t in[PEM_MAX_LEN];
	size_t i, f;
	int ret, fail = 0;

	(void)argc;
	(void)argv;

	for (i = 0; i < sizeof(in); i++)
		in[i] = (uint8_t)((i * 167) + 13);

	for (f = 0; f < sizeof(flags) / sizeof(flags[0]); f++) {
		for (i = 1; i <= sizeof(in); i++) {
			ret = pem_roundtrip_one(in, i, flags[f]);
			if (ret) {
				printf("PEM round trip failed: type %u, length %zu, error %d\n",
				       (unsigned int)flags[f], i, ret);
				fail++;
			}
		}
	}

	/* Two full lines and a partial third line */
	fail += pem_decode_error_clears(in, 150);
	for (i = 1; i <= sizeof(in); i += 47)
		fail += pem_decode_cr_only(in, i);

	return fail ? 1 : 0;
}
