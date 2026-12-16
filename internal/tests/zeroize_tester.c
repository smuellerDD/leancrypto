/*
 * Copyright (C) 2026, Stephan Mueller <smueller@chronox.de>
 *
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
 * lc_zeroize erases exactly the requested bytes of a caller buffer and
 * ignores a NULL pointer and a zero length.
 */

#include "ext_headers_internal.h"
#include "lc_memset_secure.h"
#include "visibility.h"

#define ZEROIZE_GUARD 16
#define ZEROIZE_LEN 1000

static int check_range(const uint8_t *buf, size_t start, size_t end,
		       uint8_t val, const char *name)
{
	size_t i;

	for (i = start; i < end; i++) {
		if (buf[i] != val) {
			printf("%s: byte %zu is 0x%02x, expected 0x%02x\n",
			       name, i, buf[i], val);
			return 1;
		}
	}

	return 0;
}

static int zeroize_tester(void)
{
	uint8_t buf[ZEROIZE_GUARD + ZEROIZE_LEN + ZEROIZE_GUARD];
	size_t len;
	int ret = 0;

	/* Every length up to the full buffer, at an unaligned start */
	for (len = 1; len <= ZEROIZE_LEN; len += (len < 64) ? 1 : 37) {
		memset(buf, 0xa5, sizeof(buf));
		lc_zeroize(buf + ZEROIZE_GUARD + 1, len - 1);
		lc_zeroize(buf + ZEROIZE_GUARD, 1);

		ret += check_range(buf, 0, ZEROIZE_GUARD, 0xa5, "lower guard");
		ret += check_range(buf, ZEROIZE_GUARD, ZEROIZE_GUARD + len, 0,
				   "zeroized range");
		ret += check_range(buf, ZEROIZE_GUARD + len, sizeof(buf), 0xa5,
				   "upper guard");
		if (ret)
			return ret;
	}

	/* A zero length leaves the buffer unchanged */
	memset(buf, 0xa5, sizeof(buf));
	lc_zeroize(buf, 0);
	ret += check_range(buf, 0, sizeof(buf), 0xa5, "zero length");

	/* A NULL pointer is ignored */
	lc_zeroize(NULL, sizeof(buf));

	return ret;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	(void)argc;
	(void)argv;
	return zeroize_tester();
}
