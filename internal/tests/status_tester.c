/*
 * Copyright (C) 2022 - 2026, Stephan Mueller <smueller@chronox.de>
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

#include "ext_headers_internal.h"
#include "lc_status.h"
#include "test_helper_common.h"
#include "visibility.h"

#define LC_STATUS_TESTER_BUF_SIZE 8192

/*
 * lc_status must never return truncated output as success: every buffer that
 * is too small must be reported with -EOVERFLOW and still be terminated, and
 * a buffer that is just large enough must hold the complete output.
 */
static int status_tester_buffer_size(void)
{
	struct workspace {
		char full[LC_STATUS_TESTER_BUF_SIZE];
		char small_buf[LC_STATUS_TESTER_BUF_SIZE];
	};
	size_t len, i;
	int ret = 0, rc;
	LC_DECLARE_MEM(ws, struct workspace, 8);

	rc = lc_status(ws->full, 0);
	if (rc != -EINVAL) {
		printf("lc_status with zero length buffer returned %d\n", rc);
		ret = 1;
	}

	rc = lc_status(ws->full, sizeof(ws->full));
	if (rc) {
		printf("lc_status failed: %d\n", rc);
		ret = 1;
		goto out;
	}

	len = strlen(ws->full);
	if (len < 2 || strcmp(ws->full + len - 2, "}\n")) {
		printf("lc_status output is incomplete\n");
		ret = 1;
		goto out;
	}

	for (i = 1; i <= len; i++) {
		memset(ws->small_buf, 0xff, sizeof(ws->small_buf));
		rc = lc_status(ws->small_buf, i);
		if (rc != -EOVERFLOW) {
			printf("lc_status with buffer length %zu of %zu required returned %d instead of -EOVERFLOW\n",
			       i, len + 1, rc);
			ret = 1;
		}
		if (ws->small_buf[i - 1] != '\0' ||
		    ws->small_buf[i] != (char)0xff) {
			printf("lc_status with buffer length %zu: output not terminated within the buffer\n",
			       i);
			ret = 1;
		}
		if (ret)
			goto out;
	}

	rc = lc_status(ws->small_buf, len + 1);
	if (rc || strcmp(ws->small_buf, ws->full)) {
		printf("lc_status with buffer length %zu returned %d or different output\n",
		       len + 1, rc);
		ret = 1;
	}

out:
	LC_RELEASE_MEM(ws);
	return ret;
}

static int status_tester(void)
{
	int ret = test_print_status();

	ret += status_tester_buffer_size();

	return ret;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	(void)argc;
	(void)argv;
	return status_tester();
}
