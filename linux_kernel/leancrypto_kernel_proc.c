// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (C) 2024 - 2026, Stephan Mueller <smueller@chronox.de>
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

#include <linux/mm.h>
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>

#include "lc_status.h"
#include "leancrypto_kernel.h"

#define LC_PROC_STATUS_FILENAME "leancrypto"

/*
 * Initial and maximum size of the status buffer: lc_status() reports
 * -EOVERFLOW instead of truncating the output, so the buffer is enlarged until
 * the complete status fits.
 */
#define LC_PROC_STATUS_BUF_SIZE 4096
#define LC_PROC_STATUS_BUF_SIZE_MAX (64 * 1024)

static int lc_proc_status_show(struct seq_file *m, void *v)
{
	size_t size;
	char *buf;
	int ret = -EOVERFLOW;

	for (size = LC_PROC_STATUS_BUF_SIZE;
	     ret == -EOVERFLOW && size <= LC_PROC_STATUS_BUF_SIZE_MAX;
	     size *= 2) {
		buf = kvzalloc(size, GFP_KERNEL);
		if (!buf)
			return -ENOMEM;

		ret = lc_status(buf, size);
		if (!ret)
			seq_write(m, buf, strlen(buf));
		kvfree(buf);
	}

	return ret;
}

int __init lc_proc_status_show_init(void)
{
	/* Show Status is a required service: do not load without it */
	if (!proc_create_single(LC_PROC_STATUS_FILENAME, 0444, NULL,
				&lc_proc_status_show))
		return -ENOMEM;
	return 0;
}

void lc_proc_status_show_exit(void)
{
	remove_proc_subtree(LC_PROC_STATUS_FILENAME, NULL);
}
