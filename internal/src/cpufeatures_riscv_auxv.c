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

#include <stdint.h>
#include <sys/auxv.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "cpufeatures.h"
#include "cpufeatures_riscv.h"
#include "visibility.h"

#ifndef __NR_riscv_hwprobe
#define __NR_riscv_hwprobe 258
#endif

#define LC_RISCV_HWPROBE_KEY_IMA_EXT_0 4
#define LC_RISCV_HWPROBE_EXT_ZBC (1ULL << 7)

struct lc_riscv_hwprobe {
	int64_t key;
	uint64_t value;
};

static enum lc_cpu_features features = LC_CPU_FEATURE_UNSET;

LC_INTERFACE_FUNCTION(void, lc_cpu_feature_disable, void)
{
	features = LC_CPU_FEATURE_NONE;
}

LC_INTERFACE_FUNCTION(void, lc_cpu_feature_enable, void)
{
	features = LC_CPU_FEATURE_UNSET;
}

LC_INTERFACE_FUNCTION(void, lc_cpu_feature_set, enum lc_cpu_features feature)
{
	features = feature;
}

LC_INTERFACE_FUNCTION(enum lc_cpu_features, lc_cpu_feature_available, void)
{
	unsigned long c;
	struct lc_riscv_hwprobe pair = {
		.key = LC_RISCV_HWPROBE_KEY_IMA_EXT_0,
		.value = 0,
	};

	if (features != LC_CPU_FEATURE_UNSET)
		return features;

	c = getauxval(AT_HWCAP);
	features = LC_CPU_FEATURE_RISCV;

	features |= lc_cpu_features_riscv_common();

	if (c & (1 << ('v' - 'a'))) {
		/*
		 * TODO older kernels do not report the B
		 * extensions properly. It is assumed that
		 * the B extensions are present along with
		 * the V extensions.
		 */
		features |= LC_CPU_FEATURE_RISCV_ASM_ZBB;
		features |= LC_CPU_FEATURE_RISCV_ASM_RVV;
	}
	if (c & (1 << ('b' - 'a')))
		features |= LC_CPU_FEATURE_RISCV_ASM_ZBB;

	if (syscall(__NR_riscv_hwprobe, &pair, 1, 0, NULL, 0) == 0 &&
	    (pair.value & LC_RISCV_HWPROBE_EXT_ZBC))
		features |= LC_CPU_FEATURE_RISCV_ASM_ZBC;

	return features;
}
