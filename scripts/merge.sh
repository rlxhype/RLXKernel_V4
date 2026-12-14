#!/usr/bin/env bash
# RLXKernel_V4 merge: R15-Next base + EurekaV3 BPF backport + KernelSU-Next.
# Usage: merge.sh <base-tree> <v3-tree> <output-tree>
set -euo pipefail

BASE="$1"; NEW="$2"; OUT="$3"
HERE="$(cd "$(dirname "$0")" && pwd)"

echo "[*] Copying base R15-Next -> $OUT"
rm -rf "$OUT"
cp -a "$BASE" "$OUT"
rm -rf "$OUT/.git"

# ---------------------------------------------------------------------------
# 1) Revert old KernelSU / SUSFS integration: take the clean EurekaV3 file.
#    (These files contain the old KSU/SUSFS hooks in the R15 base.)
# ---------------------------------------------------------------------------
OLD_KSU_FILES="
drivers/Kconfig
drivers/Makefile
drivers/input/input.c
fs/Makefile
fs/exec.c
fs/internal.h
fs/namei.c
fs/open.c
fs/proc/base.c
fs/proc/task_mmu.c
fs/proc_namespace.c
fs/read_write.c
fs/readdir.c
fs/stat.c
include/linux/susfs.h
kernel/sys.c
mm/shmem.c
security/selinux/hooks.c
"
for f in $OLD_KSU_FILES; do
    if [ -f "$NEW/$f" ]; then cp -a "$NEW/$f" "$OUT/$f"; else rm -f "$OUT/$f"; fi
done
rm -rf "$OUT/KernelSU" "$OUT/drivers/kernelsu"

# ---------------------------------------------------------------------------
# 2) KernelSU-Next (same layout as EurekaV3: KernelSU-Next/ + drivers/kernelsu symlink)
# ---------------------------------------------------------------------------
rm -rf "$OUT/KernelSU-Next"
cp -a "$NEW/KernelSU-Next" "$OUT/KernelSU-Next"
ln -sfn ../KernelSU-Next/kernel "$OUT/drivers/kernelsu"

# ---------------------------------------------------------------------------
# 3) BPF backport from EurekaV3 (kernel/bpf + headers + net/core/filter.c ...)
# ---------------------------------------------------------------------------
rm -rf "$OUT/kernel/bpf"
cp -a "$NEW/kernel/bpf" "$OUT/kernel/bpf"
BPF_FILES="
arch/arm64/net/bpf_jit.h
arch/arm64/net/bpf_jit_comp.c
include/linux/bpf-cgroup.h
include/linux/bpf.h
include/linux/bpf_trace.h
include/linux/bpf_types.h
include/linux/bpf_verifier.h
include/linux/filter.h
include/net/bpf_sk_storage.h
include/net/tc_act/tc_bpf.h
include/trace/events/bpf.h
include/uapi/linux/bpf.h
include/uapi/linux/bpf_common.h
include/uapi/linux/bpf_perf_event.h
include/uapi/linux/netfilter/xt_bpf.h
include/uapi/linux/tc_act/tc_bpf.h
kernel/trace/bpf_trace.c
net/core/bpf_sk_storage.c
net/core/filter.c
net/core/lwt_bpf.c
net/core/Makefile
net/Kconfig
net/netfilter/xt_bpf.c
net/sched/act_bpf.c
net/sched/cls_bpf.c
"
for f in $BPF_FILES; do
    if [ -f "$NEW/$f" ]; then cp -a "$NEW/$f" "$OUT/$f"; fi
done

# ---------------------------------------------------------------------------
# 4) A10 defconfig + RLX UTS spoof
# ---------------------------------------------------------------------------
cp -a "$HERE/../configs/rlx_a10_defconfig" "$OUT/arch/arm64/configs/rlx_a10_defconfig"
python3 "$HERE/apply_spoof.py" "$OUT"

echo "[*] Merge done: $OUT"
