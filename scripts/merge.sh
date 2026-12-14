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
# 1) KernelSU-Next replaces the old KernelSU driver. The R15 base's existing
#    hook call sites stay (KSU-Next provides the same ksu_handle_* API).
#    kernel/reboot.c is the only hook its Kbuild checks for.
# ---------------------------------------------------------------------------
rm -rf "$OUT/KernelSU" "$OUT/drivers/kernelsu"
cp -a "$NEW/kernel/reboot.c" "$OUT/kernel/reboot.c"

# Minimal integration edits on the base Makefiles/Kconfig (keep the base drivers)
sed -i '/kernelsu/d; /KSU_VERSION_/d' "$OUT/drivers/Makefile"
printf '\nexport KSU_VERSION_OVERRIDE := 33315\nexport KSU_VERSION_TAG_OVERRIDE := v3.4.0-legacy\nobj-$(CONFIG_KSU) += kernelsu/\n' >> "$OUT/drivers/Makefile"
sed -i '/kernelsu\/Kconfig/d' "$OUT/drivers/Kconfig"
printf '\nsource "drivers/kernelsu/Kconfig"\n' >> "$OUT/drivers/Kconfig"

# ---------------------------------------------------------------------------
# 2) KernelSU-Next (same layout as EurekaV3: KernelSU-Next/ + drivers/kernelsu symlink)
# ---------------------------------------------------------------------------
rm -rf "$OUT/KernelSU-Next"
cp -a "$NEW/KernelSU-Next" "$OUT/KernelSU-Next"
ln -sfn ../KernelSU-Next/kernel "$OUT/drivers/kernelsu"
# old 4.4 copy_to_iter() takes void *, newer takes const void *
sed -i 's/copy_to_iter(KERNEL_SU_RC + ksu_rc_pos/copy_to_iter((void *)(KERNEL_SU_RC + ksu_rc_pos)/' "$OUT/KernelSU-Next/kernel/runtime/ksud_integration.c"

# ---------------------------------------------------------------------------
# 3) BPF backport from EurekaV3 (kernel/bpf + headers + net/core/filter.c ...)
# ---------------------------------------------------------------------------
rm -rf "$OUT/kernel/bpf"
cp -a "$NEW/kernel/bpf" "$OUT/kernel/bpf"
BPF_FILES="
arch/arm64/net/bpf_jit.h
arch/arm64/net/bpf_jit_comp.c
arch/arm64/include/asm/insn.h
arch/arm64/kernel/insn.c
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
net/netfilter/xt_bpf.c
net/sched/act_bpf.c
net/sched/cls_bpf.c
include/linux/btf.h
include/uapi/linux/btf.h
include/linux/ptr_ring.h
include/linux/skmsg.h
include/linux/tnum.h
include/net/strparser.h
include/trace/events/xdp.h
include/net/xdp.h
net/core/xdp.c
include/linux/kallsyms.h
kernel/kallsyms.c
"
for f in $BPF_FILES; do
    if [ -f "$NEW/$f" ]; then cp -a "$NEW/$f" "$OUT/$f"; fi
done

# net/core/Makefile: only the BPF helper objects (keep the base file otherwise)
if [ -f "$OUT/net/core/xdp.c" ]; then
    sed -i '/sock_reuseport.o/a obj-$(CONFIG_XDP_SOCKETS) += xdp.o' "$OUT/net/core/Makefile"
fi
sed -i '/sock_reuseport.o/a obj-$(CONFIG_BPF_SYSCALL) += bpf_sk_storage.o' "$OUT/net/core/Makefile"

# ---------------------------------------------------------------------------
# 4) A10 defconfig + RLX UTS spoof
# ---------------------------------------------------------------------------
cp -a "$HERE/../configs/rlx_a10_defconfig" "$OUT/arch/arm64/configs/rlx_a10_defconfig"
python3 "$HERE/apply_skb_metadata.py" "$OUT"
python3 "$HERE/apply_tuning.py" "$OUT"
python3 "$HERE/apply_support_fixes.py" "$OUT"
python3 "$HERE/apply_net_backport.py" "$OUT"
python3 "$HERE/apply_spoof.py" "$OUT"

echo "[*] Merge done: $OUT"
