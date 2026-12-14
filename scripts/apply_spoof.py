#!/usr/bin/env python3
"""Add RLX UTS spoof to a kernel tree (idempotent).

The runtime release string (uname, /proc/version, Android "Kernel version")
is replaced while the real kernel version stays untouched, so module
vermagic and LINUX_VERSION_CODE checks keep working.
"""
import sys

root = sys.argv[1].rstrip('/')
main = f'{root}/init/main.c'
kconf = f'{root}/init/Kconfig'

s = open(main).read()
if 'CONFIG_RLX_KERNEL_SPOOF' not in s:
    if '#include <linux/utsname.h>' not in s:
        anchor = '#include <linux/init.h>'
        assert anchor in s, 'init.h include not found'
        s = s.replace(anchor, anchor + '\n#include <linux/utsname.h>', 1)
    anchor = '\tsetup_arch(&command_line);\n'
    assert s.count(anchor) == 1, 'setup_arch anchor not unique'
    s = s.replace(anchor, anchor + '''#ifdef CONFIG_RLX_KERNEL_SPOOF
	/*
	 * RLX: show a newer release string to userspace without changing the
	 * real kernel version used for module vermagic / version checks.
	 */
	strlcpy(init_uts_ns.name.release, CONFIG_RLX_SPOOF_RELEASE,
		sizeof(init_uts_ns.name.release));
#endif
''', 1)
    open(main, 'w').write(s)
    print('[*] init/main.c: UTS spoof added')

s = open(kconf).read()
if 'config RLX_KERNEL_SPOOF' not in s:
    anchor = 'config LOCALVERSION\n'
    assert s.count(anchor) == 1, 'LOCALVERSION anchor not unique'
    s = s.replace(anchor, '''config RLX_KERNEL_SPOOF
	bool "Spoof the kernel release string shown to userspace"
	default n
	help
	  Replaces the runtime UTS release string (uname, /proc/version)
	  with RLX_SPOOF_RELEASE. The real kernel version is kept for module
	  vermagic and version checks, so KernelSU/modules keep working.

config RLX_SPOOF_RELEASE
	string "Release string shown to userspace"
	depends on RLX_KERNEL_SPOOF
	default "5.10.239-RLXKernel_V4"

''' + anchor, 1)
    open(kconf, 'w').write(s)
    print('[*] init/Kconfig: RLX spoof option added')
