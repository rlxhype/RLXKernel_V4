#!/usr/bin/env python3
"""RLX frequency tuning for Exynos 7885 (A10).

- big cores: max 2.496 GHz (2.50 GHz request; highest OPP in the driver table)
- little cores: max 2.002 GHz (highest OPP available; A53 cannot do 2.5 GHz)
- minimum frequencies raised: little 546 MHz, big 520 MHz
Edit the values below and re-run if the device is unstable.
"""
import re
import sys

root = sys.argv[1].rstrip('/')
p = f'{root}/arch/arm64/boot/dts/exynos/dtb/exynos7885.dts'
s = open(p).read()

BIG_MAX = 2496000
LITTLE_MAX = 2002000
LITTLE_MIN = 546000
BIG_MIN = 520000

# minimum: first occurrence = little cluster, second = big cluster
count = 0
def min_repl(m):
    global count
    count += 1
    v = LITTLE_MIN if count == 1 else BIG_MIN
    return f'eureka_min-freq = <{v}>;'
s = re.sub(r'eureka_min-freq = <208000>;', min_repl, s)

count = 0
def max_repl(m):
    global count
    count += 1
    v = LITTLE_MAX if count == 1 else BIG_MAX
    return f'eureka_max-freq = <{v}>;'
s = re.sub(r'eureka_max-freq = <(1794000|2288000)>;', max_repl, s)

open(p, 'w').write(s)
for line in s.splitlines():
    if 'eureka_min-freq' in line or 'eureka_max-freq' in line:
        print('[*]', line.strip())
