# AnyKernel3 Ramdisk Mod Script
# RLXKernel_V4 - Galaxy A10 (SM-A105F)

## AnyKernel setup
properties() { '
kernel.string=RLXKernel_V4 by RLX for Galaxy A10 (SM-A105F)
do.devicecheck=0
do.modules=0
do.systemless=1
do.cleanup=1
do.cleanuponabort=0
device.name1=a10
device.name2=a10dd
device.name3=a10nn
device.name4=
device.name5=
supported.versions=
supported.patchlevels=
'; }

# shell variables
if [ -e /dev/block/platform/13500000.dwmmc0/by-name/BOOT ]; then
	block=/dev/block/platform/13500000.dwmmc0/by-name/BOOT;
elif [ -e /dev/block/platform/13500000.dwmmc0/by-name/boot ]; then
	block=/dev/block/platform/13500000.dwmmc0/by-name/boot;
else
	block=/dev/block/bootdevice/by-name/boot;
fi

is_slot_device=0;
ramdisk_compression=auto;

## AnyKernel methods
. tools/ak3-core.sh;

## Install
split_boot;
ui_print "- Installing RLXKernel_V4";
flash_boot;

if [ -f "$AKHOME/dtb.img" ]; then
	ui_print "- Installing dtb";
	flash_dtb;
fi

if [ -f "$AKHOME/dtbo.img" ]; then
	ui_print "- Installing dtbo";
	flash_dtbo;
fi

ui_print "- Installation finished successfully";
