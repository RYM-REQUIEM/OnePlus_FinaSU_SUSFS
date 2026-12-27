# Out-of-tree GKI LKM build wrapper
# Usage: make -C "$KDIR" ARCH=arm64 LLVM=1 LLVM_IAS=1 CONFIG_REQUIEM_VFS=m M=$(pwd) modules

KDIR ?= /lib/modules/$(shell uname -r)/build
CONFIG_REQUIEM_VFS ?= m

export CONFIG_REQUIEM_VFS

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) CONFIG_REQUIEM_VFS=$(CONFIG_REQUIEM_VFS) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
