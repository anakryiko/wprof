# SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
.DEFAULT_GOAL := all

COMMON_CONFIGS := kernel/vm.config kernel/features.config
CACHE_DIR ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)/wprof-tests
KERNEL_REPO ?= https://github.com/torvalds/linux.git

ifeq ($(strip $(CACHE_DIR)),)
$(error CACHE_DIR must name a directory)
endif

all: binaries kernels

binaries:
	$(MAKE) -C ../src -j wprof
	$(MAKE) -C workloads

KERNEL_TAGS := v6.16 v7.1 v7.4-rc6
kernel-v6.16: revision := 038d61fd642278bab63ee8ef722c50d10ab01e8f
kernel-v6.16: configs := $(COMMON_CONFIGS) kernel/v6.16/autofdo.config
kernel-v6.16: profile := kernel/v6.16/vfs_write.prof
kernel-v6.16: features := vfs-write-inlined

kernel-v7.1: revision := 8cd9520d35a6c38db6567e97dd93b1f11f185dc6
kernel-v7.1: configs := $(COMMON_CONFIGS) kernel/v6.16/autofdo.config
kernel-v7.1: profile := kernel/v6.16/vfs_write.prof
kernel-v7.1: features := vfs-write-inlined

kernel-v7.4-rc6: revision := 292ac9b693fa0ccb541abb54c60a8507507ce364
kernel-v7.4-rc6: configs := $(COMMON_CONFIGS) kernel/v6.16/autofdo.config
kernel-v7.4-rc6: profile := kernel/v6.16/vfs_write.prof
kernel-v7.4-rc6: features := vfs-write-inlined

ifdef LINUS_REVISION
KERNEL_TAGS += linus-master
kernel-linus-master: revision := $(LINUS_REVISION)
kernel-linus-master: configs := $(COMMON_CONFIGS)
endif

KERNEL_TARGETS := $(addprefix kernel-,$(KERNEL_TAGS))
KERNEL_KEY_TARGETS := $(addprefix kernel-key-,$(KERNEL_TAGS))

kernels: $(KERNEL_TARGETS)

list-kernel-tags:
	@printf '%s\n' $(KERNEL_TAGS)

$(KERNEL_TARGETS): kernel-%:
	@./ci/build-kernels.sh $(kernel_build_flags) "$(CACHE_DIR)" "$*" "$(KERNEL_REPO)" "$(revision)" "$(profile)" "$(features)" $(configs)

$(KERNEL_KEY_TARGETS): kernel-key-%:
	@$(MAKE) -s --no-print-directory kernel-$* kernel_build_flags=--print-key

CLEAN_KERNELS := $(addprefix clean-,$(KERNEL_TARGETS))

$(CLEAN_KERNELS): clean-kernel-%:
	rm -rf -- "$(CACHE_DIR)/bundles/$*"

clean-kernels: $(CLEAN_KERNELS)

clean-sources:
	rm -rf -- $(foreach tag,$(KERNEL_TAGS),"$(CACHE_DIR)/linux-$(tag)")

clean: clean-kernels
	$(MAKE) -C workloads clean
	$(MAKE) -C ../src clean

clean-all: clean-kernels clean-sources
	$(MAKE) -C workloads clean
	$(MAKE) -C ../src clean-all

.PHONY: all binaries kernels list-kernel-tags $(KERNEL_TARGETS) $(KERNEL_KEY_TARGETS) \
	clean clean-kernels clean-sources clean-all $(CLEAN_KERNELS)
