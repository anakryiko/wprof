CLANG ?= clang
ARCH ?= $(shell uname -m)
VMLINUX := ../../vmlinux.h/include/$(ARCH)/vmlinux.h
OUTPUT := .output
WPROF_OUTPUT := $(abspath ../../src/.output)
LIBBPF := $(WPROF_OUTPUT)/libbpf.a
BPFTOOL := $(WPROF_OUTPUT)/bpftool/bootstrap/bpftool

.PHONY: all clean
all: $(OUTPUT)/sys_read_freplace_target $(OUTPUT)/usdt_args

$(OUTPUT):
	mkdir -p $@

$(LIBBPF) $(BPFTOOL):
	$(MAKE) -C ../../src $@

$(OUTPUT)/%.bpf.o: %.bpf.c $(VMLINUX) $(LIBBPF) | $(OUTPUT)
	$(CLANG) -target bpf -O2 -g -isystem $(dir $(VMLINUX)) -I$(WPROF_OUTPUT) -c $< -o $@

$(OUTPUT)/%.skel.h: $(OUTPUT)/%.bpf.o $(BPFTOOL)
	$(BPFTOOL) gen skeleton $< name $* > $@

$(OUTPUT)/sys_read_freplace_target: sys_read_freplace_target.c $(OUTPUT)/sys_read_freplace_target.skel.h $(LIBBPF)
	$(CC) $(CPPFLAGS) $(CFLAGS) -I$(OUTPUT) -I$(WPROF_OUTPUT) -I../../libbpf/include/uapi \
		$(LDFLAGS) $< $(LIBBPF) -lelf -lz -o $@

$(OUTPUT)/usdt_args: usdt_args.c ../../usdt/usdt.h | $(OUTPUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) -I../../usdt $(LDFLAGS) $< -o $@

clean:
	$(RM) -r $(OUTPUT)

.DELETE_ON_ERROR:
