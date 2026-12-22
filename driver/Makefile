obj-m += sbpipe.o
KDIR ?= /home/quyenlm/linux-5.15.163

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
