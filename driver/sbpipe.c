// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/wait.h>
#include <linux/poll.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/minmax.h>
#include <linux/sched/signal.h>
#include <linux/compiler.h>
#include <linux/version.h>

#define DRV_NAME       "sbpipe"
#define NUM_DEVS       2
#define DEFAULT_CAP    4096U
#define SBPIPE_ATOMIC  64U
#define MAX_CAP        (16U * 1024U * 1024U)

static unsigned int capacity = DEFAULT_CAP;
module_param(capacity, uint, 0444);
MODULE_PARM_DESC(capacity, "Ring buffer capacity in bytes per device (default 4096, min 64)");

struct sbpipe_device {
	struct cdev cdev;
	dev_t devt;

	char *buf;
	size_t capacity;
	size_t head;
	size_t tail;
	size_t count;

	unsigned int readers;
	unsigned int writers;

	struct mutex lock;
	wait_queue_head_t rq;
	wait_queue_head_t wq;
};

static dev_t dev_base;
static struct class *sbpipe_class;
static struct sbpipe_device sdevs[NUM_DEVS];

static int sbpipe_open(struct inode *inode, struct file *filp)
{
	struct sbpipe_device *dev =
		container_of(inode->i_cdev, struct sbpipe_device, cdev);

	filp->private_data = dev;

	mutex_lock(&dev->lock);
	if (filp->f_mode & FMODE_READ)
		dev->readers++;
	if (filp->f_mode & FMODE_WRITE)
		WRITE_ONCE(dev->writers, dev->writers + 1);
	mutex_unlock(&dev->lock);

	return stream_open(inode, filp);
}

static int sbpipe_release(struct inode *inode, struct file *filp)
{
	struct sbpipe_device *dev = filp->private_data;
	bool wake_eof = false;

	(void)inode;

	mutex_lock(&dev->lock);
	if (filp->f_mode & FMODE_READ) {
		if (dev->readers > 0)
			dev->readers--;
	}
	if (filp->f_mode & FMODE_WRITE) {
		if (dev->writers > 0)
			WRITE_ONCE(dev->writers, dev->writers - 1);
		if (dev->writers == 0)
			wake_eof = true;
	}
	mutex_unlock(&dev->lock);

	if (wake_eof)
		wake_up_interruptible_all(&dev->rq);

	return 0;
}

static ssize_t sbpipe_read(struct file *filp, char __user *ubuf,
			   size_t len, loff_t *ppos)
{
	struct sbpipe_device *dev = filp->private_data;
	size_t n, first, second;

	(void)ppos;

	if (len == 0)
		return 0;

	if (mutex_lock_interruptible(&dev->lock))
		return -ERESTARTSYS;

	while (dev->count == 0) {
		if (dev->writers == 0) {
			mutex_unlock(&dev->lock);
			return 0;
		}
		mutex_unlock(&dev->lock);

		if (filp->f_flags & O_NONBLOCK)
			return -EAGAIN;

		if (wait_event_interruptible(dev->rq,
					     READ_ONCE(dev->count) > 0 ||
					     READ_ONCE(dev->writers) == 0))
			return -ERESTARTSYS;

		if (mutex_lock_interruptible(&dev->lock))
			return -ERESTARTSYS;
	}

	n = min_t(size_t, len, dev->count);
	first = min_t(size_t, n, dev->capacity - dev->head);
	second = n - first;

	/* Chỉ cập nhật head/count sau khi copy_to_user thành công hoàn toàn */
	if (copy_to_user(ubuf, dev->buf + dev->head, first)) {
		mutex_unlock(&dev->lock);
		return -EFAULT;
	}
	if (second > 0 && copy_to_user(ubuf + first, dev->buf, second)) {
		mutex_unlock(&dev->lock);
		return -EFAULT;
	}

	dev->head = (dev->head + n) % dev->capacity;
	WRITE_ONCE(dev->count, dev->count - n);
	mutex_unlock(&dev->lock);

	wake_up_interruptible(&dev->wq);
	return (ssize_t)n;
}

static ssize_t sbpipe_write(struct file *filp, const char __user *ubuf,
			    size_t len, loff_t *ppos)
{
	struct sbpipe_device *dev = filp->private_data;
	char kbuf[SBPIPE_ATOMIC];
	bool atomic_write;
	size_t need, n, first, second;

	(void)ppos;

	if (len == 0)
		return 0;

	atomic_write = (len <= SBPIPE_ATOMIC);
	if (atomic_write) {
		/* Chép trước vào kbuf để fail nhanh -EFAULT và giảm thời gian giữ lock */
		if (copy_from_user(kbuf, ubuf, len))
			return -EFAULT;
		need = len;
	} else {
		need = 1;
	}

	if (mutex_lock_interruptible(&dev->lock))
		return -ERESTARTSYS;

	while (dev->capacity - dev->count < need) {
		mutex_unlock(&dev->lock);

		if (filp->f_flags & O_NONBLOCK)
			return -EAGAIN;

		if (wait_event_interruptible(dev->wq,
					     dev->capacity - READ_ONCE(dev->count) >= need))
			return -ERESTARTSYS;

		if (mutex_lock_interruptible(&dev->lock))
			return -ERESTARTSYS;
	}

	n = atomic_write ? len : min_t(size_t, len, dev->capacity - dev->count);
	first = min_t(size_t, n, dev->capacity - dev->tail);
	second = n - first;

	/* Ghi vào vùng trống [tail, ...); nếu -EFAULT thì không đổi tail/count */
	if (atomic_write) {
		memcpy(dev->buf + dev->tail, kbuf, first);
		if (second > 0)
			memcpy(dev->buf, kbuf + first, second);
	} else {
		if (copy_from_user(dev->buf + dev->tail, ubuf, first)) {
			mutex_unlock(&dev->lock);
			return -EFAULT;
		}
		if (second > 0 && copy_from_user(dev->buf, ubuf + first, second)) {
			mutex_unlock(&dev->lock);
			return -EFAULT;
		}
	}

	dev->tail = (dev->tail + n) % dev->capacity;
	WRITE_ONCE(dev->count, dev->count + n);
	mutex_unlock(&dev->lock);

	wake_up_interruptible(&dev->rq);
	return (ssize_t)n;
}

static __poll_t sbpipe_poll(struct file *filp, poll_table *wait)
{
	struct sbpipe_device *dev = filp->private_data;
	__poll_t mask = 0;

	poll_wait(filp, &dev->rq, wait);
	poll_wait(filp, &dev->wq, wait);

	mutex_lock(&dev->lock);
	if (dev->count > 0)
		mask |= EPOLLIN | EPOLLRDNORM;
	else if (dev->writers == 0)
		mask |= EPOLLHUP;

	if (dev->capacity - dev->count > 0)
		mask |= EPOLLOUT | EPOLLWRNORM;
	mutex_unlock(&dev->lock);

	return mask;
}

static const struct file_operations sbpipe_fops = {
	.owner   = THIS_MODULE,
	.open    = sbpipe_open,
	.release = sbpipe_release,
	.read    = sbpipe_read,
	.write   = sbpipe_write,
	.poll    = sbpipe_poll,
	.llseek  = no_llseek,
};

static int __init sbpipe_init(void)
{
	int ret, i;

	if (capacity < SBPIPE_ATOMIC || capacity > MAX_CAP) {
		pr_err("sbpipe: invalid capacity=%u (must be %u..%u)\n",
		       capacity, SBPIPE_ATOMIC, MAX_CAP);
		return -EINVAL;
	}

	ret = alloc_chrdev_region(&dev_base, 0, NUM_DEVS, DRV_NAME);
	if (ret)
		return ret;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
	sbpipe_class = class_create(DRV_NAME);
#else
	sbpipe_class = class_create(THIS_MODULE, DRV_NAME);
#endif
	if (IS_ERR(sbpipe_class)) {
		ret = PTR_ERR(sbpipe_class);
		goto err_region;
	}

	for (i = 0; i < NUM_DEVS; i++) {
		struct sbpipe_device *d = &sdevs[i];
		struct device *dev;

		d->devt = MKDEV(MAJOR(dev_base), MINOR(dev_base) + i);
		d->buf = kvmalloc(capacity, GFP_KERNEL);
		if (!d->buf) {
			ret = -ENOMEM;
			goto err_devs;
		}
		d->capacity = capacity;
		d->head = 0;
		d->tail = 0;
		d->count = 0;
		d->readers = 0;
		d->writers = 0;
		mutex_init(&d->lock);
		init_waitqueue_head(&d->rq);
		init_waitqueue_head(&d->wq);

		cdev_init(&d->cdev, &sbpipe_fops);
		d->cdev.owner = THIS_MODULE;
		ret = cdev_add(&d->cdev, d->devt, 1);
		if (ret) {
			mutex_destroy(&d->lock);
			kvfree(d->buf);
			d->buf = NULL;
			goto err_devs;
		}

		dev = device_create(sbpipe_class, NULL, d->devt,
				    NULL, "sbpipe%d", i);
		if (IS_ERR(dev)) {
			ret = PTR_ERR(dev);
			cdev_del(&d->cdev);
			mutex_destroy(&d->lock);
			kvfree(d->buf);
			d->buf = NULL;
			goto err_devs;
		}
	}

	pr_info("sbpipe: loaded, major=%d, minor 0..%d, capacity=%u\n",
		MAJOR(dev_base), NUM_DEVS - 1, capacity);
	return 0;

err_devs:
	while (--i >= 0) {
		device_destroy(sbpipe_class, sdevs[i].devt);
		cdev_del(&sdevs[i].cdev);
		mutex_destroy(&sdevs[i].lock);
		kvfree(sdevs[i].buf);
		sdevs[i].buf = NULL;
	}
	class_destroy(sbpipe_class);
err_region:
	unregister_chrdev_region(dev_base, NUM_DEVS);
	return ret;
}

static void __exit sbpipe_exit(void)
{
	int i;

	for (i = 0; i < NUM_DEVS; i++) {
		device_destroy(sbpipe_class, sdevs[i].devt);
		cdev_del(&sdevs[i].cdev);
		mutex_destroy(&sdevs[i].lock);
		kvfree(sdevs[i].buf);
		sdevs[i].buf = NULL;
	}
	class_destroy(sbpipe_class);
	unregister_chrdev_region(dev_base, NUM_DEVS);
	pr_info("sbpipe: unloaded\n");
}

module_init(sbpipe_init);
module_exit(sbpipe_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Character pipe driver with ring buffer, locking, wait queues, and poll");
