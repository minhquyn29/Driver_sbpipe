#include <linux/module.h>
#include <linux/fs.h>
#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/version.h>

#define DRV_NAME  "simplebuf"
#define BUF_SIZE  128
#define NUM_DEVS  2

/* a) mỗi thiết bị một đối tượng riêng */
struct simplebuf_device {
	struct cdev cdev;
	dev_t devt;
	char buffer[BUF_SIZE];
	size_t data_size;
	struct mutex lock;
};

static dev_t dev_base;
static struct class *simplebuf_class;
static struct simplebuf_device sdevs[NUM_DEVS];

/* c) open: lấy simplebuf_device từ inode->i_cdev */
static int simplebuf_open(struct inode *inode, struct file *filp)
{
	struct simplebuf_device *dev =
		container_of(inode->i_cdev, struct simplebuf_device, cdev);

	filp->private_data = dev;
	pr_info("simplebuf: open minor=%d\n", MINOR(dev->devt));
	return 0;
}

static int simplebuf_release(struct inode *inode, struct file *filp)
{
	pr_info("simplebuf: release\n");
	return 0;
}

/* d) read dùng dev->buffer, dev->data_size */
static ssize_t simplebuf_read(struct file *filp, char __user *ubuf,
			      size_t count, loff_t *ppos)
{
	struct simplebuf_device *dev = filp->private_data;
	ssize_t ret;

	mutex_lock(&dev->lock);
	if (*ppos >= dev->data_size) {            /* EOF */
		ret = 0;
		goto out;
	}
	if (count > dev->data_size - *ppos)       /* partial read */
		count = dev->data_size - *ppos;
	if (copy_to_user(ubuf, dev->buffer + *ppos, count)) {
		ret = -EFAULT;
		goto out;
	}
	*ppos += count;
	ret = count;
out:
	mutex_unlock(&dev->lock);
	return ret;
}

static ssize_t simplebuf_write(struct file *filp, const char __user *ubuf,
			       size_t count, loff_t *ppos)
{
	struct simplebuf_device *dev = filp->private_data;
	ssize_t ret;

	mutex_lock(&dev->lock);
	if (*ppos >= BUF_SIZE) {                  /* buffer đầy */
		ret = -ENOSPC;
		goto out;
	}
	if (count > BUF_SIZE - *ppos)             /* partial write */
		count = BUF_SIZE - *ppos;
	if (copy_from_user(dev->buffer + *ppos, ubuf, count)) {
		ret = -EFAULT;
		goto out;
	}
	*ppos += count;
	if (*ppos > dev->data_size)
		dev->data_size = *ppos;
	ret = count;
out:
	mutex_unlock(&dev->lock);
	return ret;
}

static loff_t simplebuf_llseek(struct file *filp, loff_t off, int whence)
{
	struct simplebuf_device *dev = filp->private_data;
	loff_t newpos;

	mutex_lock(&dev->lock);
	switch (whence) {
	case SEEK_SET: newpos = off; break;
	case SEEK_CUR: newpos = filp->f_pos + off; break;
	case SEEK_END: newpos = dev->data_size + off; break;
	default:
		mutex_unlock(&dev->lock);
		return -EINVAL;
	}
	if (newpos < 0 || newpos > BUF_SIZE) {
		mutex_unlock(&dev->lock);
		return -EINVAL;
	}
	filp->f_pos = newpos;
	mutex_unlock(&dev->lock);
	return newpos;
}

/* b) cùng một bảng fops cho cả hai cdev */
static const struct file_operations simplebuf_fops = {
	.owner   = THIS_MODULE,
	.open    = simplebuf_open,
	.release = simplebuf_release,
	.read    = simplebuf_read,
	.write   = simplebuf_write,
	.llseek  = simplebuf_llseek,
};

static int __init simplebuf_init(void)
{
	int ret, i;

	ret = alloc_chrdev_region(&dev_base, 0, NUM_DEVS, DRV_NAME);
	if (ret)
		return ret;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
	simplebuf_class = class_create(DRV_NAME);
#else
	simplebuf_class = class_create(THIS_MODULE, DRV_NAME);
#endif
	if (IS_ERR(simplebuf_class)) {
		ret = PTR_ERR(simplebuf_class);
		goto err_region;
	}

	for (i = 0; i < NUM_DEVS; i++) {
		struct simplebuf_device *d = &sdevs[i];

		d->devt = MKDEV(MAJOR(dev_base), MINOR(dev_base) + i);
		d->data_size = 0;
		mutex_init(&d->lock);

		/* mỗi thiết bị một cdev riêng, count = 1 */
		cdev_init(&d->cdev, &simplebuf_fops);
		d->cdev.owner = THIS_MODULE;
		ret = cdev_add(&d->cdev, d->devt, 1);
		if (ret)
			goto err_devs;

		if (IS_ERR(device_create(simplebuf_class, NULL, d->devt,
					 NULL, "simplebuf%d", i))) {
			cdev_del(&d->cdev);
			ret = -ENODEV;
			goto err_devs;
		}
	}

	pr_info("simplebuf: loaded, major=%d, minor 0..%d\n",
		MAJOR(dev_base), NUM_DEVS - 1);
	return 0;

err_devs:
	while (--i >= 0) {
		device_destroy(simplebuf_class, sdevs[i].devt);
		cdev_del(&sdevs[i].cdev);
	}
	class_destroy(simplebuf_class);
err_region:
	unregister_chrdev_region(dev_base, NUM_DEVS);
	return ret;
}

static void __exit simplebuf_exit(void)
{
	int i;

	for (i = 0; i < NUM_DEVS; i++) {
		device_destroy(simplebuf_class, sdevs[i].devt);
		cdev_del(&sdevs[i].cdev);
	}
	class_destroy(simplebuf_class);
	unregister_chrdev_region(dev_base, NUM_DEVS);
	pr_info("simplebuf: unloaded\n");
}

module_init(simplebuf_init);
module_exit(simplebuf_exit);
MODULE_LICENSE("GPL");
