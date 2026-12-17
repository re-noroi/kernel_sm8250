// SPDX-License-Identifier: GPL-2.0
/*
 * Simple LMK uses vmpressure, not scheduler PSI. Let Android register
 * ordinary PSI monitors without generating a second stream of LMK events.
 * These records are placeholders, not measured stall times.
 */
#include <linux/module.h>
#include <linux/poll.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>

static int slmk_psi_show(struct seq_file *m, void *v)
{
	seq_puts(m, "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n");
	seq_puts(m, "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n");
	return 0;
}

static int psi_open(struct inode *inode, struct file *file)
{
	return single_open(file, slmk_psi_show, NULL);
}

static ssize_t psi_write(struct file *file, const char __user *buf,
			 size_t count, loff_t *ppos)
{
	return count;
}

static __poll_t psi_poll(struct file *file, poll_table *wait)
{
	/* No EPOLLPRI: Simple LMK handles pressure in the kernel. */
	return DEFAULT_POLLMASK;
}

static const struct file_operations psi_fops = {
	.open		= psi_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.write		= psi_write,
	.poll		= psi_poll,
	.release	= single_release,
};

static int __init psi_proc_init(void)
{
	struct proc_dir_entry *dir = proc_mkdir("pressure", NULL);

	if (!dir)
		return -ENOMEM;
	if (!proc_create("memory", 0, dir, &psi_fops) ||
	    !proc_create("io", 0, dir, &psi_fops) ||
	    !proc_create("cpu", 0, dir, &psi_fops)) {
		remove_proc_subtree("pressure", NULL);
		return -ENOMEM;
	}
	return 0;
}
module_init(psi_proc_init);
