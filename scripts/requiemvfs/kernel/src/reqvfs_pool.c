// SPDX-License-Identifier: GPL-2.0
/*
 * RequiemVFS Multi-Pool Detached Image Backing Manager
 *
 * Pins detached fsmount() EROFS/SquashFS/ext4/dir file descriptors (pool_id 1..63),
 * resolves relative paths inside them without exposing entries in /proc/mounts,
 * and automatically extracts loop device/disk/superblock handles for lazy stealth.
 *
 * All path_put() calls run in sleepable workqueue context (never inside RCU softirq).
 */
#include "reqvfs_internal.h"

struct rv_pool_table __rcu *rv_active_pools;

struct rv_pool_free_work {
	struct work_struct work;
	struct rv_pool *pool;
};

struct rv_pool_tbl_work {
	struct work_struct work;
	struct rv_pool_table *tbl;
};

static void rv_pool_free_work_fn(struct work_struct *w)
{
	struct rv_pool_free_work *fw = container_of(w, struct rv_pool_free_work, work);
	struct rv_pool *pool = fw->pool;

	if (pool->root_path.dentry || pool->root_path.mnt)
		rv_path_put(&pool->root_path);
	kfree(pool);
	kfree(fw);
}

static void rv_pool_rcu_cb(struct rcu_head *head)
{
	struct rv_pool *pool = container_of(head, struct rv_pool, rcu);
	struct rv_pool_free_work *fw = kmalloc(sizeof(*fw), GFP_ATOMIC);

	if (fw && rv_wq) {
		INIT_WORK(&fw->work, rv_pool_free_work_fn);
		fw->pool = pool;
		queue_work(rv_wq, &fw->work);
		return;
	}
	kfree(fw);
	/* Fallback if shutting down without wq: leak-safe best effort */
	kfree(pool);
}

static void rv_pool_release(struct kref *ref)
{
	struct rv_pool *pool = container_of(ref, struct rv_pool, ref);

	rv_stealth_untrack_pool(pool);
	call_rcu(&pool->rcu, rv_pool_rcu_cb);
}

void rv_pool_get(struct rv_pool *pool)
{
	if (pool)
		kref_get(&pool->ref);
}

void rv_pool_put(struct rv_pool *pool)
{
	if (pool)
		kref_put(&pool->ref, rv_pool_release);
}

static void rv_pool_extract_loop_handles(struct rv_pool *pool)
{
	struct super_block *sb;
	struct block_device *bdev;
	struct gendisk *disk;

	if (!pool || !pool->root_path.mnt || !pool->root_path.dentry)
		return;

	sb = pool->root_path.dentry->d_sb;
	if (!sb)
		return;

	pool->hidden_mnt = pool->root_path.mnt;
	pool->hidden_sb = sb;

	bdev = sb->s_bdev;
	if (bdev && MAJOR(bdev->bd_dev) == LOOP_MAJOR) {
		pool->is_loop = true;
		pool->hidden_bdev = bdev;
		disk = bdev->bd_disk;
		if (disk) {
			pool->hidden_disk = disk;
			pool->hidden_lo = disk->private_data;
			pool->hidden_dev = disk_to_dev(disk);
		}
		if (sb->s_magic == EROFS_SUPER_MAGIC_V1)
			rv_erofs_unregister_sysfs(sb);
	}
}

struct rv_pool *rv_pool_create_from_fd(u16 pool_id, u16 flags, int fd)
{
	struct file *f;
	struct inode *inode;
	struct vfsmount *mnt_ref;
	struct rv_pool *pool;

	if (pool_id == 0 || pool_id >= RV_MAX_POOLS || fd < 0)
		return ERR_PTR(-EINVAL);

	f = fget(fd);
	if (!f)
		return ERR_PTR(-EBADF);

	if (!f->f_path.dentry || !f->f_path.mnt) {
		fput(f);
		return ERR_PTR(-EINVAL);
	}

	inode = d_backing_inode(f->f_path.dentry);
	if (!inode || !S_ISDIR(inode->i_mode)) {
		fput(f);
		return ERR_PTR(-ENOTDIR);
	}

	mnt_ref = rv_mntget(f->f_path.mnt);
	if (!mnt_ref) {
		fput(f);
		return ERR_PTR(-ENOENT);
	}

	pool = kzalloc(sizeof(*pool), GFP_KERNEL);
	if (!pool) {
		struct path tmp = { .mnt = mnt_ref, .dentry = dget(f->f_path.dentry) };

		rv_path_put(&tmp);
		fput(f);
		return ERR_PTR(-ENOMEM);
	}

	kref_init(&pool->ref);
	pool->pool_id = pool_id;
	pool->flags = flags;
	pool->root_path.mnt = mnt_ref;
	pool->root_path.dentry = dget(f->f_path.dentry);
	INIT_LIST_HEAD(&pool->hidden_node);
	fput(f);

	rv_pool_extract_loop_handles(pool);
	return pool;
}

int rv_pool_lookup_rel(struct rv_pool *pool, const char *rel, struct path *out)
{
	struct dentry *cur;
	struct vfsmount *mnt_ref;
	const char *p = rel;

	if (!pool || !pool->root_path.dentry || !pool->root_path.mnt || !out)
		return -EINVAL;

	while (p && *p == '/')
		p++;

	if (!p || !*p) {
		mnt_ref = rv_mntget(pool->root_path.mnt);
		if (!mnt_ref)
			return -ENOENT;
		out->mnt = mnt_ref;
		out->dentry = dget(pool->root_path.dentry);
		return 0;
	}

	cur = dget(pool->root_path.dentry);
	while (*p) {
		const char *slash;
		size_t seg_len;
		struct dentry *next;

		while (*p == '/')
			p++;
		if (!*p)
			break;

		slash = strchr(p, '/');
		seg_len = slash ? (size_t)(slash - p) : strlen(p);
		if (seg_len == 0 || seg_len > NAME_MAX ||
		    (seg_len == 1 && p[0] == '.') ||
		    (seg_len == 2 && p[0] == '.' && p[1] == '.')) {
			dput(cur);
			return -EINVAL;
		}

		next = rv_lookup_one(p, cur, (int)seg_len);
		dput(cur);
		if (IS_ERR(next))
			return PTR_ERR(next);
		if (d_is_negative(next)) {
			dput(next);
			return -ENOENT;
		}
		cur = next;
		p += seg_len;
	}

	mnt_ref = rv_mntget(pool->root_path.mnt);
	if (!mnt_ref) {
		dput(cur);
		return -ENOENT;
	}
	out->mnt = mnt_ref;
	out->dentry = cur;
	return 0;
}

static void rv_pool_tbl_work_fn(struct work_struct *w)
{
	struct rv_pool_tbl_work *tw = container_of(w, struct rv_pool_tbl_work, work);
	struct rv_pool_table *tbl = tw->tbl;
	u32 i;

	for (i = 1; i < RV_MAX_POOLS; i++) {
		if (tbl->pools[i])
			rv_pool_put(tbl->pools[i]);
	}
	kfree(tbl);
	kfree(tw);
}

static void rv_pool_tbl_rcu_cb(struct rcu_head *head)
{
	struct rv_pool_table *tbl = container_of(head, struct rv_pool_table, rcu);
	struct rv_pool_tbl_work *tw = kmalloc(sizeof(*tw), GFP_ATOMIC);

	if (tw && rv_wq) {
		INIT_WORK(&tw->work, rv_pool_tbl_work_fn);
		tw->tbl = tbl;
		queue_work(rv_wq, &tw->work);
		return;
	}
	kfree(tw);
	kfree(tbl);
}

void rv_pool_table_free_rcu(struct rv_pool_table *tbl)
{
	if (tbl)
		call_rcu(&tbl->rcu, rv_pool_tbl_rcu_cb);
}

u32 rv_pool_active_count(void)
{
	struct rv_pool_table *tbl;
	u32 c = 0;

	rcu_read_lock();
	tbl = rcu_dereference(rv_active_pools);
	if (tbl)
		c = tbl->count;
	rcu_read_unlock();
	return c;
}
