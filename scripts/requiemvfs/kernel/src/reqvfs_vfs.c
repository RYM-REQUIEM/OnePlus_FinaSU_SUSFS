// SPDX-License-Identifier: GPL-2.0
/*
 * RequiemVFS Core VFS Redirection Engine (Tier 0A / Tier 0B)
 *
 * Hybrid architecture combining:
 *  - NoMount v24: lockless RCU bucketed child hash, direct page-cache read with fscrypt
 *    check, rebind_path (anti-(deleted)), UID range/deny rules, full ioctl/splice/mmap_prepare.
 *  - NakanoVFS: detached EROFS root_fd pools, unrestricted opaque dirs, per-CPU inflight
 *    tracking, RAM-fs positive dentry protection, clean superblock detach for rmmod,
 *    4-level automatic SELinux xattr inheritance, and stock timestamp/st_dev spoofing.
 *  - RequiemVFS TX: atomic epoch bump + per-tag delta reload/unload without transient holes.
 */
#include "reqvfs_internal.h"

#define RV_SIG_16     0x7276ULL /* "rv" */
#define RV_DCACHE_OPS (DCACHE_OP_HASH | DCACHE_OP_COMPARE | DCACHE_OP_DELETE | \
		       DCACHE_OP_PRUNE | DCACHE_OP_REAL)
#define RV_DOP_INIT   ((const struct dentry_operations *)1L)

static DEFINE_HASHTABLE(rv_nodes_ht, RV_NODE_HT_BITS);
static DEFINE_MUTEX(rv_sb_mutex);
static LIST_HEAD(rv_sb_list);

/* Sleep-safe asynchronous reclaim queues (never call path_put in softirq RCU!) */
static DEFINE_SPINLOCK(rv_reclaim_lock);
struct rv_reclaim_rule_item {
	struct list_head list;
	struct rv_rule_array *arr;
};
struct rv_reclaim_node_item {
	struct list_head list;
	struct rv_node *node;
};
static LIST_HEAD(rv_reclaim_rules);
static LIST_HEAD(rv_reclaim_nodes);
static void rv_reclaim_work_fn(struct work_struct *work);
static DECLARE_WORK(rv_reclaim_work, rv_reclaim_work_fn);

static atomic_t rv_pending_reclaims = ATOMIC_INIT(0);
static atomic64_t rv_ino_seq = ATOMIC64_INIT(0x20000000ULL);
static u32 rv_total_rules;
static u32 rv_total_opaque;

#define RV_MAX_TAG_SLOTS 128

struct rv_tag_slot {
	atomic_t tag;
	atomic64_t hits_lookup;
	atomic64_t hits_open;
};

static struct rv_tag_slot rv_tag_slots[RV_MAX_TAG_SLOTS];

static struct rv_tag_slot *rv_tag_slot_get(u16 tag)
{
	u32 start, i;

	if (!tag)
		return NULL;
	start = (u32)(tag * 2654435761U) & (RV_MAX_TAG_SLOTS - 1);
	for (i = 0; i < RV_MAX_TAG_SLOTS; i++) {
		struct rv_tag_slot *s = &rv_tag_slots[(start + i) & (RV_MAX_TAG_SLOTS - 1)];
		int cur = atomic_read(&s->tag);

		if (cur == (int)tag)
			return s;
		if (cur == 0 && atomic_cmpxchg(&s->tag, 0, (int)tag) == 0)
			return s;
	}
	return NULL;
}

static inline void rv_tag_hit_lookup(u16 tag)
{
	struct rv_tag_slot *s = rv_tag_slot_get(tag);

	if (s)
		atomic64_inc(&s->hits_lookup);
}

static inline void rv_tag_hit_open(u16 tag)
{
	struct rv_tag_slot *s = rv_tag_slot_get(tag);

	if (s)
		atomic64_inc(&s->hits_open);
}

static void rv_tag_stats_reset(void)
{
	u32 i;

	for (i = 0; i < RV_MAX_TAG_SLOTS; i++) {
		atomic_set(&rv_tag_slots[i].tag, 0);
		atomic64_set(&rv_tag_slots[i].hits_lookup, 0);
		atomic64_set(&rv_tag_slots[i].hits_open, 0);
	}
}

struct rv_dir_ops {
	const struct inode_operations *orig_iop;
	const struct file_operations *orig_fop;
	const struct dentry_operations *orig_dops;
	struct rv_node __rcu *node;
	bool sb_pseudo;

	struct inode_operations fake_iop;
	struct file_operations fake_fop;
	struct dentry_operations fake_dops;
	struct rcu_head rcu;
};

struct rv_sop {
	struct super_operations fake_sop; /* MUST stay at offset 0 */
	const struct super_operations *orig_sop;
	const struct xattr_handler **orig_xattr;
	const struct xattr_handler **fake_xattr;
	struct export_operations fake_export_op;
	const struct export_operations *orig_export_op;
	struct super_block *sb;
	struct rcu_head rcu;
	struct list_head list;
};

struct rv_xattr_proxy {
	struct xattr_handler fake;
	const struct xattr_handler *orig;
};

struct rv_inode_info {
	struct path r_path;
	struct inode *r_inode;
	struct rv_pool *pool;
	struct rv_node *node;
	char *stock_se_ctx;
	char *inline_link;
	u16 stock_se_len;
	u16 inline_link_len;
	u16 se_ctx_id;
	u16 pool_id;
	u16 mod_tag;
	u32 rule_flags;
	u32 override_mode;
	u32 override_uid;
	u32 override_gid;
	struct timespec64 stock_atime;
	struct timespec64 stock_mtime;
	struct timespec64 stock_ctime;
	bool has_stock_times;
	bool opaque;
	bool backing_child;
	bool direct_ok;
	bool mod_ref;
	u64 epoch;
	struct rcu_head rcu;
};

struct rv_rule_resolved {
	u32 flags;
	bool backing_child;
	unsigned long v_ino;
	unsigned long key;
	struct path r_path;
	struct rv_pool *pool;
	struct rv_node *node;
	char *stock_se_ctx;
	char *inline_link;
	u16 stock_se_len;
	u16 inline_link_len;
	u16 se_ctx_id;
	u16 pool_id;
	u16 mod_tag;
	u32 override_mode;
	u32 override_uid;
	u32 override_gid;
	struct timespec64 stock_atime;
	struct timespec64 stock_mtime;
	struct timespec64 stock_ctime;
	bool has_stock_times;
};

/* Forward declarations */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
static const struct file_operations rv_file_fops_mmap_prepare;
#endif
static const struct file_operations rv_file_fops;
static const struct inode_operations rv_file_iops;
static const struct file_operations rv_dir_fops;
static const struct inode_operations rv_dir_iops;
static const struct dentry_operations rv_dops;

static struct dentry *rv_hijacked_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags);
static int rv_hijacked_iterate_dir(struct file *file, struct dir_context *ctx);
static void rv_hijacked_put_super(struct super_block *sb);
static void rv_hijack_dentry_ops(struct inode *dir, struct dentry *dentry, bool injected);
static void rv_node_put(struct rv_node *node);

/* --- Inline helpers --- */
static inline struct rv_child *rv_entries(struct rv_child_array *arr)
{
	uintptr_t p = (uintptr_t)arr->starts + (size_t)arr->bucket_slots * sizeof(u32);

	return (struct rv_child *)((p + 7) & ~(uintptr_t)7);
}

static inline u16 rv_child_slots_for(int count)
{
	if (count <= 2)
		return 0;
	if (count <= 16)
		return 9;
	if (count <= 64)
		return 33;
	if (count <= 256)
		return 129;
	if (count <= 1024)
		return 257;
	return 513;
}

static inline u32 rv_child_bucket(const struct rv_child_array *arr, u32 hash)
{
	return (hash >> 5) & (arr->bucket_slots - 2);
}

static inline bool rv_inode_is_virtual(struct inode *inode)
{
	return inode && (inode->i_op == &rv_file_iops || inode->i_op == &rv_dir_iops);
}

static inline bool rv_is_ram_sb(const struct super_block *sb)
{
	return sb && (sb->s_magic == TMPFS_MAGIC || sb->s_magic == RAMFS_MAGIC);
}

static inline bool rv_is_protected_ram_dentry(const struct dentry *dentry)
{
	struct inode *inode;

	if (!dentry || !rv_is_ram_sb(dentry->d_sb))
		return false;
	inode = READ_ONCE(dentry->d_inode);
	return inode && !rv_inode_is_virtual(inode);
}

static inline bool rv_is_pseudo_fs(const struct super_block *sb)
{
	switch (sb->s_magic) {
	case PROC_SUPER_MAGIC:
	case SYSFS_MAGIC:
	case DEVPTS_SUPER_MAGIC:
	case DEBUGFS_MAGIC:
	case TRACEFS_MAGIC:
	case SECURITYFS_MAGIC:
	case CGROUP_SUPER_MAGIC:
#ifdef CGROUP2_SUPER_MAGIC
	case CGROUP2_SUPER_MAGIC:
#endif
	case SELINUX_MAGIC:
	case BPF_FS_MAGIC:
		return true;
	default:
		return false;
	}
}

static inline bool rv_is_kernfs(const struct super_block *sb)
{
	switch (sb->s_magic) {
	case SYSFS_MAGIC:
	case CGROUP_SUPER_MAGIC:
#ifdef CGROUP2_SUPER_MAGIC
	case CGROUP2_SUPER_MAGIC:
#endif
	case TRACEFS_MAGIC:
	case SECURITYFS_MAGIC:
	case BPF_FS_MAGIC:
	case DEBUGFS_MAGIC:
		return true;
	default:
		return false;
	}
}

static inline bool rv_is_direct_fs(const struct super_block *sb)
{
	unsigned long m = sb->s_magic;

	return m == EXT4_SUPER_MAGIC || m == F2FS_SUPER_MAGIC || m == SQUASHFS_MAGIC ||
	       m == EROFS_SUPER_MAGIC_V1 || m == TMPFS_MAGIC || m == RAMFS_MAGIC;
}

static inline struct rv_dir_ops *rv_get_iop(const struct inode_operations *iop)
{
	if (likely(iop) && iop->lookup == rv_hijacked_lookup)
		return container_of(iop, struct rv_dir_ops, fake_iop);
	return NULL;
}

static inline struct rv_dir_ops *rv_get_fop(const struct file_operations *fop)
{
	if (unlikely(!fop))
		return NULL;
	if (fop->iterate_shared == rv_hijacked_iterate_dir)
		return container_of(fop, struct rv_dir_ops, fake_fop);
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
	if (fop->iterate == rv_hijacked_iterate_dir)
		return container_of(fop, struct rv_dir_ops, fake_fop);
#endif
	return NULL;
}

static inline struct rv_sop *rv_get_sop(const struct super_operations *sop)
{
	if (likely(sop) && sop->put_super == rv_hijacked_put_super)
		return container_of(sop, struct rv_sop, fake_sop);
	return NULL;
}

static inline const struct dentry_operations *rv_get_orig_dops(struct rv_dir_ops *iop)
{
	const struct dentry_operations *dops;

	if (!iop)
		return NULL;
	dops = smp_load_acquire(&iop->orig_dops);
	return (dops == RV_DOP_INIT) ? NULL : dops;
}

static inline int rv_call_orig_revalidate(const struct dentry_operations *dops,
					  struct inode *parent_inode,
					  const struct qstr *name,
					  struct dentry *dentry,
					  unsigned int flags)
{
	if (!dops || !dops->d_revalidate)
		return 1;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
	return dops->d_revalidate(parent_inode, name, dentry, flags);
#else
	return dops->d_revalidate(dentry, flags);
#endif
}

static inline int rv_call_iterate(struct file *file, struct dir_context *ctx,
				  const struct file_operations *fop)
{
	if (fop->iterate_shared)
		return fop->iterate_shared(file, ctx);
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
	if (fop->iterate)
		return fop->iterate(file, ctx);
#endif
	return -ENOTDIR;
}

/* 32/64-bit compat virtual readdir offset encoding (with 16-bit hash fragment) */
static inline bool rv_is_virtual_pos(loff_t pos)
{
#ifdef CONFIG_COMPAT
	if (in_compat_syscall())
		return (pos & 0xFFFF0000ULL) == (RV_SIG_16 << 16);
#endif
	return (pos & 0xFFFF000000000000ULL) == (RV_SIG_16 << 48);
}

static inline loff_t rv_pack_pos(u32 id, u32 frag)
{
#ifdef CONFIG_COMPAT
	if (in_compat_syscall())
		return (RV_SIG_16 << 16) | (id & 0xFFFF);
#endif
	return ((loff_t)RV_SIG_16 << 48) | ((loff_t)(frag & 0xFFFF) << 32) | id;
}

static inline u32 rv_unpack_frag(loff_t pos)
{
#ifdef CONFIG_COMPAT
	if (in_compat_syscall())
		return 0;
#endif
	return (u32)((pos >> 32) & 0xFFFF);
}

static inline u32 rv_unpack_pos(loff_t pos)
{
#ifdef CONFIG_COMPAT
	if (in_compat_syscall())
		return (u32)(pos & 0xFFFF);
#endif
	return (u32)pos;
}

static __always_inline u32 rv_child_frag(u32 hash)
{
	return (hash >> 16) & 0xFFFF;
}

static inline unsigned char rv_mode_to_dtype(umode_t mode)
{
	switch (mode & S_IFMT) {
	case S_IFREG:  return DT_REG;
	case S_IFDIR:  return DT_DIR;
	case S_IFLNK:  return DT_LNK;
	case S_IFCHR:  return DT_CHR;
	case S_IFBLK:  return DT_BLK;
	case S_IFIFO:  return DT_FIFO;
	case S_IFSOCK: return DT_SOCK;
	default:       return DT_UNKNOWN;
	}
}

/* --- Sleep-safe reclaim workqueue --- */
static void rv_free_rule_array_now(struct rv_rule_array *arr)
{
	int i;

	if (!arr)
		return;
	for (i = 0; i < arr->count; i++) {
		if (arr->rules[i].r_path.dentry)
			rv_path_put(&arr->rules[i].r_path);
		if (arr->rules[i].pool)
			rv_pool_put(arr->rules[i].pool);
		kfree(arr->rules[i].r_path_str);
		kfree(arr->rules[i].stock_se_ctx);
	}
	kfree(arr);
}

static void rv_free_node_now(struct rv_node *node)
{
	if (!node)
		return;
	if (node->pinned_path.dentry)
		rv_path_put(&node->pinned_path);
	kfree(rcu_dereference_raw(node->children));
	rv_free_rule_array_now(rcu_dereference_raw(node->rules));
	if (node->parent)
		rv_node_put(node->parent);
	kfree(node);
}

static void rv_reclaim_work_fn(struct work_struct *work)
{
	LIST_HEAD(local_rules);
	LIST_HEAD(local_nodes);
	struct rv_reclaim_rule_item *ri, *rtmp;
	struct rv_reclaim_node_item *ni, *ntmp;
	unsigned long flags;

	(void)work;
	spin_lock_irqsave(&rv_reclaim_lock, flags);
	list_splice_init(&rv_reclaim_rules, &local_rules);
	list_splice_init(&rv_reclaim_nodes, &local_nodes);
	spin_unlock_irqrestore(&rv_reclaim_lock, flags);

	if (list_empty(&local_rules) && list_empty(&local_nodes))
		return;

	synchronize_rcu();

	list_for_each_entry_safe(ri, rtmp, &local_rules, list) {
		list_del(&ri->list);
		rv_free_rule_array_now(ri->arr);
		kfree(ri);
		atomic_dec(&rv_pending_reclaims);
	}
	list_for_each_entry_safe(ni, ntmp, &local_nodes, list) {
		list_del(&ni->list);
		rv_free_node_now(ni->node);
		kfree(ni);
		atomic_dec(&rv_pending_reclaims);
	}
}

static void rv_retire_rule_array(struct rv_rule_array *arr)
{
	struct rv_reclaim_rule_item *it;
	unsigned long flags;

	if (!arr)
		return;
	it = kmalloc(sizeof(*it), GFP_KERNEL);
	if (!it || !rv_wq) {
		kfree(it);
		synchronize_rcu();
		rv_free_rule_array_now(arr);
		return;
	}
	it->arr = arr;
	atomic_inc(&rv_pending_reclaims);
	spin_lock_irqsave(&rv_reclaim_lock, flags);
	list_add_tail(&it->list, &rv_reclaim_rules);
	spin_unlock_irqrestore(&rv_reclaim_lock, flags);
	queue_work(rv_wq, &rv_reclaim_work);
}

static void rv_node_put(struct rv_node *node)
{
	struct rv_reclaim_node_item *it;
	unsigned long flags;

	if (!node || !atomic_dec_and_test(&node->refs))
		return;

	it = kmalloc(sizeof(*it), GFP_ATOMIC);
	if (it && rv_wq) {
		it->node = node;
		atomic_inc(&rv_pending_reclaims);
		spin_lock_irqsave(&rv_reclaim_lock, flags);
		list_add_tail(&it->list, &rv_reclaim_nodes);
		spin_unlock_irqrestore(&rv_reclaim_lock, flags);
		queue_work(rv_wq, &rv_reclaim_work);
		return;
	}
	kfree(it);
	rv_free_node_now(node);
}

/* --- Node & rule lookup --- */
static __always_inline bool rv_child_matches(const struct rv_node *node,
					     const char *name, size_t len)
{
	const char *cn;

	if (unlikely(node->name_len != len))
		return false;
	cn = rv_node_name(node);
	return cn[0] == name[0] && cn[len - 1] == name[len - 1] && !memcmp(cn, name, len);
}

static struct rv_node *rv_find_child(struct rv_node *parent, const char *name, size_t len)
{
	struct rv_child_array *children;
	struct rv_child *ents;
	u32 hash, bucket, i;

	if (!parent)
		return NULL;
	children = rcu_dereference_check(parent->children, lockdep_is_held(&rv_mutex));
	if (!children || !children->count)
		return NULL;

	ents = rv_entries(children);
	if (!children->bucket_slots) {
		for (i = 0; i < (u32)children->count; i++) {
			if (rv_child_matches(ents[i].node, name, len))
				return ents[i].node;
		}
		return NULL;
	}

	hash = rv_name_hash(name, len);
	bucket = rv_child_bucket(children, hash);
	for (i = children->starts[bucket]; i < children->starts[bucket + 1]; i++) {
		if (ents[i].hash == hash && rv_child_matches(ents[i].node, name, len))
			return ents[i].node;
	}
	return NULL;
}

static struct rv_rule *rv_select_rule(struct rv_node *node, u32 uid)
{
	struct rv_rule_array *arr = rcu_dereference_check(node->rules, lockdep_is_held(&rv_mutex));
	struct rv_rule *fallback = NULL;
	struct rv_rule *r, *end;

	if (!arr || !arr->count)
		return NULL;
	if (!arr->uid_count)
		return &arr->rules[0];

	r = arr->rules;
	end = r + arr->count;
	if (arr->uid_count != arr->count)
		fallback = r++;

	while (r < end) {
		if (r->uid_start > uid)
			break;
		if (uid <= r->uid_end) {
			if (r->deny_start && uid >= r->deny_start && uid <= r->deny_end) {
				r++;
				continue;
			}
			return r;
		}
		r++;
	}
	return fallback;
}

static bool rv_resolve_rule_rcu(struct rv_node *node, uid_t fsuid,
				struct rv_rule_resolved *out)
{
	struct rv_rule *rule = rv_select_rule(node, (u32)fsuid);

	if (!rule)
		return false;

	out->flags = rule->flags;
	out->backing_child = false;
	out->v_ino = node->v_ino;
	out->key = (unsigned long)node;
	out->r_path = rule->r_path;
	out->pool = rule->pool;
	out->pool_id = rule->pool_id;
	out->se_ctx_id = rule->se_ctx_id;
	out->mod_tag = rule->mod_tag;
	out->override_mode = rule->override_mode;
	out->override_uid = rule->override_uid;
	out->override_gid = rule->override_gid;
	out->stock_atime = rule->stock_atime;
	out->stock_mtime = rule->stock_mtime;
	out->stock_ctime = rule->stock_ctime;
	out->has_stock_times = rule->has_stock_times;
	out->stock_se_ctx = NULL;
	out->stock_se_len = 0;
	out->inline_link = NULL;
	out->inline_link_len = 0;

	if (rule->stock_se_ctx && rule->stock_se_len) {
		out->stock_se_ctx = kmemdup(rule->stock_se_ctx, rule->stock_se_len, GFP_ATOMIC);
		if (out->stock_se_ctx)
			out->stock_se_len = rule->stock_se_len;
	}
	if ((rule->flags & RV_F_INLINE_SYMLINK) && rule->r_path_str) {
		size_t llen = strlen(rule->r_path_str);

		if (llen > 0 && llen < PATH_MAX) {
			out->inline_link = kmemdup_nul(rule->r_path_str, llen, GFP_ATOMIC);
			if (out->inline_link)
				out->inline_link_len = (u16)llen;
		}
	}

	out->node = (rule->flags & RV_F_WHITEOUT) ? NULL : node;
	if (out->node)
		atomic_inc(&out->node->refs);
	if (out->pool)
		rv_pool_get(out->pool);
	if (out->r_path.dentry) {
		out->r_path.mnt = rv_mntget(out->r_path.mnt);
		dget(out->r_path.dentry);
	}
	return true;
}

/* --- Virtual inode lifecycle & direct page-cache read --- */
static bool rv_can_read_direct(struct inode *inode, struct file *file,
			       struct rv_inode_info *info, struct inode *r_inode)
{
	if (!info->direct_ok || !S_ISREG(inode->i_mode))
		return false;
	if ((file->f_flags & (O_ACCMODE | O_DIRECT | O_TRUNC)) != O_RDONLY)
		return false;
	if (IS_ENCRYPTED(r_inode) && !rv_fscrypt_has_key(r_inode))
		return false;
	return true;
}

static umode_t rv_effective_mode(umode_t base_mode, u32 override_mode)
{
	umode_t m = override_mode ? ((base_mode & S_IFMT) | (override_mode & 07777)) : base_mode;

	return rv_visible_mode(m);
}

static void rv_init_virtual_inode(struct inode *inode, struct rv_inode_info *info,
				  unsigned long v_ino)
{
	struct inode *r_inode = info->r_path.dentry ? d_backing_inode(info->r_path.dentry) : NULL;

	if (r_inode) {
		inode->i_mode = rv_effective_mode(r_inode->i_mode, info->override_mode);
		inode->i_size = i_size_read(r_inode);
		inode->i_blocks = r_inode->i_blocks;
		inode->i_uid = (info->override_uid != RV_OWNER_INHERIT) ?
			make_kuid(&init_user_ns, info->override_uid) : r_inode->i_uid;
		inode->i_gid = (info->override_gid != RV_OWNER_INHERIT) ?
			make_kgid(&init_user_ns, info->override_gid) : r_inode->i_gid;
		inode->i_rdev = r_inode->i_rdev;
		if (S_ISLNK(r_inode->i_mode))
			inode->i_link = r_inode->i_link;
		set_nlink(inode, S_ISDIR(r_inode->i_mode) ? 2 : 1);

		if (info->has_stock_times) {
			rv_write_inode_times(inode, &info->stock_atime,
					     &info->stock_mtime, &info->stock_ctime);
		} else {
			struct timespec64 at, mt, ct;

			rv_read_inode_times(r_inode, &at, &mt, &ct);
			rv_write_inode_times(inode, &at, &mt, &ct);
		}

		inode->i_mapping = r_inode->i_mapping;
		inode->i_generation = r_inode->i_generation;
		inode->i_op = S_ISDIR(r_inode->i_mode) ? &rv_dir_iops : &rv_file_iops;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
		inode->i_fop = S_ISDIR(r_inode->i_mode) ? &rv_dir_fops :
			((r_inode->i_fop && r_inode->i_fop->mmap_prepare) ?
			 &rv_file_fops_mmap_prepare : &rv_file_fops);
#else
		inode->i_fop = S_ISDIR(r_inode->i_mode) ? &rv_dir_fops : &rv_file_fops;
#endif
		inode->i_flags |= (r_inode->i_flags & (S_IMMUTABLE | S_SYNC | S_DIRSYNC | S_APPEND | S_VERITY));
		info->direct_ok = rv_is_direct_fs(r_inode->i_sb);
	} else if (info->inline_link) {
		info->direct_ok = false;
		inode->i_mode = S_IFLNK | 0777;
		inode->i_size = info->inline_link_len;
		inode->i_blocks = 0;
		inode->i_uid = (info->override_uid != RV_OWNER_INHERIT) ?
			make_kuid(&init_user_ns, info->override_uid) : GLOBAL_ROOT_UID;
		inode->i_gid = (info->override_gid != RV_OWNER_INHERIT) ?
			make_kgid(&init_user_ns, info->override_gid) : GLOBAL_ROOT_GID;
		set_nlink(inode, 1);
		if (info->has_stock_times)
			rv_write_inode_times(inode, &info->stock_atime,
					     &info->stock_mtime, &info->stock_ctime);
		inode->i_link = info->inline_link;
		inode->i_op = &rv_file_iops;
		inode->i_fop = NULL;
	} else {
		info->direct_ok = false;
		inode->i_mode = S_IFDIR | (info->override_mode ? (info->override_mode & 0777) : 0755);
		inode->i_size = 4096;
		inode->i_blocks = 8;
		inode->i_uid = GLOBAL_ROOT_UID;
		inode->i_gid = GLOBAL_ROOT_GID;
		set_nlink(inode, 2);
		inode->i_op = &rv_dir_iops;
		inode->i_fop = &rv_dir_fops;
		inode->i_flags |= S_PRIVATE;
	}

	info->r_inode = r_inode;
	inode->i_ino = v_ino;
	inode->i_private = info;
	inode->i_flags |= S_NOATIME | S_NOCMTIME;
	if (!S_ISLNK(inode->i_mode))
		inode->i_opflags |= IOP_NOFOLLOW;
}

struct rv_info_free_work {
	struct work_struct work;
	struct rv_inode_info *info;
};

static void rv_info_free_work_fn(struct work_struct *w)
{
	struct rv_info_free_work *fw = container_of(w, struct rv_info_free_work, work);
	struct rv_inode_info *info = fw->info;

	if (info->r_path.dentry)
		rv_path_put(&info->r_path);
	if (info->pool)
		rv_pool_put(info->pool);
	rv_node_put(info->node);
	kfree(info->stock_se_ctx);
	kfree(info->inline_link);
	kfree(info);
	kfree(fw);
}

static void rv_info_rcu_cb(struct rcu_head *head)
{
	struct rv_inode_info *info = container_of(head, struct rv_inode_info, rcu);
	struct rv_info_free_work *fw = kmalloc(sizeof(*fw), GFP_ATOMIC);

	if (fw && rv_wq) {
		INIT_WORK(&fw->work, rv_info_free_work_fn);
		fw->info = info;
		queue_work(rv_wq, &fw->work);
		return;
	}
	kfree(fw);
	kfree(info->stock_se_ctx);
	kfree(info->inline_link);
	kfree(info);
}

static bool rv_destroy_virtual_inode(struct inode *inode)
{
	struct rv_inode_info *info = xchg((struct rv_inode_info **)&inode->i_private, NULL);
	bool mod_ref = false;

	if (!info)
		return false;
	mod_ref = info->mod_ref;
	call_rcu(&info->rcu, rv_info_rcu_cb);
	return mod_ref;
}

static void rv_destroy_hijacked_inode(struct inode *inode)
{
	struct rv_dir_ops *ops = rv_get_iop(smp_load_acquire(&inode->i_op));
	struct rv_node *node;

	if (!ops)
		ops = rv_get_fop(smp_load_acquire(&inode->i_fop));
	if (!ops)
		return;

	node = xchg((struct rv_node **)&ops->node, NULL);
	if (!node)
		return;

	if (inode->i_op == &ops->fake_iop)
		smp_store_release(&inode->i_op, ops->orig_iop);
	if (inode->i_fop == &ops->fake_fop)
		smp_store_release(&inode->i_fop, ops->orig_fop);
	rv_node_put(node);
	kfree_rcu(ops, rcu);
}

/* --- Host file rebinding (fixes stale "(deleted)" on atomic rename) --- */
static int rv_rebind_path(struct rv_rule_resolved *ri)
{
	struct dentry *dentry = ri->r_path.dentry;
	struct inode *old_inode = READ_ONCE(dentry->d_inode), *new_inode;
	struct dentry *parent, *new_d;
	umode_t mode;
	const char *name;
	unsigned int seq;
	u16 len;

	if (ri->pool_id != 0)
		return 0; /* Detached RO pool entries do not get unlinked */
	if (old_inode && old_inode->i_nlink)
		return 0;

	if (old_inode)
		mode = old_inode->i_mode & S_IFMT;
	else if (ri->flags & RV_F_WHITEOUT)
		return -ENOENT;
	else if (ri->flags & RV_F_IS_DIR)
		mode = S_IFDIR;
	else
		mode = S_IFREG;

	for (;;) {
		seq = raw_seqcount_begin(&dentry->d_seq);
		parent = dget_parent(dentry);
		name = dentry->d_name.name;
		len = dentry->d_name.len;
		if (!read_seqcount_retry(&dentry->d_seq, seq))
			break;
		dput(parent);
	}

	if (!d_backing_inode(parent)) {
		dput(parent);
		return -ENOENT;
	}

	new_d = rv_lookup_one(name, parent, len);
	dput(parent);
	if (IS_ERR(new_d))
		return PTR_ERR(new_d);

	new_inode = d_backing_inode(new_d);
	if (!d_is_positive(new_d) || new_d->d_sb != dentry->d_sb || !new_inode ||
	    rv_inode_is_virtual(new_inode) || d_mountpoint(new_d) ||
	    ((new_inode->i_mode ^ mode) & S_IFMT)) {
		dput(new_d);
		return -ENOENT;
	}

	dput(ri->r_path.dentry);
	ri->r_path.dentry = new_d;
	return 0;
}

static int rv_cached_inode_set(struct inode *inode, void *data)
{
	(void)inode;
	(void)data;
	return 0;
}

static int rv_cached_inode_test(struct inode *inode, void *data)
{
	struct rv_rule_resolved *ri = data;
	struct rv_inode_info *info = READ_ONCE(inode->i_private);

	if (!rv_inode_is_virtual(inode) || !info)
		return 0;
	if (info->epoch != (u64)atomic64_read(&rv_epoch))
		return 0;
	if (info->node != ri->node || !path_equal(&info->r_path, &ri->r_path))
		return 0;
	if (ri->node && info->opaque != !!(ri->flags & RV_F_OPAQUE))
		return 0;
	return 1;
}

static struct dentry *rv_materialize(struct inode *dir, struct dentry *dentry,
				     struct rv_rule_resolved *ri, unsigned int flags)
{
	struct rv_inode_info *info = NULL;
	struct inode *inode;
	struct dentry *res = ERR_PTR(ri->backing_child ? -ENOMEM : -ENODATA);

	if (ri->flags & RV_F_WHITEOUT)
		goto negative_dentry;
	if (flags & LOOKUP_RENAME_TARGET) {
		res = ERR_PTR(-EROFS);
		goto out_put;
	}
	if (ri->r_path.dentry && !ri->backing_child) {
		if (rv_rebind_path(ri))
			goto negative_dentry;
	}

	inode = iget5_locked(dir->i_sb, ri->key, rv_cached_inode_test, rv_cached_inode_set, ri);
	if (!inode)
		goto out_put;

	if (rv_inode_is_new(inode)) {
		bool mod_ref = false;

#ifdef MODULE
		if (!try_module_get(THIS_MODULE)) {
			iget_failed(inode);
			res = ERR_PTR(-ENODEV);
			goto out_put;
		}
		mod_ref = true;
#endif
		info = kzalloc(sizeof(*info), GFP_KERNEL);
		if (!info) {
			if (mod_ref)
				module_put(THIS_MODULE);
			iget_failed(inode);
			goto out_put;
		}
		info->r_path = ri->r_path;
		info->pool = ri->pool;
		info->node = ri->node;
		info->stock_se_ctx = ri->stock_se_ctx;
		info->stock_se_len = ri->stock_se_len;
		info->inline_link = ri->inline_link;
		info->inline_link_len = ri->inline_link_len;
		info->se_ctx_id = ri->se_ctx_id;
		info->pool_id = ri->pool_id;
		info->mod_tag = ri->mod_tag;
		info->rule_flags = ri->flags;
		info->override_mode = ri->override_mode;
		info->override_uid = ri->override_uid;
		info->override_gid = ri->override_gid;
		info->stock_atime = ri->stock_atime;
		info->stock_mtime = ri->stock_mtime;
		info->stock_ctime = ri->stock_ctime;
		info->has_stock_times = ri->has_stock_times;
		info->opaque = !!(ri->flags & RV_F_OPAQUE);
		info->backing_child = ri->backing_child;
		info->mod_ref = mod_ref;
		info->epoch = (u64)atomic64_read(&rv_epoch);

		rv_init_virtual_inode(inode, info, ri->v_ino);
		unlock_new_inode(inode);
	}

	atomic64_inc(&rv_hits_lookup);
	rv_tag_hit_lookup(ri->mod_tag);
	res = d_splice_alias(inode, dentry);
	if (!IS_ERR(res))
		rv_hijack_dentry_ops(dir, res ? res : dentry, true);
	if (info)
		return res; /* Ownership of refs transferred into info */
	goto out_put;

negative_dentry:
	rv_hijack_dentry_ops(dir, dentry, true);
	d_drop(dentry);
	res = NULL;

out_put:
	kfree(ri->stock_se_ctx);
	kfree(ri->inline_link);
	if (ri->node)
		rv_node_put(ri->node);
	if (ri->pool)
		rv_pool_put(ri->pool);
	if (ri->r_path.dentry)
		rv_path_put(&ri->r_path);
	return res;
}

/* --- In-kernel Copy-Up (transparent write over RO/EROFS pool -> host copyup_dir) --- */
static u64 rv_fnv1a64(const char *s, size_t len)
{
	u64 h = 14695981039346656037ULL;
	size_t i;

	for (i = 0; i < len; i++) {
		h ^= (u8)s[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static int rv_build_copyup_path(const char *base_dir, const char *vpath,
				char *out, size_t out_sz)
{
	const char *slash, *bname;
	char safe[65];
	size_t i, j = 0, blen;
	u64 h;

	if (!base_dir || !base_dir[0] || !vpath || !vpath[0])
		return -EINVAL;
	h = rv_fnv1a64(vpath, strlen(vpath));
	slash = strrchr(vpath, '/');
	bname = (slash && slash[1]) ? (slash + 1) : "file";
	blen = strlen(bname);
	for (i = 0; i < blen && j < sizeof(safe) - 1; i++) {
		char c = bname[i];

		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')
			safe[j++] = c;
		else
			safe[j++] = '_';
	}
	safe[j] = '\0';
	if (snprintf(out, out_sz, "%s/%016llx_%s", base_dir,
		     (unsigned long long)h, safe) >= (int)out_sz)
		return -ENAMETOOLONG;
	return 0;
}

static int rv_perform_copy_up(struct inode *inode, struct rv_inode_info *info, bool trunc)
{
	char *dst_path = NULL;
	void *kbuf = NULL;
	const struct cred *old_cred = NULL;
	struct file *dst_f = NULL, *src_f = NULL;
	struct path new_path = { NULL, NULL };
	struct path old_path = { NULL, NULL };
	struct rv_pool *old_pool = NULL;
	struct rv_rule_array *old_ra = NULL, *na = NULL;
	umode_t mode;
	int err = 0;

	mutex_lock(&rv_mutex);
	if ((info->rule_flags & RV_F_WRITABLE) && info->pool_id == 0) {
		mutex_unlock(&rv_mutex);
		return 0;
	}
	if (!rv_copyup_dir || !rv_copyup_cred || !rv_copyup_ready_locked() ||
	    !info->node || !info->r_path.dentry || !info->r_inode ||
	    !S_ISREG(info->r_inode->i_mode)) {
		mutex_unlock(&rv_mutex);
		return -EROFS;
	}

	dst_path = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!dst_path) {
		mutex_unlock(&rv_mutex);
		return -ENOMEM;
	}
	err = rv_build_copyup_path(rv_copyup_dir, info->node->path, dst_path, PATH_MAX);
	if (err)
		goto out_unlock;

	mode = info->override_mode ? (info->override_mode & 0777) : (info->r_inode->i_mode & 0777);
	mode |= 0600;

	old_cred = override_creds(rv_copyup_cred);
	dst_f = rv_filp_open(dst_path, O_CREAT | O_RDWR | (trunc ? O_TRUNC : 0), mode);
	if (IS_ERR(dst_f)) {
		err = PTR_ERR(dst_f);
		dst_f = NULL;
		goto out_revert;
	}

	if (!trunc && i_size_read(file_inode(dst_f)) == 0 && i_size_read(info->r_inode) > 0) {
		loff_t rpos = 0, wpos = 0;

		kbuf = kmalloc(16384, GFP_KERNEL);
		if (!kbuf) {
			err = -ENOMEM;
			goto out_close;
		}
		src_f = rv_dentry_open(&info->r_path, O_RDONLY, rv_copyup_cred);
		if (IS_ERR(src_f)) {
			err = PTR_ERR(src_f);
			src_f = NULL;
			goto out_close;
		}
		for (;;) {
			ssize_t nr = rv_kernel_read(src_f, kbuf, 16384, &rpos);
			ssize_t nw;

			if (nr < 0) {
				err = (int)nr;
				break;
			}
			if (nr == 0)
				break;
			nw = rv_kernel_write(dst_f, kbuf, (size_t)nr, &wpos);
			if (nw != nr) {
				err = nw < 0 ? (int)nw : -EIO;
				break;
			}
		}
		fput(src_f);
		src_f = NULL;
		if (err)
			goto out_close;
	}

	rv_filp_close(dst_f, NULL);
	dst_f = NULL;

	err = rv_kern_path(dst_path, LOOKUP_FOLLOW, &new_path);
	if (err)
		goto out_revert;
	revert_creds(old_cred);
	old_cred = NULL;

	/* Swap virtual inode backing to writable host copy-up file */
	old_path = info->r_path;
	old_pool = info->pool;
	info->r_path = new_path;
	info->r_inode = d_backing_inode(new_path.dentry);
	info->pool = NULL;
	info->pool_id = 0;
	info->rule_flags |= RV_F_WRITABLE;
	info->direct_ok = rv_is_direct_fs(info->r_inode->i_sb);
	inode->i_mapping = info->r_inode->i_mapping;
	i_size_write(inode, i_size_read(info->r_inode));

	/* Update owning node's rule array so future lookups hit the copy-up file */
	old_ra = rcu_dereference_protected(info->node->rules, lockdep_is_held(&rv_mutex));
	if (old_ra && old_ra->count > 0) {
		na = kzalloc(sizeof(*na) + (size_t)old_ra->count * sizeof(struct rv_rule), GFP_KERNEL);
		if (na) {
			int i;

			na->count = old_ra->count;
			na->uid_count = old_ra->uid_count;
			for (i = 0; i < old_ra->count; i++) {
				struct rv_rule c = old_ra->rules[i];

				if (c.mod_tag == info->mod_tag && (c.flags & RV_F_COPY_UP)) {
					c.r_path.mnt = rv_mntget(new_path.mnt);
					c.r_path.dentry = dget(new_path.dentry);
					c.pool = NULL;
					c.pool_id = 0;
					c.flags |= RV_F_WRITABLE;
					c.r_path_str = kstrdup(dst_path, GFP_KERNEL);
				} else {
					if (c.r_path.dentry) {
						c.r_path.mnt = rv_mntget(c.r_path.mnt);
						dget(c.r_path.dentry);
					}
					if (c.pool)
						rv_pool_get(c.pool);
					c.r_path_str = c.r_path_str ? kstrdup(c.r_path_str, GFP_KERNEL) : NULL;
				}
				c.stock_se_ctx = (c.stock_se_ctx && c.stock_se_len) ?
					kmemdup(c.stock_se_ctx, c.stock_se_len, GFP_KERNEL) : NULL;
				na->rules[i] = c;
			}
			rcu_assign_pointer(info->node->rules, na);
			rv_retire_rule_array(old_ra);
		}
	}

	mutex_unlock(&rv_mutex);
	kfree(kbuf);
	kfree(dst_path);
	if (old_path.dentry || old_pool) {
		synchronize_rcu();
		if (old_path.dentry)
			rv_path_put(&old_path);
		if (old_pool)
			rv_pool_put(old_pool);
	}
	return 0;

out_close:
	if (dst_f)
		rv_filp_close(dst_f, NULL);
out_revert:
	if (old_cred)
		revert_creds(old_cred);
out_unlock:
	mutex_unlock(&rv_mutex);
	kfree(kbuf);
	kfree(dst_path);
	return err;
}

/* --- File operations --- */
static int rv_file_open(struct inode *inode, struct file *file)
{
	struct rv_inode_info *info = READ_ONCE(inode->i_private);
	struct inode *r_inode;
	struct file *rf;

	if (unlikely(!info))
		return -ENODEV;
	if (unlikely(!info->r_path.dentry)) {
		file->private_data = NULL;
		return 0;
	}
	if ((file->f_flags & (O_WRONLY | O_RDWR | O_TRUNC | O_APPEND)) &&
	    (!(info->rule_flags & RV_F_WRITABLE) || info->pool_id != 0)) {
		if (info->rule_flags & RV_F_COPY_UP) {
			int cerr = rv_perform_copy_up(inode, info, !!(file->f_flags & O_TRUNC));

			if (cerr)
				return cerr;
		} else {
			return -EROFS;
		}
	}

	atomic64_inc(&rv_hits_open);
	rv_tag_hit_open(info->mod_tag);
	r_inode = info->r_inode;
	if (r_inode && r_inode->i_nlink && rv_can_read_direct(inode, file, info, r_inode)) {
		loff_t sz = i_size_read(r_inode);

		if (unlikely(i_size_read(inode) != sz))
			i_size_write(inode, sz);
		file->private_data = NULL;
		return 0;
	}

	rf = rv_dentry_open(&info->r_path, (file->f_flags & ~(O_CREAT | O_EXCL | O_NOCTTY)),
			    file->f_cred);
	if (IS_ERR(rf))
		return PTR_ERR(rf);
	if (!S_ISDIR(inode->i_mode))
		i_size_write(inode, i_size_read(file_inode(rf)));
	file->private_data = rf;
	return 0;
}

static int rv_file_release(struct inode *inode, struct file *file)
{
	(void)inode;
	if (file->private_data) {
		fput((struct file *)file->private_data);
		file->private_data = NULL;
	}
	return 0;
}

static loff_t rv_file_llseek(struct file *file, loff_t offset, int whence)
{
	struct file *rf = file->private_data;

	if (rf) {
		loff_t ret = vfs_llseek(rf, offset, whence);

		if (ret >= 0)
			file->f_pos = rf->f_pos;
		return ret;
	}
	return generic_file_llseek(file, offset, whence);
}

static ssize_t rv_file_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct file *file = iocb->ki_filp;
	struct file *rf = file->private_data;
	ssize_t ret;

	if (!rf) {
		if (unlikely(iocb->ki_flags & IOCB_DIRECT))
			return -EINVAL;
		return generic_file_read_iter(iocb, to);
	}
	if (!rf->f_op || !rf->f_op->read_iter)
		return -EINVAL;
	if (unlikely(!is_sync_kiocb(iocb) && (iocb->ki_flags & IOCB_DIRECT)))
		return -EOPNOTSUPP;

	iocb->ki_filp = rf;
	ret = rf->f_op->read_iter(iocb, to);
	iocb->ki_filp = file;
	return ret;
}

static ssize_t rv_file_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct file *file = iocb->ki_filp;
	struct file *rf = file->private_data;
	struct rv_inode_info *info = READ_ONCE(file_inode(file)->i_private);
	ssize_t ret;

	if (!info || !(info->rule_flags & RV_F_WRITABLE) || info->pool_id != 0)
		return -EROFS;
	if (!rf || !rf->f_op || !rf->f_op->write_iter)
		return -EINVAL;
	if (unlikely(!is_sync_kiocb(iocb) && (iocb->ki_flags & IOCB_DIRECT)))
		return -EOPNOTSUPP;

	iocb->ki_filp = rf;
	ret = rf->f_op->write_iter(iocb, from);
	iocb->ki_filp = file;
	if (ret > 0)
		i_size_write(file_inode(file), i_size_read(file_inode(rf)));
	return ret;
}

static int rv_file_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct rv_inode_info *info = READ_ONCE(file_inode(file)->i_private);
	bool writable = info && (info->rule_flags & RV_F_WRITABLE) && info->pool_id == 0;

	return rv_generic_mmap(file, vma, writable);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
static int rv_file_mmap_prepare(struct vm_area_desc *desc)
{
	struct rv_inode_info *info = READ_ONCE(file_inode(desc->file)->i_private);
	bool writable = info && (info->rule_flags & RV_F_WRITABLE) && info->pool_id == 0;

	if (!writable && (desc->vm_flags & VM_SHARED) && (desc->vm_flags & VM_MAYWRITE))
		return -EROFS;
	return generic_file_mmap_prepare(desc);
}
#endif

static long rv_file_fallocate(struct file *file, int mode, loff_t offset, loff_t len)
{
	struct file *rf = file->private_data;
	struct rv_inode_info *info = READ_ONCE(file_inode(file)->i_private);
	long ret;

	if (!info || !(info->rule_flags & RV_F_WRITABLE) || info->pool_id != 0)
		return -EROFS;
	if (!rf || !rf->f_op || !rf->f_op->fallocate)
		return -EOPNOTSUPP;
	ret = rf->f_op->fallocate(rf, mode, offset, len);
	if (ret == 0)
		i_size_write(file_inode(file), i_size_read(file_inode(rf)));
	return ret;
}

static ssize_t rv_file_splice_read(struct file *in, loff_t *ppos,
				   struct pipe_inode_info *pipe,
				   size_t len, unsigned int flags)
{
	struct file *rf = in->private_data;

	if (!rf) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 5, 0)
		return filemap_splice_read(in, ppos, pipe, len, flags);
#else
		return generic_file_splice_read(in, ppos, pipe, len, flags);
#endif
	}
	if (!rf->f_op || !rf->f_op->splice_read)
		return -EINVAL;
	return rf->f_op->splice_read(rf, ppos, pipe, len, flags);
}

static ssize_t rv_file_splice_write(struct pipe_inode_info *pipe, struct file *out,
				    loff_t *ppos, size_t len, unsigned int flags)
{
	struct file *rf = out->private_data;
	struct rv_inode_info *info = READ_ONCE(file_inode(out)->i_private);

	if (!info || !(info->rule_flags & RV_F_WRITABLE) || info->pool_id != 0)
		return -EROFS;
	if (!rf || !rf->f_op || !rf->f_op->splice_write)
		return -EINVAL;
	return rf->f_op->splice_write(pipe, rf, ppos, len, flags);
}

static int rv_file_fsync(struct file *file, loff_t start, loff_t end, int datasync)
{
	struct file *rf = file->private_data;

	if (!rf)
		return file_write_and_wait_range(file, start, end);
	if (!rf->f_op || !rf->f_op->fsync)
		return -EINVAL;
	return rf->f_op->fsync(rf, start, end, datasync);
}

static long rv_file_ioctl_common(struct file *filp, unsigned int cmd,
				 unsigned long arg, bool compat)
{
	struct file *rf = filp->private_data;

	if (rf && rf->f_op) {
#ifdef CONFIG_COMPAT
		if (compat)
			return rf->f_op->compat_ioctl ? rf->f_op->compat_ioctl(rf, cmd, arg) : -ENOTTY;
#endif
		return rf->f_op->unlocked_ioctl ? rf->f_op->unlocked_ioctl(rf, cmd, arg) : -ENOTTY;
	}

	switch (cmd) {
	case FIONREAD: {
		loff_t avail = i_size_read(file_inode(filp)) - filp->f_pos;
		int bytes = (avail < 0) ? 0 : (avail > INT_MAX ? INT_MAX : (int)avail);

		return put_user(bytes, (int __user *)arg);
	}
	case FIGETBSZ:
		return put_user(file_inode(filp)->i_sb->s_blocksize, (int __user *)arg);
	default:
		return -ENOTTY;
	}
}

static long rv_file_unlocked_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
	return rv_file_ioctl_common(f, cmd, arg, false);
}

#ifdef CONFIG_COMPAT
static long rv_file_compat_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
	return rv_file_ioctl_common(f, cmd, arg, true);
}
#endif

/* --- Inode operations --- */
static ssize_t rv_listxattr(struct dentry *dentry, char *buffer, size_t size)
{
	struct rv_inode_info *info = READ_ONCE(d_backing_inode(dentry)->i_private);
	struct inode *r_inode;

	if (unlikely(!info))
		return -EIO;
	r_inode = info->r_inode;
	if (!r_inode || !r_inode->i_op || !r_inode->i_op->listxattr)
		return 0;
	return r_inode->i_op->listxattr(info->r_path.dentry, buffer, size);
}

static int rv_getattr(RV_IDMAP_ARG const struct path *path, struct kstat *stat,
		      u32 request_mask, unsigned int query_flags)
{
	struct dentry *dentry = path->dentry;
	struct inode *v_inode = d_backing_inode(dentry);
	struct rv_inode_info *info = READ_ONCE(v_inode->i_private);
	struct inode *r_inode;
	int res = 0;

	if (unlikely(!info))
		return -EIO;
	r_inode = info->r_inode;
	if (!r_inode || !r_inode->i_nlink || !r_inode->i_op || !r_inode->i_op->getattr) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
		generic_fillattr(RV_IDMAP_CALL request_mask, v_inode, stat);
#else
		generic_fillattr(RV_IDMAP_CALL v_inode, stat);
#endif
	} else {
		res = r_inode->i_op->getattr(RV_IDMAP_PATH(info->r_path) &info->r_path,
					     stat, request_mask, query_flags);
		if (likely(res == 0)) {
			stat->ino = v_inode->i_ino;
			stat->dev = v_inode->i_sb->s_dev;
			stat->mode = rv_effective_mode(stat->mode, info->override_mode);
			if (info->override_uid != RV_OWNER_INHERIT)
				stat->uid = make_kuid(&init_user_ns, info->override_uid);
			if (info->override_gid != RV_OWNER_INHERIT)
				stat->gid = make_kgid(&init_user_ns, info->override_gid);
			if (info->has_stock_times) {
				stat->atime = info->stock_atime;
				stat->mtime = info->stock_mtime;
				stat->ctime = info->stock_ctime;
			}
		}
	}
	return res;
}

static int rv_setattr(RV_IDMAP_ARG struct dentry *dentry, struct iattr *attr)
{
	struct inode *v_inode = d_inode(dentry);
	struct rv_inode_info *info = READ_ONCE(v_inode->i_private);
	struct inode *r_inode;
	int err;

	if (unlikely(!info))
		return -EIO;
	if (!(info->rule_flags & RV_F_WRITABLE) || info->pool_id != 0) {
		if (info->rule_flags & RV_F_COPY_UP) {
			err = rv_perform_copy_up(v_inode, info,
						 (attr->ia_valid & ATTR_SIZE) && attr->ia_size == 0);
			if (err)
				return err;
		} else {
			return -EROFS;
		}
	}
	if (!info->r_path.dentry)
		return -EROFS;

	r_inode = info->r_inode;
	inode_lock(r_inode);
	err = notify_change(RV_IDMAP_PATH(info->r_path) info->r_path.dentry, attr, NULL);
	inode_unlock(r_inode);
	if (!err) {
		if (attr->ia_valid & ATTR_SIZE)
			i_size_write(v_inode, i_size_read(r_inode));
		if (attr->ia_valid & ATTR_MODE)
			v_inode->i_mode = rv_visible_mode(r_inode->i_mode);
	}
	return err;
}

static const char *rv_get_link(struct dentry *dentry, struct inode *inode,
			       struct delayed_call *done)
{
	struct rv_inode_info *info = READ_ONCE(inode->i_private);
	struct inode *r_inode;

	if (unlikely(!info))
		return ERR_PTR(-ECHILD);
	if (info->inline_link)
		return info->inline_link;
	if (unlikely(!info->r_path.dentry))
		return ERR_PTR(-ECHILD);
	r_inode = info->r_inode;
	if (unlikely(!r_inode || !r_inode->i_nlink))
		return ERR_PTR(-EINVAL);
	if (r_inode->i_op && r_inode->i_op->get_link)
		return r_inode->i_op->get_link(dentry ? info->r_path.dentry : NULL, r_inode, done);
	return ERR_PTR(-EINVAL);
}

/* --- 4-Level Smart SELinux + xattr Proxying --- */
static int rv_virtual_xattr_get(struct rv_inode_info *info, const char *full_name,
				void *buffer, size_t size)
{
	bool is_selinux = (full_name && !strcmp(full_name, "security.selinux"));

	if (is_selinux) {
		char sbuf[RV_SE_CTX_MAX];
		ssize_t n;
		const char *chosen = NULL;
		size_t clen = 0;

		/* 1) Explicit interned SELinux context override */
		if (info->se_ctx_id > 0) {
			u16 tlen = 0;

			rcu_read_lock();
			chosen = rv_se_table_lookup_rcu(info->se_ctx_id, &tlen);
			if (chosen && tlen) {
				clen = tlen;
				if (!buffer || !size) {
					rcu_read_unlock();
					return (int)clen;
				}
				if (size < clen) {
					rcu_read_unlock();
					return -ERANGE;
				}
				memcpy(buffer, chosen, clen);
				rcu_read_unlock();
				return (int)clen;
			}
			rcu_read_unlock();
		}

		/* 2) Stock-inherited SELinux context captured from stock target/parent */
		if (info->stock_se_ctx && info->stock_se_len) {
			clen = info->stock_se_len;
			if (!buffer || !size)
				return (int)clen;
			if (size < clen)
				return -ERANGE;
			memcpy(buffer, info->stock_se_ctx, clen);
			return (int)clen;
		}

		/* 3) Usable backing xattr fallback (when stock target/parent had none) */
		if (info->r_path.dentry && info->r_inode) {
			n = rv_vfs_getxattr(info->r_path.dentry, info->r_inode,
					    "security.selinux", sbuf, sizeof(sbuf) - 1);
			if (n > 0 && n < (ssize_t)sizeof(sbuf)) {
				size_t raw = sbuf[n - 1] ? (size_t)n : (size_t)(n - 1);

				sbuf[raw] = '\0';
				if (rv_selinux_ctx_usable(sbuf)) {
					clen = raw + 1;
					if (!buffer || !size)
						return (int)clen;
					if (size < clen)
						return -ERANGE;
					memcpy(buffer, sbuf, clen);
					return (int)clen;
				}
			}
		}
		return -ENODATA;
	}

	if (!info->r_path.dentry || !info->r_inode)
		return -ENODATA;
	return (int)rv_vfs_getxattr(info->r_path.dentry, info->r_inode, full_name, buffer, size);
}

static int rv_xattr_get(const struct xattr_handler *handler, struct dentry *dentry,
			struct inode *inode, const char *name, void *buffer,
			size_t size RV_XATTR_FLAGS_ARG)
{
	struct rv_xattr_proxy *proxy = container_of(handler, struct rv_xattr_proxy, fake);

	if (rv_inode_is_virtual(inode)) {
		struct rv_inode_info *info = READ_ONCE(inode->i_private);

		if (unlikely(!info))
			return -ENODATA;
		return rv_virtual_xattr_get(info, rv_xattr_full_name(handler, name), buffer, size);
	}
	return proxy->orig->get(proxy->orig, dentry, inode, name, buffer, size RV_XATTR_FLAGS_VAL);
}

#ifdef RV_HAS_XATTR__GET
static int rv_xattr__get(const struct xattr_handler *handler, struct dentry *dentry,
			 struct inode *inode, const char *name, void *buffer, size_t size)
{
	struct rv_xattr_proxy *proxy = container_of(handler, struct rv_xattr_proxy, fake);

	if (rv_inode_is_virtual(inode)) {
		struct rv_inode_info *info = READ_ONCE(inode->i_private);

		if (unlikely(!info))
			return -ENODATA;
		return rv_virtual_xattr_get(info, rv_xattr_full_name(handler, name), buffer, size);
	}
	if (proxy->orig->__get)
		return proxy->orig->__get(proxy->orig, dentry, inode, name, buffer, size);
	return proxy->orig->get(proxy->orig, dentry, inode, name, buffer, size);
}
#endif

static int rv_xattr_set(const struct xattr_handler *handler, RV_IDMAP_ARG struct dentry *dentry,
			struct inode *inode, const char *name, const void *buffer,
			size_t size, int flags)
{
	struct rv_xattr_proxy *proxy = container_of(handler, struct rv_xattr_proxy, fake);

	if (rv_inode_is_virtual(inode)) {
		struct rv_inode_info *info = READ_ONCE(inode->i_private);

		if (!info || !(info->rule_flags & RV_F_WRITABLE) || info->pool_id != 0 ||
		    !info->r_path.dentry || sb_rdonly(info->r_inode->i_sb))
			return -EROFS;
		if (buffer)
			return rv_vfs_setxattr(RV_IDMAP_PATH(info->r_path) info->r_path.dentry,
					       rv_xattr_full_name(handler, name), buffer, size, flags);
		return rv_vfs_removexattr(RV_IDMAP_PATH(info->r_path) info->r_path.dentry,
					  rv_xattr_full_name(handler, name));
	}
	return proxy->orig->set(proxy->orig, RV_IDMAP_CALL dentry, inode, name, buffer, size, flags);
}

/* --- Readdir / Iterate interception --- */
struct rv_proxy_ctx {
	struct dir_context ctx;
	struct dir_context *orig_ctx;
	struct rv_node *dir_node;
	uid_t fsuid;
	bool emitted;
	bool native_view;
};

static bool rv_rule_needs_readdir(const struct rv_node *node, const struct rv_rule *rule)
{
	if (!(node->flags & RV_NODE_NATIVE_FILE) || (rule->flags & (RV_F_WHITEOUT | RV_F_IS_DIR | RV_F_OPAQUE | RV_F_SYMLINK)))
		return true;
	if (!rule->r_path.dentry)
		return true;
	return !S_ISREG(d_backing_inode(rule->r_path.dentry)->i_mode);
}

static RV_ACTOR_RET rv_actor_proxy(struct dir_context *ctx, const char *name,
				   int namelen, loff_t offset, u64 ino, unsigned int d_type)
{
	struct rv_proxy_ctx *proxy = container_of(ctx, struct rv_proxy_ctx, ctx);
	struct dir_context *orig = proxy->orig_ctx;
	RV_ACTOR_RET ret;

	if (likely(namelen > 0 && !(namelen <= 2 && name[0] == '.' && (namelen == 1 || name[1] == '.')))) {
		struct rv_node *node;
		struct rv_rule *rule;

		rcu_read_lock();
		node = rv_find_child(proxy->dir_node, name, (size_t)namelen);
		rule = node ? rv_select_rule(node, (u32)proxy->fsuid) : NULL;
		if (unlikely(rule && (!proxy->native_view || rv_rule_needs_readdir(node, rule)))) {
			rcu_read_unlock();
			proxy->ctx.pos = offset;
			return RV_ACTOR_CONTINUE;
		}
		rcu_read_unlock();
	}

	orig->pos = proxy->ctx.pos;
	ret = orig->actor(orig, name, namelen, offset, ino, d_type);
	proxy->ctx.pos = orig->pos;
	proxy->emitted = true;
	return ret;
}

static void rv_emit_virtual_children(struct dir_context *ctx, struct rv_node *dir_node,
				     uid_t fsuid, bool native_view)
{
	u32 idx = 0, id;
#ifdef CONFIG_COMPAT
	const bool compat_pos = in_compat_syscall();
#else
	const bool compat_pos = false;
#endif
	const loff_t pos_base = rv_pack_pos(0, 0);
	char name_buf[NAME_MAX + 1];

	if (unlikely(!dir_node))
		return;

	if (rv_is_virtual_pos(ctx->pos)) {
		u32 frag = rv_unpack_frag(ctx->pos);

		idx = rv_unpack_pos(ctx->pos);
		if (frag) {
			struct rv_child_array *arr;

			rcu_read_lock();
			arr = rcu_dereference(dir_node->children);
			if (arr && (idx >= (u32)arr->count ||
				    rv_child_frag(rv_entries(arr)[idx].hash) != frag)) {
				u32 i;

				for (i = 0; i < (u32)arr->count; i++) {
					if (rv_child_frag(rv_entries(arr)[i].hash) == frag) {
						idx = i;
						break;
					}
				}
			}
			rcu_read_unlock();
		}
	}

	for (id = idx; ; id++) {
		int nlen = 0;
		unsigned long v_ino = 0;
		unsigned char d_type = DT_UNKNOWN;
		bool do_emit = false, has_more = false;
		u32 cur_frag = 0, next_frag = 0;
		struct rv_child_array *arr;

		rcu_read_lock();
		arr = rcu_dereference(dir_node->children);
		if (arr && id < (u32)arr->count) {
			struct rv_child *ents = rv_entries(arr);
			struct rv_node *node = ents[id].node;
			struct rv_rule *rule = rv_select_rule(node, (u32)fsuid);

			cur_frag = (id == idx) ? rv_child_frag(ents[id].hash) : next_frag;
			has_more = true;
			if (rule && !(rule->flags & RV_F_WHITEOUT) &&
			    (!native_view || rv_rule_needs_readdir(node, rule))) {
				nlen = node->name_len;
				if (likely(nlen <= NAME_MAX)) {
					memcpy(name_buf, rv_node_name(node), nlen);
					v_ino = node->v_ino;
					d_type = rule->d_type;
					do_emit = true;
				}
			}
			if (id + 1 < (u32)arr->count)
				next_frag = rv_child_frag(ents[id + 1].hash);
		}
		rcu_read_unlock();

		if (!has_more)
			break;
		if (do_emit) {
			ctx->pos = compat_pos ? (pos_base | (loff_t)(id & 0xFFFF)) :
				(pos_base | (loff_t)id | ((loff_t)(cur_frag & 0xFFFF) << 32));
			if (unlikely(!dir_emit(ctx, name_buf, nlen, v_ino, d_type)))
				break;
		}
		ctx->pos = compat_pos ? (pos_base | (loff_t)((id + 1) & 0xFFFF)) :
			(pos_base | (loff_t)(id + 1) | ((loff_t)(next_frag & 0xFFFF) << 32));
	}
}

static int rv_iterate_view(struct file *file, struct dir_context *ctx,
			   const struct file_operations *fop, struct rv_node *dir_node,
			   bool native_view, bool opaque)
{
	struct file *rf = native_view ? file : file->private_data;
	uid_t fsuid = current_fsuid().val;
	bool uid_blocked = rv_is_uid_blocked(fsuid);
	int res = 0;

	if (unlikely(rv_is_virtual_pos(ctx->pos)))
		goto emit_virtual;

	if ((opaque && !uid_blocked) || !rf) {
		if (ctx->pos < 2 && !dir_emit_dots(file, ctx))
			return 0;
		ctx->pos = rv_pack_pos(0, 0);
		goto emit_virtual;
	}
	if (unlikely(uid_blocked || !dir_node))
		return rv_call_iterate(rf, ctx, fop);

	if (READ_ONCE(dir_node->needs_proxy_count) == 0) {
		loff_t prev = ctx->pos;

		res = rv_call_iterate(rf, ctx, fop);
		if (res < 0 || ctx->pos != prev)
			return res;
		ctx->pos = rv_pack_pos(0, 0);
		goto emit_virtual;
	}

	{
		struct rv_proxy_ctx pctx = {
			.ctx.actor = rv_actor_proxy,
			.ctx.pos = ctx->pos,
			.orig_ctx = ctx,
			.dir_node = dir_node,
			.fsuid = fsuid,
			.native_view = native_view,
		};

		res = rv_call_iterate(rf, &pctx.ctx, fop);
		ctx->pos = pctx.ctx.pos;
		if (res < 0 || pctx.emitted)
			return res;
		ctx->pos = rv_pack_pos(0, 0);
	}

emit_virtual:
	if (likely(!uid_blocked))
		rv_emit_virtual_children(ctx, dir_node, fsuid, native_view);
	return res;
}

static int rv_hijacked_iterate_dir(struct file *file, struct dir_context *ctx)
{
	const struct file_operations *orig_fop;
	struct rv_dir_ops *ops;
	struct rv_node *n, *dir_node = NULL;
	bool opaque = false;
	int res;

	rv_inflight_enter();
	rcu_read_lock();
	orig_fop = rcu_dereference(file->f_op);
	ops = rv_get_fop(orig_fop);
	if (ops) {
		orig_fop = ops->orig_fop;
		n = rcu_dereference(ops->node);
		if (n && ((n->flags & RV_NODE_HAS_OPAQUE) ||
			  (rcu_access_pointer(n->children) &&
			   (READ_ONCE(n->readdir_count) || rv_is_virtual_pos(ctx->pos))))) {
			if (atomic_inc_not_zero(&n->refs))
				dir_node = n;
		}
	}
	rcu_read_unlock();

	if (unlikely(!orig_fop || !dir_node)) {
		res = orig_fop ? rv_call_iterate(file, ctx, orig_fop) : -ENOTDIR;
		rv_node_put(dir_node);
		rv_inflight_exit();
		return res;
	}

	if (unlikely(dir_node->flags & RV_NODE_HAS_OPAQUE)) {
		uid_t fsuid = current_fsuid().val;
		struct rv_rule *r;

		rcu_read_lock();
		if (!rv_is_uid_blocked_rcu(fsuid) &&
		    (r = rv_select_rule(dir_node, (u32)fsuid)) &&
		    (r->flags & RV_F_OPAQUE))
			opaque = true;
		rcu_read_unlock();
	}

	res = rv_iterate_view(file, ctx, orig_fop, dir_node, true, opaque);
	rv_node_put(dir_node);
	rv_inflight_exit();
	return res;
}

static int rv_dir_iterate_dir(struct file *file, struct dir_context *ctx)
{
	struct rv_inode_info *info = READ_ONCE(file_inode(file)->i_private);
	struct file *rf = file->private_data;
	int res;

	if (unlikely(!info))
		return -ENODEV;
	rv_inflight_enter();
	res = rv_iterate_view(file, ctx, rf ? rf->f_op : NULL, info->node, false, info->opaque);
	rv_inflight_exit();
	return res;
}

/* --- Lookup interception --- */
static struct dentry *rv_hijacked_lookup(struct inode *dir, struct dentry *dentry,
					 unsigned int flags)
{
	const struct inode_operations *orig_iop;
	struct rv_dir_ops *ops;
	struct rv_rule_resolved ri;
	bool found = false, has_node = false, sb_pseudo = false, dir_opaque = false;
	struct dentry *res, *tgt;

	memset(&ri, 0, sizeof(ri));
	rv_inflight_enter();
	rcu_read_lock();
	orig_iop = rcu_dereference(dir->i_op);
	ops = rv_get_iop(orig_iop);
	if (likely(ops)) {
		struct rv_node *dir_node = rcu_dereference(ops->node);
		uid_t fsuid = current_fsuid().val;
		bool blocked = rv_is_uid_blocked_rcu(fsuid);

		orig_iop = ops->orig_iop;
		sb_pseudo = ops->sb_pseudo;
		if (dir_node) {
			struct rv_node *child = rv_find_child(dir_node,
							      dentry->d_name.name,
							      dentry->d_name.len);
			has_node = (child != NULL);
			if (has_node && likely(!blocked))
				found = rv_resolve_rule_rcu(child, fsuid, &ri);
			if (!found && !blocked && (dir_node->flags & RV_NODE_HAS_OPAQUE)) {
				struct rv_rule *dr = rv_select_rule(dir_node, (u32)fsuid);

				if (dr && (dr->flags & RV_F_OPAQUE))
					dir_opaque = true;
			}
		}
	}
	rcu_read_unlock();

	if (found) {
		res = rv_materialize(dir, dentry, &ri, flags);
		rv_inflight_exit();
		return res;
	}
	if (dir_opaque) {
		rv_hijack_dentry_ops(dir, dentry, true);
		d_drop(dentry);
		rv_inflight_exit();
		return NULL;
	}
	if (likely(orig_iop && orig_iop->lookup)) {
		res = orig_iop->lookup(dir, dentry, flags);
		tgt = res ? res : dentry;
		if (likely(!IS_ERR(tgt)) && has_node && !sb_pseudo)
			rv_hijack_dentry_ops(dir, tgt, false);
		rv_inflight_exit();
		return res;
	}
	rv_inflight_exit();
	return ERR_PTR(-EOPNOTSUPP);
}

static struct dentry *rv_dir_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags)
{
	struct rv_inode_info *info = READ_ONCE(dir->i_private);
	struct rv_rule_resolved ri;
	struct rv_node *child;
	struct inode *r_dir;
	uid_t fsuid = current_fsuid().val;
	bool blocked = false, found = false;
	struct dentry *res;

	memset(&ri, 0, sizeof(ri));
	if (unlikely(!info))
		goto negative_dentry;

	rv_inflight_enter();
	rcu_read_lock();
	blocked = rv_is_uid_blocked_rcu(fsuid);
	child = info->node ? rv_find_child(info->node, dentry->d_name.name, dentry->d_name.len) : NULL;
	if (child && !blocked)
		found = rv_resolve_rule_rcu(child, fsuid, &ri);
	rcu_read_unlock();

	if (found) {
		res = rv_materialize(dir, dentry, &ri, flags);
		rv_inflight_exit();
		return res;
	}
	if ((info->opaque && !blocked) || !info->r_path.dentry) {
		rv_inflight_exit();
		goto negative_dentry;
	}

	r_dir = info->r_inode;
	if (!r_dir || !r_dir->i_op || !r_dir->i_op->lookup) {
		rv_inflight_exit();
		return ERR_PTR(-EOPNOTSUPP);
	}

	{
		struct dentry *backing = rv_lookup_one(dentry->d_name.name,
						       info->r_path.dentry,
						       dentry->d_name.len);
		if (IS_ERR(backing)) {
			rv_inflight_exit();
			return backing;
		}
		if (d_is_negative(backing)) {
			dput(backing);
			rv_inflight_exit();
			goto negative_dentry;
		}
		if (rv_inode_is_virtual(d_inode(backing))) {
			dput(backing);
			rv_inflight_exit();
			return ERR_PTR(-ELOOP);
		}
		ri.r_path.mnt = rv_mntget(info->r_path.mnt);
		ri.r_path.dentry = backing;
		ri.pool = info->pool;
		if (ri.pool)
			rv_pool_get(ri.pool);
		ri.pool_id = info->pool_id;
		ri.se_ctx_id = info->se_ctx_id;
		ri.mod_tag = info->mod_tag;
		ri.flags = info->rule_flags & (RV_F_WRITABLE | RV_F_PRESERVE_DAC | RV_F_STOCK_TIMES);
		ri.override_uid = info->override_uid;
		ri.override_gid = info->override_gid;
		if (info->has_stock_times) {
			ri.stock_atime = info->stock_atime;
			ri.stock_mtime = info->stock_mtime;
			ri.stock_ctime = info->stock_ctime;
			ri.has_stock_times = true;
		}
		if (info->stock_se_ctx && info->stock_se_len) {
			ri.stock_se_ctx = kmemdup(info->stock_se_ctx, info->stock_se_len, GFP_KERNEL);
			if (ri.stock_se_ctx)
				ri.stock_se_len = info->stock_se_len;
		}
		ri.v_ino = (unsigned long)atomic64_inc_return(&rv_ino_seq);
		ri.key = (unsigned long)backing;
		ri.backing_child = true;
		res = rv_materialize(dir, dentry, &ri, flags);
		rv_inflight_exit();
		return res;
	}

negative_dentry:
	rv_hijack_dentry_ops(dir, dentry, true);
	d_drop(dentry);
	return NULL;
}

/* --- Mutating directory hooks (protect virtual entries cleanly) --- */
static inline const struct inode_operations *rv_real_iop(struct inode *dir)
{
	const struct inode_operations *iop = smp_load_acquire(&dir->i_op);
	struct rv_dir_ops *ops = rv_get_iop(iop);

	return ops ? ops->orig_iop : iop;
}

static int rv_hijacked_unlink(struct inode *dir, struct dentry *dentry)
{
	const struct inode_operations *orig;
	int ret;

	rv_inflight_enter();
	if (d_backing_inode(dentry) && rv_inode_is_virtual(d_backing_inode(dentry))) {
		rv_inflight_exit();
		return -EROFS;
	}
	orig = rv_real_iop(dir);
	ret = (orig && orig->unlink) ? orig->unlink(dir, dentry) : -EPERM;
	rv_inflight_exit();
	return ret;
}

static int rv_hijacked_rmdir(struct inode *dir, struct dentry *dentry)
{
	const struct inode_operations *orig;
	int ret;

	rv_inflight_enter();
	if (d_backing_inode(dentry) && rv_inode_is_virtual(d_backing_inode(dentry))) {
		rv_inflight_exit();
		return -EROFS;
	}
	orig = rv_real_iop(dir);
	ret = (orig && orig->rmdir) ? orig->rmdir(dir, dentry) : -EPERM;
	rv_inflight_exit();
	return ret;
}

static int rv_hijacked_rename(RV_IDMAP_ARG struct inode *old_dir, struct dentry *old_dentry,
			      struct inode *new_dir, struct dentry *new_dentry,
			      unsigned int flags)
{
	const struct inode_operations *orig;
	int ret;

	rv_inflight_enter();
	if ((d_backing_inode(old_dentry) && rv_inode_is_virtual(d_backing_inode(old_dentry))) ||
	    (d_backing_inode(new_dentry) && rv_inode_is_virtual(d_backing_inode(new_dentry)))) {
		rv_inflight_exit();
		return -EROFS;
	}
	orig = rv_real_iop(old_dir);
	ret = (orig && orig->rename) ?
		orig->rename(RV_IDMAP_CALL old_dir, old_dentry, new_dir, new_dentry, flags) : -EPERM;
	rv_inflight_exit();
	return ret;
}

static int rv_hijacked_link(struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry)
{
	const struct inode_operations *orig;
	int ret;

	rv_inflight_enter();
	if (d_backing_inode(old_dentry) && rv_inode_is_virtual(d_backing_inode(old_dentry))) {
		rv_inflight_exit();
		return -EROFS;
	}
	orig = rv_real_iop(dir);
	ret = (orig && orig->link) ? orig->link(old_dentry, dir, new_dentry) : -EPERM;
	rv_inflight_exit();
	return ret;
}

/* --- Dentry revalidation (epoch-aware + RAM-fs submount safe) --- */
static int rv_d_revalidate_common(struct inode *parent_inode, const struct qstr *name,
				  struct dentry *dentry, unsigned int flags)
{
	struct rv_dir_ops *iop = NULL;
	struct rv_node *parent_node = NULL, *node = NULL;
	struct inode *inode = READ_ONCE(dentry->d_inode);
	struct rv_inode_info *bound = NULL;
	struct rv_rule *rule = NULL;
	const struct inode_operations *parent_iop;
	u64 cur_epoch;
	uid_t fsuid;
	bool blocked = false, has_rule = false, valid = false;

	if (unlikely(!parent_inode))
		return 1;
	if ((flags & LOOKUP_RENAME_TARGET) && inode && rv_inode_is_virtual(inode))
		return (flags & LOOKUP_RCU) ? -ECHILD : -EROFS;

	rv_inflight_enter();
	rcu_read_lock();
	cur_epoch = (u64)atomic64_read(&rv_epoch);
	parent_iop = rcu_dereference(parent_inode->i_op);

	if (parent_iop == &rv_dir_iops) {
		struct rv_inode_info *pinfo = rcu_dereference(parent_inode->i_private);

		parent_node = pinfo ? pinfo->node : NULL;
	} else if ((iop = rv_get_iop(parent_iop))) {
		parent_node = rcu_dereference(iop->node);
	}

	if (inode && rv_inode_is_virtual(inode))
		bound = rcu_dereference(inode->i_private);

	if (parent_node)
		node = rv_find_child(parent_node, name->name, name->len);

	fsuid = current_fsuid().val;
	blocked = rv_is_uid_blocked_rcu(fsuid);
	if (node && !blocked)
		rule = rv_select_rule(node, (u32)fsuid);

	if (rule) {
		has_rule = true;
		if ((rule->flags & RV_F_WHITEOUT) && !inode)
			valid = true;
		else if (bound && bound->epoch == cur_epoch && bound->node == node &&
			 path_equal(&bound->r_path, &rule->r_path))
			valid = true;
	} else if (!inode && parent_node && !blocked && (parent_node->flags & RV_NODE_HAS_OPAQUE)) {
		struct rv_rule *pr = rv_select_rule(parent_node, (u32)fsuid);

		if (pr && (pr->flags & RV_F_OPAQUE))
			valid = true;
	} else if (bound && bound->backing_child && bound->epoch == cur_epoch) {
		valid = true;
	}
	rcu_read_unlock();

	if (valid) {
		rv_inflight_exit();
		return 1;
	}

	/* Positive RAM-fs dentries stay hashed so child mountpoints remain reachable */
	if (rv_is_protected_ram_dentry(dentry)) {
		rv_inflight_exit();
		return 1;
	}

	if (has_rule || (inode && rv_inode_is_virtual(inode))) {
		if (flags & LOOKUP_RCU) {
			rv_inflight_exit();
			return -ECHILD;
		}
		if (!d_mountpoint(dentry))
			d_drop(dentry);
		rv_inflight_exit();
		return 0;
	}

	{
		int ret = rv_call_orig_revalidate(rv_get_orig_dops(iop), parent_inode, name, dentry, flags);

		rv_inflight_exit();
		return ret;
	}
}

static int rv_d_revalidate_wrapper(struct dentry *dentry, unsigned int flags)
{
	struct dentry *p = READ_ONCE(dentry->d_parent);

	return rv_d_revalidate_common(p ? READ_ONCE(p->d_inode) : NULL, &dentry->d_name, dentry, flags);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
#define rv_d_revalidate_fn rv_d_revalidate_common
#else
#define rv_d_revalidate_fn rv_d_revalidate_wrapper
#endif

static const struct dentry_operations rv_dops = {
	.d_revalidate = rv_d_revalidate_fn,
	.d_weak_revalidate = rv_d_revalidate_wrapper,
};

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
static const struct file_operations rv_file_fops_mmap_prepare = {
	.owner = THIS_MODULE,
	.llseek = rv_file_llseek,
	.open = rv_file_open,
	.release = rv_file_release,
	.read_iter = rv_file_read_iter,
	.write_iter = rv_file_write_iter,
	.mmap_prepare = rv_file_mmap_prepare,
	.fallocate = rv_file_fallocate,
	.unlocked_ioctl = rv_file_unlocked_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = rv_file_compat_ioctl,
#endif
	.splice_read = rv_file_splice_read,
	.splice_write = rv_file_splice_write,
	.fsync = rv_file_fsync,
};
#endif

static const struct file_operations rv_file_fops = {
	.owner = THIS_MODULE,
	.llseek = rv_file_llseek,
	.open = rv_file_open,
	.release = rv_file_release,
	.read_iter = rv_file_read_iter,
	.write_iter = rv_file_write_iter,
	.mmap = rv_file_mmap,
	.fallocate = rv_file_fallocate,
	.unlocked_ioctl = rv_file_unlocked_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = rv_file_compat_ioctl,
#endif
	.splice_read = rv_file_splice_read,
	.splice_write = rv_file_splice_write,
	.fsync = rv_file_fsync,
};

static const struct inode_operations rv_file_iops = {
	.getattr = rv_getattr,
	.setattr = rv_setattr,
	.listxattr = rv_listxattr,
	.get_link = rv_get_link,
};

static const struct file_operations rv_dir_fops = {
	.owner = THIS_MODULE,
	.open = rv_file_open,
	.release = rv_file_release,
	.llseek = default_llseek,
	.read = generic_read_dir,
	.iterate_shared = rv_dir_iterate_dir,
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
	.iterate = rv_dir_iterate_dir,
#endif
};

static const struct inode_operations rv_dir_iops = {
	.lookup = rv_dir_lookup,
	.getattr = rv_getattr,
	.setattr = rv_setattr,
	.listxattr = rv_listxattr,
};

/* --- Superblock hijacking & clean detach --- */
static int rv_hijacked_drop_inode(struct inode *inode)
{
	struct rv_sop *sop;
	const struct super_operations *orig;
	int ret;

	if (rv_inode_is_virtual(inode))
		return 1;
	rv_inflight_enter();
	sop = rv_get_sop(smp_load_acquire(&inode->i_sb->s_op));
	orig = sop ? sop->orig_sop : smp_load_acquire(&inode->i_sb->s_op);
	if (orig && orig->drop_inode && orig->drop_inode != rv_hijacked_drop_inode)
		ret = orig->drop_inode(inode);
	else
		ret = !inode->i_nlink || inode_unhashed(inode);
	rv_inflight_exit();
	return ret;
}

static void rv_hijacked_evict_inode(struct inode *inode)
{
	struct rv_sop *sop;
	const struct super_operations *orig;

	rv_inflight_enter();
	if (rv_inode_is_virtual(inode)) {
		bool mod_ref;

		inode->i_mapping = &inode->i_data;
		truncate_inode_pages_final(&inode->i_data);
		mod_ref = rv_destroy_virtual_inode(inode);
		clear_inode(inode);
		rv_inflight_exit();
		if (mod_ref)
			module_put(THIS_MODULE);
		return;
	}
	rv_destroy_hijacked_inode(inode);
	sop = rv_get_sop(smp_load_acquire(&inode->i_sb->s_op));
	orig = sop ? sop->orig_sop : smp_load_acquire(&inode->i_sb->s_op);
	if (orig && orig->evict_inode && orig->evict_inode != rv_hijacked_evict_inode) {
		orig->evict_inode(inode);
	} else {
		truncate_inode_pages_final(&inode->i_data);
		clear_inode(inode);
	}
	rv_inflight_exit();
}

static int rv_encode_fh(struct inode *inode, __u32 *fh, int *max_len, struct inode *parent)
{
	struct rv_sop *sop;
	const struct export_operations *orig;
	int ret;

	if (rv_inode_is_virtual(inode))
		return -ESTALE;
	rv_inflight_enter();
	sop = rv_get_sop(smp_load_acquire(&inode->i_sb->s_op));
	orig = sop ? sop->orig_export_op : smp_load_acquire(&inode->i_sb->s_export_op);
	ret = (orig && orig->encode_fh && orig->encode_fh != rv_encode_fh) ?
		orig->encode_fh(inode, fh, max_len, parent) : -EOPNOTSUPP;
	rv_inflight_exit();
	return ret;
}

static void rv_sop_rcu_free(struct rcu_head *head)
{
	struct rv_sop *sop = container_of(head, struct rv_sop, rcu);

	kfree(sop->fake_xattr);
	kfree(sop);
}

static void rv_unhook_superblock_locked(struct rv_sop *sop)
{
	struct super_block *sb = sop->sb;

	if (READ_ONCE(sb->s_op) == &sop->fake_sop)
		smp_store_release(&sb->s_op, sop->orig_sop);
	if (sop->orig_export_op && READ_ONCE(sb->s_export_op) == &sop->fake_export_op)
		smp_store_release(&sb->s_export_op, sop->orig_export_op);
	if (sop->fake_xattr && (const void *)READ_ONCE(sb->s_xattr) == (const void *)sop->fake_xattr)
		smp_store_release((const struct xattr_handler ***)&sb->s_xattr, sop->orig_xattr);
	list_del_rcu(&sop->list);
	call_rcu(&sop->rcu, rv_sop_rcu_free);
}

static void rv_hijacked_put_super(struct super_block *sb)
{
	struct rv_sop *sop;
	const struct super_operations *orig = NULL;

	rv_inflight_enter();
	mutex_lock(&rv_sb_mutex);
	sop = rv_get_sop(smp_load_acquire(&sb->s_op));
	if (sop) {
		orig = sop->orig_sop;
		if (sop->sb == sb)
			rv_unhook_superblock_locked(sop);
	}
	mutex_unlock(&rv_sb_mutex);

	if (orig && orig->put_super)
		orig->put_super(sb);
	rv_inflight_exit();
}

static bool rv_sb_has_nomount(const struct super_block *sb)
{
	const struct super_operations *s_op;

	if (!sb)
		return false;
	rv_refresh_nomount_syms();
	s_op = smp_load_acquire(&sb->s_op);
	if (!s_op)
		return false;
	return (rv_sym.nm_put_super && (const void *)s_op->put_super == rv_sym.nm_put_super) ||
	       (rv_sym.nm_drop_inode && (const void *)s_op->drop_inode == rv_sym.nm_drop_inode) ||
	       (rv_sym.nm_evict_inode && (const void *)s_op->evict_inode == rv_sym.nm_evict_inode);
}

static int rv_hijack_superblock(struct super_block *sb)
{
	struct rv_sop *sop;

	mutex_lock(&rv_sb_mutex);
	sop = rv_get_sop(smp_load_acquire(&sb->s_op));
	if (sop) {
		mutex_unlock(&rv_sb_mutex);
		return 0;
	}
	if (rv_sb_has_nomount(sb)) {
		mutex_unlock(&rv_sb_mutex);
		rv_err("superblock dev=0x%x already hijacked by NoMount, refusing double hijack\n",
		       sb->s_dev);
		return -EBUSY;
	}

	sop = kzalloc(sizeof(*sop), GFP_KERNEL);
	if (!sop) {
		mutex_unlock(&rv_sb_mutex);
		return -ENOMEM;
	}
	sop->orig_sop = sb->s_op;
	sop->sb = sb;

	if (!rv_is_kernfs(sb)) {
		sop->fake_sop = *sb->s_op;
		sop->fake_sop.put_super = rv_hijacked_put_super;
		sop->fake_sop.drop_inode = rv_hijacked_drop_inode;
		sop->fake_sop.evict_inode = rv_hijacked_evict_inode;
		smp_store_release(&sb->s_op, &sop->fake_sop);

		if (sb->s_export_op && sb->s_export_op->encode_fh) {
			sop->orig_export_op = sb->s_export_op;
			sop->fake_export_op = *sb->s_export_op;
			sop->fake_export_op.encode_fh = rv_encode_fh;
			smp_store_release(&sb->s_export_op, &sop->fake_export_op);
		}
	}

	if (sb->s_xattr) {
		const struct xattr_handler **new_arr;
		struct rv_xattr_proxy *proxies;
		int count = 0, i;

		while (sb->s_xattr[count])
			count++;
		new_arr = kmalloc((size_t)(count + 1) * sizeof(void *) +
				  (size_t)count * sizeof(*proxies), GFP_KERNEL);
		if (new_arr) {
			proxies = (void *)(new_arr + count + 1);
			new_arr[count] = NULL;
			for (i = 0; i < count; i++) {
				proxies[i].orig = sb->s_xattr[i];
				proxies[i].fake = *sb->s_xattr[i];
				if (proxies[i].fake.get)
					proxies[i].fake.get = rv_xattr_get;
#ifdef RV_HAS_XATTR__GET
				if (proxies[i].fake.__get)
					proxies[i].fake.__get = rv_xattr__get;
#endif
				if (proxies[i].fake.set)
					proxies[i].fake.set = rv_xattr_set;
				new_arr[i] = &proxies[i].fake;
			}
			sop->orig_xattr = (const struct xattr_handler **)sb->s_xattr;
			sop->fake_xattr = new_arr;
			smp_store_release((const struct xattr_handler ***)&sb->s_xattr, new_arr);
		}
	}

	list_add_tail_rcu(&sop->list, &rv_sb_list);
	mutex_unlock(&rv_sb_mutex);
	return 0;
}

static void rv_hijack_dentry_ops(struct inode *dir, struct dentry *dentry, bool injected)
{
	const struct dentry_operations *orig, *cur_orig;
	struct rv_dir_ops *iop;
	typeof(dentry->d_flags) new_flags;

	if (unlikely(!dentry || !dir || READ_ONCE(rv_shutting_down)))
		return;
	if (likely(READ_ONCE(dentry->d_op) == &rv_dops))
		return;
	iop = rv_get_iop(smp_load_acquire(&dir->i_op));
	orig = READ_ONCE(dentry->d_op);
	if (unlikely(!injected && !iop && orig))
		return;
	if (orig == &rv_dops || (iop && orig == &iop->fake_dops))
		return;

	spin_lock(&dentry->d_lock);
	orig = dentry->d_op;
	if (orig == &rv_dops || (iop && orig == &iop->fake_dops)) {
		spin_unlock(&dentry->d_lock);
		return;
	}

	if (injected || !orig) {
		new_flags = dentry->d_flags & ~RV_DCACHE_OPS;
		new_flags |= (DCACHE_OP_REVALIDATE | DCACHE_OP_WEAK_REVALIDATE);
		dentry->d_op = &rv_dops;
		smp_store_release(&dentry->d_flags, new_flags);
	} else if (iop) {
		cur_orig = smp_load_acquire(&iop->orig_dops);
		if (cur_orig != orig) {
			if (!cur_orig && cmpxchg(&iop->orig_dops, NULL, RV_DOP_INIT) == NULL) {
				iop->fake_dops = *orig;
				iop->fake_dops.d_revalidate = rv_d_revalidate_fn;
				iop->fake_dops.d_weak_revalidate = rv_d_revalidate_wrapper;
				smp_store_release(&iop->orig_dops, orig);
			} else {
				while (smp_load_acquire(&iop->orig_dops) == RV_DOP_INIT)
					cpu_relax();
			}
		}
		new_flags = dentry->d_flags | DCACHE_OP_REVALIDATE | DCACHE_OP_WEAK_REVALIDATE;
		dentry->d_op = &iop->fake_dops;
		smp_store_release(&dentry->d_flags, new_flags);
	}
	spin_unlock(&dentry->d_lock);
}

static int rv_hijack_dir_ops(struct rv_node *node, struct inode *inode)
{
	const struct inode_operations *iop = smp_load_acquire(&inode->i_op);
	const struct file_operations *fop = smp_load_acquire(&inode->i_fop);
	struct rv_dir_ops *ops = rv_get_iop(iop);
	int err;

	if (!ops)
		ops = rv_get_fop(fop);
	if (ops) {
		struct rv_node *old = rcu_dereference_protected(ops->node, lockdep_is_held(&rv_mutex));

		if (old == node)
			return 0;
		atomic_inc(&node->refs);
		old = xchg((struct rv_node **)&ops->node, node);
		rv_node_put(old);
		return 0;
	}

	if (!iop && !(fop && (fop->iterate_shared
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
			      || fop->iterate
#endif
			      )))
		return -EOPNOTSUPP;

	ops = kzalloc(sizeof(*ops), GFP_KERNEL);
	if (!ops)
		return -ENOMEM;

	err = rv_hijack_superblock(inode->i_sb);
	if (err) {
		kfree(ops);
		return err;
	}

	ops->orig_iop = iop;
	ops->orig_fop = fop;
	ops->sb_pseudo = rv_is_pseudo_fs(inode->i_sb);
	RCU_INIT_POINTER(ops->node, node);
	atomic_inc(&node->refs);

	if (iop) {
		ops->fake_iop = *iop;
		ops->fake_iop.lookup = rv_hijacked_lookup;
		ops->fake_iop.unlink = rv_hijacked_unlink;
		ops->fake_iop.rename = rv_hijacked_rename;
		ops->fake_iop.rmdir = rv_hijacked_rmdir;
		if (iop->link)
			ops->fake_iop.link = rv_hijacked_link;
		smp_store_release(&inode->i_op, &ops->fake_iop);
	}
	if (fop) {
		ops->fake_fop = *fop;
		ops->fake_fop.owner = THIS_MODULE;
		if (fop->iterate_shared)
			ops->fake_fop.iterate_shared = rv_hijacked_iterate_dir;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
		if (fop->iterate)
			ops->fake_fop.iterate = rv_hijacked_iterate_dir;
#endif
		smp_store_release(&inode->i_fop, &ops->fake_fop);
	}
	return 0;
}

static void rv_clear_dops_sb(struct super_block *sb)
{
	struct inode *inode;
	struct dentry *dentry;

	spin_lock(&sb->s_inode_list_lock);
	list_for_each_entry(inode, &sb->s_inodes, i_sb_list) {
		bool is_virt = rv_inode_is_virtual(inode);

		spin_lock(&inode->i_lock);
		for_each_alias(dentry, inode) {
			const struct dentry_operations *dop, *orig = NULL;

			spin_lock(&dentry->d_lock);
			dop = dentry->d_op;
			if (dop && dop->d_revalidate == rv_d_revalidate_fn) {
				if (dop != &rv_dops)
					orig = rv_get_orig_dops(container_of(dop, struct rv_dir_ops, fake_dops));
				if (orig) {
					dentry->d_op = orig;
					if (!orig->d_revalidate)
						dentry->d_flags &= ~DCACHE_OP_REVALIDATE;
					if (!orig->d_weak_revalidate)
						dentry->d_flags &= ~DCACHE_OP_WEAK_REVALIDATE;
				} else {
					dentry->d_op = NULL;
					dentry->d_flags &= ~(DCACHE_OP_REVALIDATE | DCACHE_OP_WEAK_REVALIDATE |
							     RV_DCACHE_OPS | DCACHE_DONTCACHE);
				}
			}
			spin_unlock(&dentry->d_lock);

			if (is_virt && !d_mountpoint(dentry))
				d_drop(dentry);
		}
		spin_unlock(&inode->i_lock);
	}
	spin_unlock(&sb->s_inode_list_lock);
}

static void rv_restore_superblocks_locked(bool unhook_sb)
{
	struct rv_sop *sop, *tmp;
	struct inode *inode;

	mutex_lock(&rv_sb_mutex);
	list_for_each_entry_safe(sop, tmp, &rv_sb_list, list) {
		struct super_block *sb = sop->sb;

		rv_clear_dops_sb(sb);
		if (!rv_is_ram_sb(sb))
			shrink_dcache_sb(sb);
		if (unhook_sb) {
			spin_lock(&sb->s_inode_list_lock);
			list_for_each_entry(inode, &sb->s_inodes, i_sb_list)
				rv_destroy_hijacked_inode(inode);
			spin_unlock(&sb->s_inode_list_lock);
			rv_unhook_superblock_locked(sop);
		}
	}
	mutex_unlock(&rv_sb_mutex);
}

/* --- Node tree management (under rv_mutex) --- */
static struct rv_node *rv_find_node_locked(const char *path, u16 len, u32 hash)
{
	struct rv_node *node;

	hash_for_each_possible(rv_nodes_ht, node, ht_node, hash) {
		if (node->path_len == len && node->path_hash == hash &&
		    !memcmp(node->path, path, len))
			return node;
	}
	return NULL;
}

static struct rv_child_array *rv_alloc_child_array(int count)
{
	u16 slots = rv_child_slots_for(count);
	size_t sz = ALIGN(sizeof(struct rv_child_array) + (size_t)slots * sizeof(u32), 8) +
		    (size_t)count * sizeof(struct rv_child);
	struct rv_child_array *arr = kmalloc(sz, GFP_KERNEL);

	if (arr) {
		arr->count = count;
		arr->bucket_slots = slots;
	}
	return arr;
}

static void rv_rebuild_children(struct rv_child_array *dst, struct rv_child_array *old,
				struct rv_child extra, int skip_idx)
{
	int count = old ? old->count : 0;
	struct rv_child *ents = rv_entries(dst);
	struct rv_child *old_ents = old ? rv_entries(old) : NULL;
	int i;
	u16 b;

	if (!dst->bucket_slots) {
		int at = 0;

		for (i = 0; i < count; i++) {
			if (i != skip_idx)
				ents[at++] = old_ents[i];
		}
		if (extra.node)
			ents[at] = extra;
		return;
	}

	memset(dst->starts, 0, (size_t)dst->bucket_slots * sizeof(u32));
	for (i = 0; i < count; i++) {
		if (i != skip_idx)
			dst->starts[rv_child_bucket(dst, old_ents[i].hash)]++;
	}
	if (extra.node)
		dst->starts[rv_child_bucket(dst, extra.hash)]++;

	for (b = 1; b < dst->bucket_slots; b++)
		dst->starts[b] += dst->starts[b - 1];

	for (i = count - 1; i >= 0; i--) {
		if (i == skip_idx)
			continue;
		ents[--dst->starts[rv_child_bucket(dst, old_ents[i].hash)]] = old_ents[i];
	}
	if (extra.node)
		ents[--dst->starts[rv_child_bucket(dst, extra.hash)]] = extra;
}

static void rv_recompute_dir_counters_locked(struct rv_node *parent)
{
	struct rv_child_array *arr = rcu_dereference_protected(parent->children, lockdep_is_held(&rv_mutex));
	struct rv_child *ents;
	int i, rd = 0, px = 0;

	if (!arr) {
		WRITE_ONCE(parent->readdir_count, 0);
		WRITE_ONCE(parent->needs_proxy_count, 0);
		return;
	}
	ents = rv_entries(arr);
	for (i = 0; i < arr->count; i++) {
		struct rv_node *c = ents[i].node;
		struct rv_rule_array *ra = rcu_dereference_protected(c->rules, lockdep_is_held(&rv_mutex));
		int j;
		bool c_rd = false, c_px = false;

		if (!ra)
			continue;
		for (j = 0; j < ra->count; j++) {
			if (rv_rule_needs_readdir(c, &ra->rules[j]))
				c_rd = true;
			if ((ra->rules[j].flags & (RV_F_WHITEOUT | RV_F_IS_DIR | RV_F_OPAQUE | RV_F_SYMLINK)) ||
			    (c->flags & RV_NODE_NATIVE_FILE))
				c_px = true;
		}
		if (c_rd)
			rd++;
		if (c_px)
			px++;
	}
	WRITE_ONCE(parent->readdir_count, rd);
	WRITE_ONCE(parent->needs_proxy_count, px > 255 ? 255 : (u8)px);
}

static int rv_attach_child_locked(struct rv_node *parent, struct rv_node *child)
{
	struct rv_child_array *old = rcu_dereference_protected(parent->children, lockdep_is_held(&rv_mutex));
	struct rv_child_array *arr;
	struct rv_child extra;
	int old_cnt = old ? old->count : 0;

	if (rv_find_child(parent, rv_node_name(child), child->name_len))
		return 0;

	arr = rv_alloc_child_array(old_cnt + 1);
	if (!arr)
		return -ENOMEM;

	extra.node = child;
	extra.hash = rv_name_hash(rv_node_name(child), child->name_len);
	rv_rebuild_children(arr, old, extra, -1);
	atomic_inc(&child->refs);
	rcu_assign_pointer(parent->children, arr);
	if (old)
		kfree_rcu(old, rcu);
	rv_recompute_dir_counters_locked(parent);
	return 0;
}

static void rv_detach_child_locked(struct rv_node *parent, struct rv_node *child)
{
	struct rv_child_array *old = rcu_dereference_protected(parent->children, lockdep_is_held(&rv_mutex));
	struct rv_child_array *arr = NULL;
	struct rv_child *ents;
	int i, skip = -1;

	if (!old || !old->count)
		return;
	ents = rv_entries(old);
	for (i = 0; i < old->count; i++) {
		if (ents[i].node == child) {
			skip = i;
			break;
		}
	}
	if (skip < 0)
		return;

	if (old->count > 1) {
		struct rv_child none = { NULL, 0 };

		arr = rv_alloc_child_array(old->count - 1);
		if (!arr)
			return;
		rv_rebuild_children(arr, old, none, skip);
	}
	rcu_assign_pointer(parent->children, arr);
	kfree_rcu(old, rcu);
	rv_recompute_dir_counters_locked(parent);
	rv_node_put(child);
}

static struct rv_node *rv_get_or_create_node_locked(const char *path, u16 len)
{
	u32 hash = rv_name_hash(path, len);
	struct rv_node *node = rv_find_node_locked(path, len, hash);
	const char *slash;
	u16 name_len;

	if (node)
		return node;

	node = kzalloc(sizeof(*node) + len + 1, GFP_KERNEL);
	if (!node)
		return ERR_PTR(-ENOMEM);

	atomic_set(&node->refs, 1);
	memcpy(node->path, path, len);
	node->path[len] = '\0';
	node->path_len = len;
	node->path_hash = hash;
	node->v_ino = (unsigned long)atomic64_inc_return(&rv_ino_seq);

	slash = strrchr(node->path, '/');
	name_len = (slash && slash[1]) ? (u16)(len - (u16)(slash - node->path) - 1) : len;
	node->name_len = name_len;

	hash_add(rv_nodes_ht, &node->ht_node, hash);
	return node;
}

static void rv_capture_stock_meta(const char *vpath, struct rv_rule *dst)
{
	struct path sp;
	char sbuf[RV_SE_CTX_MAX];
	ssize_t n;

	if (rv_kern_path(vpath, 0, &sp) == 0) {
		struct inode *si = d_backing_inode(sp.dentry);

		if (si) {
			if (dst->flags & RV_F_STOCK_TIMES) {
				rv_read_inode_times(si, &dst->stock_atime,
						    &dst->stock_mtime, &dst->stock_ctime);
				dst->has_stock_times = true;
			}
			if (!(dst->flags & RV_F_PRESERVE_DAC) && !dst->override_mode) {
				dst->override_mode = si->i_mode & 07777;
				dst->override_uid = from_kuid(&init_user_ns, si->i_uid);
				dst->override_gid = from_kgid(&init_user_ns, si->i_gid);
			}
			n = rv_vfs_getxattr(sp.dentry, si, "security.selinux",
					    sbuf, sizeof(sbuf) - 1);
			if (n > 0 && n < (ssize_t)sizeof(sbuf)) {
				size_t raw = sbuf[n - 1] ? (size_t)n : (size_t)(n - 1);

				sbuf[raw] = '\0';
				if (rv_selinux_ctx_usable(sbuf)) {
					dst->stock_se_ctx = kmemdup_nul(sbuf, raw, GFP_KERNEL);
					if (dst->stock_se_ctx)
						dst->stock_se_len = (u16)(raw + 1);
				}
			}
		}
		rv_path_put(&sp);
		return;
	}

	/* Target doesn't exist yet on stock -> inherit parent directory's SELinux + times */
	{
		const char *slash = strrchr(vpath, '/');
		char *pbuf;
		size_t plen;

		if (!slash || slash == vpath)
			return;
		plen = (size_t)(slash - vpath);
		pbuf = kmemdup_nul(vpath, plen, GFP_KERNEL);
		if (!pbuf)
			return;
		if (rv_kern_path(pbuf, LOOKUP_FOLLOW, &sp) == 0) {
			struct inode *pi = d_backing_inode(sp.dentry);

			if (pi) {
				if (dst->flags & RV_F_STOCK_TIMES) {
					rv_read_inode_times(pi, &dst->stock_atime,
							    &dst->stock_mtime, &dst->stock_ctime);
					dst->has_stock_times = true;
				}
				n = rv_vfs_getxattr(sp.dentry, pi, "security.selinux",
						    sbuf, sizeof(sbuf) - 1);
				if (n > 0 && n < (ssize_t)sizeof(sbuf)) {
					size_t raw = sbuf[n - 1] ? (size_t)n : (size_t)(n - 1);

					sbuf[raw] = '\0';
					if (rv_selinux_ctx_usable(sbuf)) {
						dst->stock_se_ctx = kmemdup_nul(sbuf, raw, GFP_KERNEL);
						if (dst->stock_se_ctx)
							dst->stock_se_len = (u16)(raw + 1);
					}
				}
			}
			rv_path_put(&sp);
		}
		kfree(pbuf);
	}
}

static void rv_invalidate_target_dentry(const char *vpath)
{
	const char *slash = strrchr(vpath, '/');
	char *pbuf;
	struct path ppath;
	struct dentry *child;

	if (!slash || !slash[1])
		return;
	if (slash == vpath) {
		if (rv_kern_path("/", LOOKUP_FOLLOW, &ppath))
			return;
	} else {
		pbuf = kmemdup_nul(vpath, (size_t)(slash - vpath), GFP_KERNEL);
		if (!pbuf)
			return;
		if (rv_kern_path(pbuf, LOOKUP_FOLLOW, &ppath)) {
			kfree(pbuf);
			return;
		}
		kfree(pbuf);
	}

	child = rv_lookup_one(slash + 1, ppath.dentry, (int)strlen(slash + 1));
	if (!IS_ERR(child)) {
		if (!d_mountpoint(child) && !rv_is_protected_ram_dentry(child))
			d_drop(child);
		dput(child);
	}
	rv_path_put(&ppath);
}

static int rv_ensure_ancestors_locked(struct rv_node *target)
{
	struct rv_node *cur = target;
	char *pbuf;

	pbuf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!pbuf)
		return -ENOMEM;

	while (cur && cur->path_len > 1) {
		const char *slash = strrchr(cur->path, '/');
		u16 plen;
		struct rv_node *parent;
		struct path real_parent;
		int err;

		if (!slash)
			break;
		plen = (slash == cur->path) ? 1 : (u16)(slash - cur->path);
		memcpy(pbuf, cur->path, plen);
		pbuf[plen] = '\0';

		parent = rv_get_or_create_node_locked(pbuf, plen);
		if (IS_ERR(parent)) {
			kfree(pbuf);
			return PTR_ERR(parent);
		}
		if (!cur->parent) {
			cur->parent = parent;
			atomic_inc(&parent->refs);
		}
		err = rv_attach_child_locked(parent, cur);
		if (err) {
			kfree(pbuf);
			return err;
		}

		/* Anchor and hijack the real directory if it exists on stock fs */
		if (rv_kern_path(pbuf, LOOKUP_FOLLOW, &real_parent) == 0) {
			struct inode *pi = d_backing_inode(real_parent.dentry);

			if (pi && S_ISDIR(pi->i_mode)) {
				err = rv_hijack_dir_ops(parent, pi);
				if (err) {
					rv_path_put(&real_parent);
					kfree(pbuf);
					return err;
				}
				if (!parent->pinned_path.dentry) {
					parent->pinned_path = real_parent;
					parent->flags |= RV_NODE_HAS_ANCHOR;
				} else {
					rv_path_put(&real_parent);
				}
				break; /* Existing stock parent hooked — walk complete */
			}
			rv_path_put(&real_parent);
		} else {
			/* Intermediate directory doesn't exist on stock -> mark synthetic virtual dir */
			struct rv_rule_array *existing = rcu_dereference_protected(parent->rules, lockdep_is_held(&rv_mutex));

			if (!existing) {
				struct rv_rule_array *va = kzalloc(sizeof(*va) + sizeof(struct rv_rule), GFP_KERNEL);

				if (!va) {
					kfree(pbuf);
					return -ENOMEM;
				}
				va->count = 1;
				va->rules[0].flags = RV_F_IS_DIR | RV_F_VIRTUAL_DIR;
				va->rules[0].override_uid = RV_OWNER_INHERIT;
				va->rules[0].override_gid = RV_OWNER_INHERIT;
				va->rules[0].d_type = DT_DIR;
				rcu_assign_pointer(parent->rules, va);
			}
		}
		cur = parent;
	}

	kfree(pbuf);
	return 0;
}

static bool rv_same_uid_scope(const struct rv_rule *a, const struct rv_rule *b)
{
	return a->uid_start == b->uid_start && a->uid_end == b->uid_end &&
	       a->deny_start == b->deny_start && a->deny_end == b->deny_end;
}

static int rv_insert_rule_locked(const struct rv_rule_wire *w, const char *vpath,
				 const char *rpath, struct rv_pool_table *pools)
{
	struct rv_node *node;
	struct rv_rule nr;
	struct rv_rule_array *old, *na;
	struct path check_native;
	int i, out = 0, uid_cnt = 0;
	bool replaced = false;
	int err;

	if (!vpath || vpath[0] != '/' || w->vpath_len >= PATH_MAX)
		return -EINVAL;

	memset(&nr, 0, sizeof(nr));
	nr.flags = w->flags;
	nr.uid_start = w->uid_start;
	nr.uid_end = w->uid_end;
	nr.deny_start = w->deny_start;
	nr.deny_end = w->deny_end;
	nr.override_mode = w->mode;
	nr.override_uid = w->uid_owner;
	nr.override_gid = w->gid_owner;
	nr.pool_id = w->pool_id;
	nr.se_ctx_id = w->se_ctx_id;
	nr.mod_tag = w->mod_tag;

	if ((w->flags & RV_F_INLINE_SYMLINK) && !(w->flags & RV_F_WHITEOUT)) {
		if (!w->rpath_len || !rpath || !rpath[0])
			return -EINVAL;
		nr.r_path_str = kmemdup_nul(rpath, w->rpath_len, GFP_KERNEL);
		if (!nr.r_path_str)
			return -ENOMEM;
		nr.pool_id = 0;
		nr.flags |= RV_F_SYMLINK;
		nr.d_type = DT_LNK;
	} else if (!(w->flags & RV_F_WHITEOUT) && w->rpath_len > 0 && rpath && rpath[0]) {
		bool bound_copyup = false;

		/* If copy-up target already exists on disk (e.g. across reboot), bind it directly */
		if ((w->flags & RV_F_COPY_UP) && rv_copyup_dir) {
			char *cu_path = kmalloc(PATH_MAX, GFP_KERNEL);

			if (cu_path) {
				if (rv_build_copyup_path(rv_copyup_dir, vpath, cu_path, PATH_MAX) == 0 &&
				    rv_kern_path(cu_path, LOOKUP_FOLLOW, &nr.r_path) == 0) {
					nr.r_path_str = kstrdup(cu_path, GFP_KERNEL);
					nr.pool_id = 0;
					nr.flags |= RV_F_WRITABLE;
					bound_copyup = true;
				}
				kfree(cu_path);
			}
		}

		if (!bound_copyup) {
			nr.r_path_str = kmemdup_nul(rpath, w->rpath_len, GFP_KERNEL);
			if (!nr.r_path_str)
				return -ENOMEM;

			if (w->pool_id == 0) {
				unsigned int lflags = (w->flags & RV_F_SYMLINK) ? 0 : LOOKUP_FOLLOW;

				err = rv_kern_path(nr.r_path_str, lflags, &nr.r_path);
				if (err) {
					kfree(nr.r_path_str);
					return err;
				}
			} else {
				struct rv_pool *p = (pools && w->pool_id < RV_MAX_POOLS) ?
						    pools->pools[w->pool_id] : NULL;

				if (!p) {
					kfree(nr.r_path_str);
					return -ENOENT;
				}
				err = rv_pool_lookup_rel(p, nr.r_path_str, &nr.r_path);
				if (err) {
					kfree(nr.r_path_str);
					return err;
				}
				rv_pool_get(p);
				nr.pool = p;
			}
		}
		{
			struct inode *ri = d_backing_inode(nr.r_path.dentry);

			if (!ri) {
				rv_path_put(&nr.r_path);
				rv_pool_put(nr.pool);
				kfree(nr.r_path_str);
				return -ENOENT;
			}
			nr.d_type = rv_mode_to_dtype(ri->i_mode);
			if (S_ISDIR(ri->i_mode))
				nr.flags |= RV_F_IS_DIR;
			if (S_ISLNK(ri->i_mode))
				nr.flags |= RV_F_SYMLINK;
		}
	} else if (w->flags & (RV_F_IS_DIR | RV_F_OPAQUE | RV_F_VIRTUAL_DIR)) {
		nr.flags |= RV_F_IS_DIR;
		nr.d_type = DT_DIR;
	} else if (w->flags & RV_F_WHITEOUT) {
		nr.d_type = DT_UNKNOWN;
	}

	if (!(nr.flags & RV_F_WHITEOUT))
		rv_capture_stock_meta(vpath, &nr);

	node = rv_get_or_create_node_locked(vpath, w->vpath_len);
	if (IS_ERR(node)) {
		if (nr.r_path.dentry)
			rv_path_put(&nr.r_path);
		rv_pool_put(nr.pool);
		kfree(nr.r_path_str);
		kfree(nr.stock_se_ctx);
		return PTR_ERR(node);
	}

	/* Detect whether target already exists natively on stock filesystem */
	if (rv_kern_path(vpath, 0, &check_native) == 0) {
		struct inode *ci = d_backing_inode(check_native.dentry);

		if (ci) {
			if (S_ISREG(ci->i_mode))
				node->flags |= RV_NODE_NATIVE_FILE;
			/* Clone exact stock st_ino when RV_F_SPOOF_STOCK_INO is set */
			if ((nr.flags & RV_F_SPOOF_STOCK_INO) && ci->i_ino)
				node->v_ino = ci->i_ino;
		}
		/* If this is an opaque rule targeting an existing stock dir, hook that dir too! */
		if (ci && S_ISDIR(ci->i_mode) && (nr.flags & RV_F_OPAQUE)) {
			if (!rv_is_ram_sb(check_native.dentry->d_sb))
				rv_shrink_dcache_parent(check_native.dentry);
			err = rv_hijack_dir_ops(node, ci);
			if (!err && !node->pinned_path.dentry) {
				node->pinned_path = check_native;
				node->flags |= RV_NODE_HAS_ANCHOR;
				check_native.dentry = NULL;
			}
		}
		if (check_native.dentry)
			rv_path_put(&check_native);
	}

	if (nr.flags & RV_F_OPAQUE)
		node->flags |= RV_NODE_HAS_OPAQUE;

	old = rcu_dereference_protected(node->rules, lockdep_is_held(&rv_mutex));
	{
		int old_cnt = old ? old->count : 0;

		na = kzalloc(sizeof(*na) + (size_t)(old_cnt + 1) * sizeof(struct rv_rule), GFP_KERNEL);
		if (!na) {
			if (nr.r_path.dentry)
				rv_path_put(&nr.r_path);
			rv_pool_put(nr.pool);
			kfree(nr.r_path_str);
			kfree(nr.stock_se_ctx);
			return -ENOMEM;
		}

		for (i = 0; i < old_cnt; i++) {
			if (!replaced && rv_same_uid_scope(&old->rules[i], &nr)) {
				na->rules[out++] = nr;
				replaced = true;
			} else {
				/* Shallow-clone surviving rule (bump refs!) */
				struct rv_rule c = old->rules[i];

				if (c.r_path.dentry) {
					c.r_path.mnt = rv_mntget(c.r_path.mnt);
					dget(c.r_path.dentry);
				}
				if (c.pool)
					rv_pool_get(c.pool);
				c.r_path_str = c.r_path_str ? kstrdup(c.r_path_str, GFP_KERNEL) : NULL;
				c.stock_se_ctx = (c.stock_se_ctx && c.stock_se_len) ?
					kmemdup(c.stock_se_ctx, c.stock_se_len, GFP_KERNEL) : NULL;
				na->rules[out++] = c;
			}
		}
		if (!replaced)
			na->rules[out++] = nr;
		na->count = out;

		/* Sort: global rule (uid_start==0 && uid_end==0) first, then ascending uid_start */
		for (i = 1; i < na->count; i++) {
			struct rv_rule key = na->rules[i];
			int j = i - 1;

			while (j >= 0 && na->rules[j].uid_start > key.uid_start) {
				na->rules[j + 1] = na->rules[j];
				j--;
			}
			na->rules[j + 1] = key;
		}
		for (i = 0; i < na->count; i++) {
			if (na->rules[i].uid_start || na->rules[i].uid_end)
				uid_cnt++;
		}
		na->uid_count = uid_cnt;
	}

	rcu_assign_pointer(node->rules, na);
	rv_retire_rule_array(old);

	err = rv_ensure_ancestors_locked(node);
	if (err)
		return err;

	if (node->parent)
		rv_recompute_dir_counters_locked(node->parent);
	rv_invalidate_target_dentry(vpath);
	return 0;
}

static bool rv_del_matches(const struct rv_node *node, const struct rv_rule *r,
			   const struct rv_del_wire *dw, const char *vpath)
{
	if (dw->flags & RV_DEL_BY_TAG)
		return r->mod_tag == dw->mod_tag;
	if (dw->flags & RV_DEL_PREFIX) {
		if (!vpath || !dw->vpath_len)
			return false;
		if (node->path_len < dw->vpath_len)
			return false;
		return !memcmp(node->path, vpath, dw->vpath_len) &&
		       (node->path_len == dw->vpath_len || node->path[dw->vpath_len] == '/');
	}
	/* RV_DEL_EXACT */
	if (!vpath || node->path_len != dw->vpath_len || memcmp(node->path, vpath, dw->vpath_len))
		return false;
	return r->uid_start == dw->uid_start && r->uid_end == dw->uid_end &&
	       r->deny_start == dw->deny_start && r->deny_end == dw->deny_end;
}

static void rv_apply_del_locked(const struct rv_del_wire *dw, const char *vpath)
{
	struct rv_node *node;
	struct hlist_node *tmp;
	int bkt;

	hash_for_each_safe(rv_nodes_ht, bkt, tmp, node, ht_node) {
		struct rv_rule_array *old = rcu_dereference_protected(node->rules, lockdep_is_held(&rv_mutex));
		int i, keep = 0;

		if (!old || !old->count)
			continue;
		for (i = 0; i < old->count; i++) {
			if (!rv_del_matches(node, &old->rules[i], dw, vpath))
				keep++;
		}
		if (keep == old->count)
			continue;

		if (keep == 0) {
			rcu_assign_pointer(node->rules, NULL);
			node->flags &= ~RV_NODE_HAS_OPAQUE;
		} else {
			struct rv_rule_array *na = kzalloc(sizeof(*na) + (size_t)keep * sizeof(struct rv_rule), GFP_KERNEL);

			if (na) {
				int out = 0, uid_cnt = 0;
				bool any_opq = false;

				for (i = 0; i < old->count; i++) {
					struct rv_rule c;

					if (rv_del_matches(node, &old->rules[i], dw, vpath))
						continue;
					c = old->rules[i];
					if (c.r_path.dentry) {
						c.r_path.mnt = rv_mntget(c.r_path.mnt);
						dget(c.r_path.dentry);
					}
					if (c.pool)
						rv_pool_get(c.pool);
					c.r_path_str = c.r_path_str ? kstrdup(c.r_path_str, GFP_KERNEL) : NULL;
					c.stock_se_ctx = (c.stock_se_ctx && c.stock_se_len) ?
						kmemdup(c.stock_se_ctx, c.stock_se_len, GFP_KERNEL) : NULL;
					if (c.flags & RV_F_OPAQUE)
						any_opq = true;
					if (c.uid_start || c.uid_end)
						uid_cnt++;
					na->rules[out++] = c;
				}
				na->count = out;
				na->uid_count = uid_cnt;
				if (!any_opq)
					node->flags &= ~RV_NODE_HAS_OPAQUE;
				rcu_assign_pointer(node->rules, na);
			}
		}
		rv_retire_rule_array(old);
		if (node->parent)
			rv_recompute_dir_counters_locked(node->parent);
		rv_invalidate_target_dentry(node->path);
	}
}

static void rv_prune_empty_nodes_locked(void)
{
	bool progress = true;
	struct rv_node *node;
	struct hlist_node *tmp;
	int bkt;

	while (progress) {
		progress = false;
		hash_for_each_safe(rv_nodes_ht, bkt, tmp, node, ht_node) {
			struct rv_rule_array *ra = rcu_dereference_protected(node->rules, lockdep_is_held(&rv_mutex));
			struct rv_child_array *ca = rcu_dereference_protected(node->children, lockdep_is_held(&rv_mutex));

			if (ca && ca->count > 0)
				continue;
			if (ra && ra->count > 0) {
				/* Drop orphan synthetic virtual dirs with no children */
				if (ra->count == 1 && (ra->rules[0].flags & RV_F_VIRTUAL_DIR)) {
					rcu_assign_pointer(node->rules, NULL);
					rv_retire_rule_array(ra);
				} else {
					continue;
				}
			}
			hash_del(&node->ht_node);
			if (node->parent)
				rv_detach_child_locked(node->parent, node);
			/* Break inode->i_op(ops->node) <-> node->pinned_path ref cycle cleanly */
			if (node->pinned_path.dentry) {
				struct inode *pi = d_backing_inode(node->pinned_path.dentry);

				if (pi)
					rv_destroy_hijacked_inode(pi);
				rv_path_put(&node->pinned_path);
				node->pinned_path.dentry = NULL;
				node->pinned_path.mnt = NULL;
				node->flags &= ~RV_NODE_HAS_ANCHOR;
			}
			rv_node_put(node);
			progress = true;
		}
	}
}

static void rv_recount_stats_locked(void)
{
	struct rv_node *node;
	int bkt;
	u32 rules = 0, opq = 0;

	hash_for_each(rv_nodes_ht, bkt, node, ht_node) {
		struct rv_rule_array *ra = rcu_dereference_protected(node->rules, lockdep_is_held(&rv_mutex));
		int i;

		if (!ra)
			continue;
		for (i = 0; i < ra->count; i++) {
			if (ra->rules[i].flags & RV_F_VIRTUAL_DIR)
				continue;
			rules++;
			if (ra->rules[i].flags & RV_F_OPAQUE)
				opq++;
		}
	}
	rv_total_rules = rules;
	rv_total_opaque = opq;
}

static void rv_clear_rules_locked(void)
{
	struct rv_node *node;
	struct hlist_node *tmp;
	int bkt;

	hash_for_each_safe(rv_nodes_ht, bkt, tmp, node, ht_node) {
		struct rv_rule_array *ra = rcu_dereference_protected(node->rules, lockdep_is_held(&rv_mutex));

		rcu_assign_pointer(node->rules, NULL);
		node->flags &= ~RV_NODE_HAS_OPAQUE;
		rv_retire_rule_array(ra);
		rv_invalidate_target_dentry(node->path);
	}
	rv_prune_empty_nodes_locked();
	rv_tag_stats_reset();
	rv_recount_stats_locked();
}

int rv_vfs_apply_tx_locked(struct rv_tx_state *tx)
{
	struct rv_pool_table *target_pools = NULL;
	struct rv_pool_table *old_pools = rcu_dereference_protected(rv_active_pools, lockdep_is_held(&rv_mutex));
	struct rv_se_table *old_se = rcu_dereference_protected(rv_active_se_table, lockdep_is_held(&rv_mutex));
	struct rv_tx_del_op *dop;
	struct rv_tx_rule_op *rop;
	u32 i, loop_cnt = 0;
	int err = 0;

	/* 1) Prepare active pool table */
	if (tx->pools_touched && tx->staged_pools) {
		target_pools = tx->staged_pools;
		for (i = 1; i < RV_MAX_POOLS; i++) {
			if (target_pools->pools[i] && target_pools->pools[i]->is_loop) {
				rv_stealth_track_pool(target_pools->pools[i]);
				loop_cnt++;
			}
		}
		target_pools->loop_count = loop_cnt;
		rv_stealth_sync_loop_probes_locked(loop_cnt);
		rcu_assign_pointer(rv_active_pools, target_pools);
		tx->staged_pools = NULL;
		if (old_pools)
			rv_pool_table_free_rcu(old_pools);
	} else {
		target_pools = old_pools;
	}

	/* 2) Publish SELinux interned context table */
	if (tx->se_table_touched && tx->staged_se_table) {
		rcu_assign_pointer(rv_active_se_table, tx->staged_se_table);
		tx->staged_se_table = NULL;
		if (old_se)
			rv_se_table_free_rcu(old_se);
	}

	/* 3) Apply optional SELinux AVC rules (0 rules = disarm probe cleanly) */
	if (tx->avc_touched) {
		err = rv_stealth_apply_avc_locked(tx->staged_avc, tx->staged_avc_count);
		if (err)
			return err;
	}

	/* 4) Full replace or delta deletions */
	if (tx->tx_flags & RV_TX_FULL_REPLACE) {
		rv_clear_rules_locked();
	} else {
		list_for_each_entry(dop, &tx->del_ops, list)
			rv_apply_del_locked(&dop->wire, dop->vpath);
	}

	/* 5) Apply rule additions */
	list_for_each_entry(rop, &tx->add_ops, list) {
		int rerr = rv_insert_rule_locked(&rop->wire, rop->vpath, rop->rpath, target_pools);

		if (rerr) {
			rv_warn("tx rule %s (pool=%u) failed: %d\n",
				rop->vpath, rop->wire.pool_id, rerr);
			if (!err)
				err = rerr;
		}
	}

	/* 6) Prune orphans, bump atomic epoch, recount */
	rv_prune_empty_nodes_locked();
	rv_recount_stats_locked();
	atomic64_inc(&rv_epoch);
	return err;
}

void rv_vfs_clear_locked(u32 clear_flags)
{
	if (clear_flags & RV_CLEAR_RULES) {
		rv_clear_rules_locked();
		atomic64_inc(&rv_epoch);
	}
	if (clear_flags & RV_CLEAR_UIDS)
		rv_uid_clear_locked();
	if (clear_flags & RV_CLEAR_SE_AVC)
		rv_stealth_clear_avc_locked();
	if (clear_flags & RV_CLEAR_POOLS) {
		struct rv_pool_table *old_p = rcu_dereference_protected(rv_active_pools, lockdep_is_held(&rv_mutex));

		RCU_INIT_POINTER(rv_active_pools, NULL);
		rv_stealth_sync_loop_probes_locked(0);
		if (old_p)
			rv_pool_table_free_rcu(old_p);
	}
	if (clear_flags & RV_CLEAR_DETACH_SB) {
		bool can_unhook = true;

#ifdef MODULE
		if (rv_mod_refcount() > 0) {
			rv_warn("detach_sb: module refcnt=%d, detaching dentries only\n",
				rv_mod_refcount());
			can_unhook = false;
		}
#endif
		rv_restore_superblocks_locked(can_unhook);
	}
}

int rv_vfs_list_rules_locked(void *buf, size_t avail, u32 cursor,
			     u32 *out_written, u32 *out_next)
{
	char *p = buf;
	char *end = p + avail;
	struct rv_node *node;
	int bkt;
	u32 idx = 0;
	u32 next_cursor = ~0U;

	hash_for_each(rv_nodes_ht, bkt, node, ht_node) {
		struct rv_rule_array *ra = rcu_dereference_protected(node->rules, lockdep_is_held(&rv_mutex));
		int i;

		if (!ra)
			continue;
		for (i = 0; i < ra->count; i++) {
			struct rv_rule *r = &ra->rules[i];
			struct rv_rule_wire w;
			u16 rlen;
			size_t need;

			if (r->flags & RV_F_VIRTUAL_DIR)
				continue;
			if (idx < cursor) {
				idx++;
				continue;
			}
			rlen = r->r_path_str ? (u16)strlen(r->r_path_str) : 0;
			need = sizeof(w) + node->path_len + rlen;
			if ((size_t)(end - p) < need) {
				next_cursor = idx;
				goto out;
			}
			memset(&w, 0, sizeof(w));
			w.flags = r->flags;
			w.uid_start = r->uid_start;
			w.uid_end = r->uid_end;
			w.deny_start = r->deny_start;
			w.deny_end = r->deny_end;
			w.mode = r->override_mode;
			w.uid_owner = r->override_uid;
			w.gid_owner = r->override_gid;
			w.pool_id = r->pool_id;
			w.se_ctx_id = r->se_ctx_id;
			w.mod_tag = r->mod_tag;
			w.vpath_len = node->path_len;
			w.rpath_len = rlen;

			memcpy(p, &w, sizeof(w));
			p += sizeof(w);
			memcpy(p, node->path, node->path_len);
			p += node->path_len;
			if (rlen) {
				memcpy(p, r->r_path_str, rlen);
				p += rlen;
			}
			idx++;
		}
	}

out:
	*out_written = (u32)(p - (char *)buf);
	*out_next = next_cursor;
	return 0;
}

int rv_vfs_list_pools_locked(void *buf, size_t avail, u32 *out_written)
{
	struct rv_pool_table *tbl = rcu_dereference_protected(rv_active_pools, lockdep_is_held(&rv_mutex));
	u32 refs[RV_MAX_POOLS];
	struct rv_node *node;
	int bkt;
	u32 i;
	char *p = buf;
	char *end = p + avail;

	memset(refs, 0, sizeof(refs));
	hash_for_each(rv_nodes_ht, bkt, node, ht_node) {
		struct rv_rule_array *ra = rcu_dereference_protected(node->rules, lockdep_is_held(&rv_mutex));
		int j;

		if (!ra)
			continue;
		for (j = 0; j < ra->count; j++) {
			u16 pid = ra->rules[j].pool_id;

			if (pid > 0 && pid < RV_MAX_POOLS)
				refs[pid]++;
		}
	}

	if (tbl) {
		for (i = 1; i < RV_MAX_POOLS; i++) {
			struct rv_pool *pool = tbl->pools[i];
			struct rv_pool_info_wire w;

			if (!pool)
				continue;
			if ((size_t)(end - p) < sizeof(w))
				break;
			memset(&w, 0, sizeof(w));
			w.pool_id = pool->pool_id;
			w.flags = pool->flags;
			w.rule_refs = refs[i];
			w.is_loop = pool->is_loop ? 1U : 0U;
			w.fs_magic = pool->hidden_sb ? (u32)pool->hidden_sb->s_magic : 0U;
			memcpy(p, &w, sizeof(w));
			p += sizeof(w);
		}
	}
	*out_written = (u32)(p - (char *)buf);
	return 0;
}

int rv_vfs_stats_by_tag_locked(void *buf, size_t avail, u32 *out_written)
{
	struct rv_tag_stat_wire *items;
	u32 n_items = 0, i;
	struct rv_node *node;
	int bkt;
	char *p = buf;
	char *end = p + avail;

	items = kcalloc(RV_MAX_TAG_SLOTS, sizeof(*items), GFP_KERNEL);
	if (!items)
		return -ENOMEM;

	/* Seed with any tags that already recorded traffic */
	for (i = 0; i < RV_MAX_TAG_SLOTS; i++) {
		int t = atomic_read(&rv_tag_slots[i].tag);

		if (t > 0 && n_items < RV_MAX_TAG_SLOTS) {
			items[n_items].mod_tag = (u16)t;
			items[n_items].hits_lookup = (u64)atomic64_read(&rv_tag_slots[i].hits_lookup);
			items[n_items].hits_open = (u64)atomic64_read(&rv_tag_slots[i].hits_open);
			n_items++;
		}
	}

	/* Count active rules per tag */
	hash_for_each(rv_nodes_ht, bkt, node, ht_node) {
		struct rv_rule_array *ra = rcu_dereference_protected(node->rules, lockdep_is_held(&rv_mutex));
		int j;

		if (!ra)
			continue;
		for (j = 0; j < ra->count; j++) {
			u16 tag = ra->rules[j].mod_tag;
			bool found = false;

			if (!tag || (ra->rules[j].flags & RV_F_VIRTUAL_DIR))
				continue;
			for (i = 0; i < n_items; i++) {
				if (items[i].mod_tag == tag) {
					items[i].rule_count++;
					found = true;
					break;
				}
			}
			if (!found && n_items < RV_MAX_TAG_SLOTS) {
				items[n_items].mod_tag = tag;
				items[n_items].rule_count = 1;
				n_items++;
			}
		}
	}

	for (i = 0; i < n_items; i++) {
		if ((size_t)(end - p) < sizeof(items[i]))
			break;
		memcpy(p, &items[i], sizeof(items[i]));
		p += sizeof(items[i]);
	}
	kfree(items);
	*out_written = (u32)(p - (char *)buf);
	return 0;
}

void rv_vfs_get_counts_locked(u32 *out_rules, u32 *out_opaque)
{
	*out_rules = rv_total_rules;
	*out_opaque = rv_total_opaque;
}

int rv_vfs_init(void)
{
	hash_init(rv_nodes_ht);
	return 0;
}

void rv_vfs_exit(void)
{
	mutex_lock(&rv_mutex);
	rv_vfs_clear_locked(RV_CLEAR_RULES | RV_CLEAR_UIDS | RV_CLEAR_POOLS |
			    RV_CLEAR_SE_AVC | RV_CLEAR_DETACH_SB);
	mutex_unlock(&rv_mutex);

	rv_drain_inflight();
	if (rv_wq)
		flush_workqueue(rv_wq);
	rcu_barrier();
	while (atomic_read(&rv_pending_reclaims) > 0) {
		if (rv_wq)
			flush_workqueue(rv_wq);
		rcu_barrier();
	}
}
