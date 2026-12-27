/* SPDX-License-Identifier: GPL-2.0 */
/*
 * RequiemVFS Internal Kernel Header
 * Unified build for Tier 0A (CONFIG_REQUIEM_VFS=y) and Tier 0B (CONFIG_REQUIEM_VFS=m).
 * Supports Linux GKI 5.10 through 6.18+ (arm64, x86_64, arm, riscv64).
 */
#ifndef _REQUIEM_VFS_INTERNAL_H
#define _REQUIEM_VFS_INTERNAL_H

#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/types.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/namei.h>
#include <linux/cred.h>
#include <linux/xattr.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/highmem.h>
#include <linux/uio.h>
#include <linux/uaccess.h>
#include <linux/magic.h>
#include <linux/exportfs.h>
#include <linux/mount.h>
#include <linux/rcupdate.h>
#include <linux/list.h>
#include <linux/hashtable.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <linux/atomic.h>
#include <linux/percpu.h>
#include <linux/jump_label.h>
#include <linux/key-type.h>
#include <linux/random.h>
#include <linux/string.h>
#include <linux/err.h>
#include <linux/limits.h>
#include <linux/compiler.h>
#include <linux/delayed_call.h>
#include <linux/seq_file.h>
#include <linux/blkdev.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 18, 0)
#include <linux/genhd.h>
#endif
#include <linux/major.h>
#include <linux/delay.h>
#include <linux/jiffies.h>
#include <linux/notifier.h>
#include <linux/compat.h>
#include <asm/ioctls.h>

#ifdef CONFIG_KPROBES
#include <linux/kprobes.h>
#endif
#if (!defined(MODULE) || !defined(CONFIG_KPROBES)) && LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
#include <linux/panic_notifier.h>
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
#include <linux/fscrypt.h>
#endif
#include <uapi/linux/loop.h>

#include "reqvfs_uapi.h"

#ifndef EROFS_SUPER_MAGIC_V1
#define EROFS_SUPER_MAGIC_V1 0xE0F5E1E2
#endif

#ifndef __nocfi
#define __nocfi
#endif

#ifndef __no_sanitize_undefined
#define __no_sanitize_undefined
#endif

#ifndef for_each_alias
#define for_each_alias(dentry, inode) \
	hlist_for_each_entry(dentry, &(inode)->i_dentry, d_u.d_alias)
#endif

#ifndef DCACHE_DONTCACHE
#define DCACHE_DONTCACHE 0
#endif

#ifndef S_VERITY
#define S_VERITY 0
#endif

#ifndef IS_ENCRYPTED
#define IS_ENCRYPTED(inode) false
#endif

/* Logging */
#ifdef CONFIG_REQUIEM_VFS_DEBUG
#define rv_dbg(fmt, ...)  pr_info("requiemvfs: [DBG] " fmt, ##__VA_ARGS__)
#else
#define rv_dbg(fmt, ...)  do { } while (0)
#endif
#define rv_info(fmt, ...) pr_info("requiemvfs: " fmt, ##__VA_ARGS__)
#define rv_warn(fmt, ...) pr_warn("requiemvfs: [WARN] " fmt, ##__VA_ARGS__)
#define rv_err(fmt, ...)  pr_err("requiemvfs: [ERR] " fmt, ##__VA_ARGS__)

/* --- Kernel version compatibility macros (5.10 .. 6.18+) --- */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
#define RV_IDMAP_ARG          struct mnt_idmap *idmap,
#define RV_IDMAP_CALL         idmap,
#define RV_IDMAP_PATH(path)   mnt_idmap((path).mnt),
#define rv_inode_permission(inode, mask) inode_permission(&nop_mnt_idmap, inode, mask)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
#define RV_IDMAP_ARG          struct user_namespace *mnt_userns,
#define RV_IDMAP_CALL         mnt_userns,
#define RV_IDMAP_PATH(path)   mnt_user_ns((path).mnt),
#define rv_inode_permission(inode, mask) inode_permission(&init_user_ns, inode, mask)
#else
#define RV_IDMAP_ARG
#define RV_IDMAP_CALL
#define RV_IDMAP_PATH(path)
#define rv_inode_permission(inode, mask) inode_permission(inode, mask)
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
#define RV_ACTOR_RET      bool
#define RV_ACTOR_CONTINUE true
#else
#define RV_ACTOR_RET      int
#define RV_ACTOR_CONTINUE 0
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
#define rv_inode_is_new(inode) (inode_state_read_once(inode) & I_NEW)
#else
#define rv_inode_is_new(inode) ((inode)->i_state & I_NEW)
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 12, 0) && LINUX_VERSION_CODE >= KERNEL_VERSION(5, 2, 0)
#define RV_XATTR_FLAGS_ARG , int flags
#define RV_XATTR_FLAGS_VAL , flags
#else
#define RV_XATTR_FLAGS_ARG
#define RV_XATTR_FLAGS_VAL
#endif

/* --- Dynamic KMI-safe symbol resolution (shared by LKM & optional built-in hooks) --- */
struct rv_syms {
	unsigned long (*kallsyms_lookup_name)(const char *name);
	int (*kern_path)(const char *name, unsigned int flags, struct path *path);
	struct file *(*dentry_open)(const struct path *path, int flags, const struct cred *cred);
	void (*path_put)(const struct path *path);
	struct vfsmount *(*mntget)(struct vfsmount *mnt);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
	struct dentry *(*lookup_one_unlocked)(struct mnt_idmap *idmap, struct qstr *last,
					      struct dentry *base);
#else
	struct dentry *(*lookup_one_len_unlocked)(const char *name, struct dentry *base, int len);
#endif
	int (*generic_ro_mmap)(struct file *file, struct vm_area_struct *vma);
	int (*generic_rw_mmap)(struct file *file, struct vm_area_struct *vma);
	ssize_t (*vfs_getxattr)(struct dentry *dentry, struct inode *inode,
				const char *name, void *value, size_t size RV_XATTR_FLAGS_ARG);
	int (*vfs_setxattr)(RV_IDMAP_ARG struct dentry *dentry, const char *name,
			    const void *value, size_t size, int flags);
	int (*vfs_removexattr)(RV_IDMAP_ARG struct dentry *dentry, const char *name);
	void (*shrink_dcache_parent)(struct dentry *parent);
	struct file *(*filp_open)(const char *filename, int flags, umode_t mode);
	int (*filp_close)(struct file *filp, fl_owner_t id);
	ssize_t (*kernel_read)(struct file *file, void *buf, size_t count, loff_t *pos);
	ssize_t (*kernel_write)(struct file *file, const void *buf, size_t count, loff_t *pos);
	void (*erofs_unregister_sysfs)(struct super_block *sb);
	struct atomic_notifier_head *panic_notifier_list;
	int (*atomic_notifier_reg)(struct atomic_notifier_head *nh, struct notifier_block *nb);
	int (*atomic_notifier_unreg)(struct atomic_notifier_head *nh, struct notifier_block *nb);
	int (*module_refcount)(struct module *mod);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
	int (*sec_sid_to_ctx)(u32 sid, char **scontext, u32 *scontext_len);
	int (*sec_ctx_to_sid)(const char *scontext, u32 scontext_len, u32 *out_sid, gfp_t gfp);
	int (*avc_ss_reset)(u32 seqno);
	u32 (*avc_policy_seqno)(void);
#else
	int (*sec_sid_to_ctx)(void *state, u32 sid, char **scontext, u32 *scontext_len);
	int (*sec_ctx_to_sid)(void *state, const char *scontext, u32 scontext_len,
			      u32 *out_sid, gfp_t gfp);
	int (*avc_ss_reset)(void *avc, u32 seqno);
	u32 (*avc_policy_seqno)(void *state);
	void *selinux_state;
	void *selinux_avc;
#endif
	/* NoMount conflict detection pointers */
	const void *nm_put_super;
	const void *nm_drop_inode;
	const void *nm_evict_inode;
};

extern struct rv_syms rv_sym;
extern struct mutex rv_mutex;
extern struct workqueue_struct *rv_wq;
extern u64 rv_name_salt;
extern atomic64_t rv_epoch;
extern atomic64_t rv_hits_lookup;
extern atomic64_t rv_hits_open;
extern bool rv_shutting_down;
extern char *rv_copyup_dir;
extern const struct cred *rv_copyup_cred;

int rv_resolve_symbols(void);
void rv_refresh_nomount_syms(void);

int rv_kern_path(const char *name, unsigned int flags, struct path *path);
struct file *rv_dentry_open(const struct path *path, int flags, const struct cred *cred);
void rv_path_put(const struct path *path);
struct vfsmount *rv_mntget(struct vfsmount *mnt);
struct dentry *rv_lookup_one(const char *name, struct dentry *base, int len);
ssize_t rv_vfs_getxattr(struct dentry *dentry, struct inode *inode,
			const char *name, void *value, size_t size);
int rv_vfs_setxattr(RV_IDMAP_ARG struct dentry *dentry, const char *name,
		    const void *value, size_t size, int flags);
int rv_vfs_removexattr(RV_IDMAP_ARG struct dentry *dentry, const char *name);
void rv_shrink_dcache_parent(struct dentry *parent);
struct file *rv_filp_open(const char *filename, int flags, umode_t mode);
int rv_filp_close(struct file *filp, fl_owner_t id);
ssize_t rv_kernel_read(struct file *file, void *buf, size_t count, loff_t *pos);
ssize_t rv_kernel_write(struct file *file, const void *buf, size_t count, loff_t *pos);
bool rv_copyup_ready_locked(void);
int rv_set_copyup_dir_locked(const char *dir, size_t len);

static inline const char *rv_xattr_full_name(const struct xattr_handler *handler,
					     const char *name)
{
	if (!handler)
		return name;
	if (handler->prefix)
		return name ? (name - strlen(handler->prefix)) : handler->prefix;
	return handler->name ? handler->name : name;
}
int rv_generic_mmap(struct file *file, struct vm_area_struct *vma, bool writable);
void rv_erofs_unregister_sysfs(struct super_block *sb);
int rv_mod_refcount(void);

int rv_sec_sid_to_ctx(u32 sid, char **scontext, u32 *scontext_len);
int rv_sec_ctx_to_sid(const char *scontext, u32 *out_sid, gfp_t gfp);
void rv_se_flush_avc(void);

/* --- Per-CPU lock-free inflight tracking (zero cache-line bouncing) --- */
DECLARE_PER_CPU(atomic_t, rv_inflight_pcpu);

static __always_inline void rv_inflight_enter(void)
{
	preempt_disable();
	atomic_inc(this_cpu_ptr(&rv_inflight_pcpu));
	preempt_enable();
}

static __always_inline void rv_inflight_exit(void)
{
	preempt_disable();
	atomic_dec(this_cpu_ptr(&rv_inflight_pcpu));
	preempt_enable();
}

long rv_inflight_sum(void);
void rv_drain_inflight(void);

/* --- Detached EROFS / Image Pool subsystem (reqvfs_pool.c) --- */
struct rv_pool {
	struct kref ref;
	u16 pool_id;
	u16 flags;
	struct path root_path;
	/* Stealth handles extracted automatically if backed by loop bdev */
	struct vfsmount *hidden_mnt;
	struct super_block *hidden_sb;
	struct block_device *hidden_bdev;
	struct gendisk *hidden_disk;
	struct device *hidden_dev;
	void *hidden_lo;
	bool is_loop;
	struct list_head hidden_node;
	bool hidden_tracked;
	struct rcu_head rcu;
};

struct rv_pool_table {
	struct rv_pool *pools[RV_MAX_POOLS];
	u32 count;
	u32 loop_count;
	struct rcu_head rcu;
};

extern struct rv_pool_table __rcu *rv_active_pools;

struct rv_pool *rv_pool_create_from_fd(u16 pool_id, u16 flags, int fd);
void rv_pool_get(struct rv_pool *p);
void rv_pool_put(struct rv_pool *p);
int rv_pool_lookup_rel(struct rv_pool *pool, const char *rel, struct path *out);
void rv_pool_table_free_rcu(struct rv_pool_table *tbl);
u32 rv_pool_active_count(void);

/* --- SELinux context string table (per-epoch RCU) --- */
struct rv_se_table {
	char *ctx[RV_MAX_SE_CTX];
	u16 len[RV_MAX_SE_CTX];
	u32 count;
	struct rcu_head rcu;
};

extern struct rv_se_table __rcu *rv_active_se_table;
void rv_se_table_free_rcu(struct rv_se_table *tbl);
const char *rv_se_table_lookup_rcu(u16 ctx_id, u16 *out_len);

/* --- UID isolation & Bloom filter (reqvfs_uid.c) --- */
#define RV_UID_BLOOM_WORDS 16 /* 1024 bits */

struct rv_uid_array {
	struct rcu_head rcu;
	u32 count;
	u64 bloom[RV_UID_BLOOM_WORDS];
	uid_t uids[];
};

extern struct static_key_false rv_uid_check_key;
extern bool rv_block_isolated_uids;

static __always_inline bool rv_uid_bloom_test(const struct rv_uid_array *arr, uid_t uid)
{
	return !!(arr->bloom[(uid >> 6) & (RV_UID_BLOOM_WORDS - 1)] & (1ULL << (uid & 63)));
}

bool rv_is_uid_blocked_rcu(uid_t uid);
bool rv_is_uid_blocked(uid_t uid);
int rv_uid_add_locked(uid_t uid);
int rv_uid_del_locked(uid_t uid);
int rv_uid_set_batch_locked(const u32 *uids, u32 count);
void rv_uid_clear_locked(void);
u32 rv_uid_count_locked(void);
int rv_uid_list_copy(u32 *dst, u32 max_items, u32 start_idx, u32 *out_written, u32 *out_next);
void rv_uid_set_isolated(bool block);

/* --- VFS node, rule, and transaction engine (reqvfs_vfs.c) --- */
#define RV_NODE_HT_BITS 10

/* Internal node flags */
#define RV_NODE_NATIVE_FILE (1U << 0)
#define RV_NODE_HAS_ANCHOR  (1U << 1)
#define RV_NODE_HAS_OPAQUE  (1U << 2)

struct rv_node;

struct rv_rule {
	struct path r_path;
	struct rv_pool *pool;     /* NULL if host path (pool_id == 0) */
	char *r_path_str;         /* Stored for exact RV_CMD_LIST_RULES read-back */
	char *stock_se_ctx;       /* Auto-inherited SELinux context from stock target/parent */
	u16 stock_se_len;
	u16 pool_id;
	u16 se_ctx_id;
	u16 mod_tag;
	u32 flags;
	u32 uid_start;
	u32 uid_end;
	u32 deny_start;
	u32 deny_end;
	u32 override_mode;        /* 0 = inherit */
	u32 override_uid;         /* RV_OWNER_INHERIT = inherit */
	u32 override_gid;         /* RV_OWNER_INHERIT = inherit */
	struct timespec64 stock_atime;
	struct timespec64 stock_mtime;
	struct timespec64 stock_ctime;
	bool has_stock_times;
	u8 d_type;
};

struct rv_rule_array {
	struct rcu_head rcu;
	int count;
	int uid_count;
	struct rv_rule rules[];
};

struct rv_child {
	struct rv_node *node;
	u32 hash;
};

struct rv_child_array {
	struct rcu_head rcu;
	int count;
	u16 bucket_slots;
	u32 starts[] __aligned(4);
};

struct rv_node {
	struct rv_rule_array __rcu *rules;
	struct rv_child_array __rcu *children;
	struct rv_node *parent;
	struct path pinned_path;
	unsigned long v_ino;
	int readdir_count;
	u32 path_hash;
	u16 path_len;
	u16 name_len;
	u8 flags;
	u8 needs_proxy_count;
	atomic_t refs;
	union {
		struct hlist_node ht_node;
		struct rcu_head rcu;
	};
	char path[];
};

#define rv_node_name(node) ((node)->path + (node)->path_len - (node)->name_len)

/* Staged userspace-supplied transaction operations */
struct rv_tx_rule_op {
	struct list_head list;
	struct rv_rule_wire wire;
	char *vpath;
	char *rpath;
};

struct rv_tx_del_op {
	struct list_head list;
	struct rv_del_wire wire;
	char *vpath;
};

struct rv_tx_state {
	u32 tx_id;
	u32 tx_flags;
	struct rv_pool_table *staged_pools;
	bool pools_touched;
	struct rv_se_table *staged_se_table;
	bool se_table_touched;
	struct rv_se_avc_wire *staged_avc;
	u32 staged_avc_count;
	bool avc_touched;
	struct list_head del_ops;
	struct list_head add_ops;
	u32 add_count;
	u32 del_count;
};

/* VFS API called by reqvfs_main.c */
int rv_vfs_init(void);
void rv_vfs_exit(void);
int rv_vfs_apply_tx_locked(struct rv_tx_state *tx);
void rv_vfs_clear_locked(u32 clear_flags);
int rv_vfs_list_rules_locked(void *buf, size_t avail, u32 cursor,
			     u32 *out_written, u32 *out_next);
int rv_vfs_list_pools_locked(void *buf, size_t avail, u32 *out_written);
int rv_vfs_stats_by_tag_locked(void *buf, size_t avail, u32 *out_written);
void rv_vfs_get_counts_locked(u32 *out_rules, u32 *out_opaque);

/* --- Stealth, SELinux AVC & Panic Notifier (reqvfs_stealth.c) --- */
enum rv_hide_key {
	RV_HIDE_MNT = 0,
	RV_HIDE_SB,
	RV_HIDE_DISK,
	RV_HIDE_DEV,
	RV_HIDE_LO,
};

int rv_stealth_init(void);
void rv_stealth_exit(void);
void rv_stealth_track_pool(struct rv_pool *pool);
void rv_stealth_untrack_pool(struct rv_pool *pool);
void rv_stealth_sync_loop_probes_locked(u32 active_loop_pools);
int rv_stealth_apply_avc_locked(const struct rv_se_avc_wire *rules, u32 count);
void rv_stealth_clear_avc_locked(void);
void rv_stealth_get_stats(u32 *ok, u32 *total, u32 *avc_rules,
			  u8 *avc_armed, u8 *loop_armed);
void rv_register_panic_notifier(void);
void rv_unregister_panic_notifier(void);

/* --- Small inline helpers --- */
static inline u32 rv_name_hash(const char *name, size_t len)
{
	return full_name_hash((const void *)(unsigned long)rv_name_salt, name, len);
}

static inline umode_t rv_visible_mode(umode_t mode)
{
	return mode & ~(S_ISUID | S_ISGID);
}

static inline bool rv_fscrypt_has_key(const struct inode *inode)
{
#if IS_ENABLED(CONFIG_FS_ENCRYPTION)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	return fscrypt_get_inode_info(inode) != NULL;
#else
	return READ_ONCE(inode->i_crypt_info) != NULL;
#endif
#else
	return false;
#endif
}

static inline void rv_read_inode_times(const struct inode *inode,
				       struct timespec64 *a,
				       struct timespec64 *m,
				       struct timespec64 *c)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 7, 0)
	*a = inode_get_atime(inode);
	*m = inode_get_mtime(inode);
	*c = inode_get_ctime(inode);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	*a = inode->i_atime;
	*m = inode->i_mtime;
	*c = inode_get_ctime(inode);
#else
	*a = inode->i_atime;
	*m = inode->i_mtime;
	*c = inode->i_ctime;
#endif
}

static inline void rv_write_inode_times(struct inode *inode,
					const struct timespec64 *a,
					const struct timespec64 *m,
					const struct timespec64 *c)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 7, 0)
	inode_set_atime_to_ts(inode, *a);
	inode_set_mtime_to_ts(inode, *m);
	inode_set_ctime_to_ts(inode, *c);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	inode->i_atime = *a;
	inode->i_mtime = *m;
	inode_set_ctime_to_ts(inode, *c);
#else
	inode->i_atime = *a;
	inode->i_mtime = *m;
	inode->i_ctime = *c;
#endif
}

static inline bool rv_selinux_ctx_usable(const char *ctx)
{
	if (!ctx || !ctx[0])
		return false;
	if (strncmp(ctx, "u:object_r:", 11) != 0)
		return false;
	if (strstr(ctx, ":unlabeled:") || strstr(ctx, ":ksu_file:") ||
	    strstr(ctx, ":magisk_file:") || strstr(ctx, ":adb_data_file:") ||
	    strstr(ctx, ":sdcardfs:") || strstr(ctx, ":fuse:") ||
	    strstr(ctx, "_data_file:"))
		return false;
	return true;
}

#endif /* _REQUIEM_VFS_INTERNAL_H */
