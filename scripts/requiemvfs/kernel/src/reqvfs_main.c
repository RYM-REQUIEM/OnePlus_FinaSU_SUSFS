// SPDX-License-Identifier: GPL-2.0
/*
 * RequiemVFS Main Entry, KMI Symbol Resolver, Multipage Keyring Transport & TX Manager
 *
 * Builds identically as:
 *  - Tier 0A (CONFIG_REQUIEM_VFS=y): built directly into vmlinux (fs_initcall)
 *  - Tier 0B (CONFIG_REQUIEM_VFS=m): portable GKI LKM (self-hidden from sysfs + /proc/modules)
 */
#include "reqvfs_internal.h"

struct rv_syms rv_sym;
DEFINE_MUTEX(rv_mutex);
struct workqueue_struct *rv_wq;
u64 rv_name_salt;
atomic64_t rv_epoch = ATOMIC64_INIT(1);
atomic64_t rv_hits_lookup = ATOMIC64_INIT(0);
atomic64_t rv_hits_open = ATOMIC64_INIT(0);
bool rv_shutting_down;
char *rv_copyup_dir;
const struct cred *rv_copyup_cred;

DEFINE_PER_CPU(atomic_t, rv_inflight_pcpu);

struct rv_se_table __rcu *rv_active_se_table;
static struct rv_tx_state *rv_cur_tx;
static u32 rv_tx_seq = 1;

#ifdef MODULE
static struct kobject *rv_mod_kobj_parent;
#endif

/* --- Inflight accounting --- */
long rv_inflight_sum(void)
{
	int cpu;
	long total = 0;

	for_each_possible_cpu(cpu)
		total += atomic_read(&per_cpu(rv_inflight_pcpu, cpu));
	return total;
}

void rv_drain_inflight(void)
{
	unsigned long deadline = jiffies + msecs_to_jiffies(5000);

	synchronize_rcu();
	while (rv_inflight_sum() > 0 && time_before(jiffies, deadline))
		msleep(1);
}

/* --- SELinux context table helpers --- */
static void rv_se_table_rcu_cb(struct rcu_head *head)
{
	struct rv_se_table *tbl = container_of(head, struct rv_se_table, rcu);
	u32 i;

	for (i = 1; i < RV_MAX_SE_CTX; i++)
		kfree(tbl->ctx[i]);
	kfree(tbl);
}

void rv_se_table_free_rcu(struct rv_se_table *tbl)
{
	if (tbl)
		call_rcu(&tbl->rcu, rv_se_table_rcu_cb);
}

const char *rv_se_table_lookup_rcu(u16 ctx_id, u16 *out_len)
{
	struct rv_se_table *tbl = rcu_dereference(rv_active_se_table);

	if (!tbl || ctx_id == 0 || ctx_id >= RV_MAX_SE_CTX || !tbl->ctx[ctx_id])
		return NULL;
	*out_len = tbl->len[ctx_id];
	return tbl->ctx[ctx_id];
}

/* --- KMI-safe symbol resolution (__nocfi for kCFI kernels) --- */
#ifdef CONFIG_KPROBES
static unsigned long rv_kprobe_addr(const char *sym)
{
	struct kprobe kp;
	unsigned long addr;

	memset(&kp, 0, sizeof(kp));
	kp.symbol_name = sym;
	if (register_kprobe(&kp) < 0)
		return 0;
	addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);
	return addr;
}

#ifdef MODULE
static noinline __nocfi unsigned long rv_resolve_one(const char *sym)
{
	unsigned long addr = 0;

	if (rv_sym.kallsyms_lookup_name)
		addr = rv_sym.kallsyms_lookup_name(sym);
	if (!addr)
		addr = rv_kprobe_addr(sym);
	return addr;
}
#endif

static noinline __nocfi unsigned long rv_resolve_opt(const char *sym)
{
	if (rv_sym.kallsyms_lookup_name)
		return rv_sym.kallsyms_lookup_name(sym);
	return rv_kprobe_addr(sym);
}

noinline __nocfi void rv_refresh_nomount_syms(void)
{
	if (!rv_sym.kallsyms_lookup_name)
		return;
	if (!rv_sym.nm_put_super)
		rv_sym.nm_put_super = (const void *)rv_sym.kallsyms_lookup_name("nm_hijacked_put_super");
	if (!rv_sym.nm_drop_inode)
		rv_sym.nm_drop_inode = (const void *)rv_sym.kallsyms_lookup_name("nm_hijacked_drop_inode");
	if (!rv_sym.nm_evict_inode)
		rv_sym.nm_evict_inode = (const void *)rv_sym.kallsyms_lookup_name("nm_hijacked_evict_inode");
}

int rv_resolve_symbols(void)
{
	rv_sym.kallsyms_lookup_name = (void *)rv_kprobe_addr("kallsyms_lookup_name");

#ifdef MODULE
	rv_sym.kern_path = (void *)rv_resolve_one("kern_path");
	rv_sym.dentry_open = (void *)rv_resolve_one("dentry_open");
	rv_sym.path_put = (void *)rv_resolve_one("path_put");
	rv_sym.mntget = (void *)rv_resolve_one("mntget");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
	rv_sym.lookup_one_unlocked = (void *)rv_resolve_one("lookup_one_unlocked");
#else
	rv_sym.lookup_one_len_unlocked = (void *)rv_resolve_one("lookup_one_len_unlocked");
#endif
	rv_sym.generic_ro_mmap = (void *)rv_resolve_one("generic_file_readonly_mmap");
	rv_sym.generic_rw_mmap = (void *)rv_resolve_one("generic_file_mmap");
	if (!rv_sym.generic_ro_mmap)
		rv_sym.generic_ro_mmap = rv_sym.generic_rw_mmap;
	rv_sym.vfs_getxattr = (void *)rv_resolve_one("__vfs_getxattr");
	rv_sym.vfs_setxattr = (void *)rv_resolve_opt("vfs_setxattr");
	rv_sym.vfs_removexattr = (void *)rv_resolve_opt("vfs_removexattr");
	rv_sym.shrink_dcache_parent = (void *)rv_resolve_opt("shrink_dcache_parent");
	rv_sym.filp_open = (void *)rv_resolve_opt("filp_open");
	rv_sym.filp_close = (void *)rv_resolve_opt("filp_close");
	rv_sym.kernel_read = (void *)rv_resolve_opt("kernel_read");
	rv_sym.kernel_write = (void *)rv_resolve_opt("kernel_write");
	rv_sym.panic_notifier_list = (void *)rv_resolve_opt("panic_notifier_list");
	rv_sym.atomic_notifier_reg = (void *)rv_resolve_opt("atomic_notifier_chain_register");
	rv_sym.atomic_notifier_unreg = (void *)rv_resolve_opt("atomic_notifier_chain_unregister");
#ifdef CONFIG_MODULE_UNLOAD
	rv_sym.module_refcount = (void *)rv_resolve_opt("module_refcount");
#endif
	if (!rv_sym.kern_path || !rv_sym.dentry_open || !rv_sym.path_put ||
	    !rv_sym.mntget || !rv_sym.generic_ro_mmap) {
		rv_err("missing mandatory VFS symbols\n");
		return -ENOENT;
	}
#endif
	rv_sym.erofs_unregister_sysfs = (void *)rv_resolve_opt("erofs_unregister_sysfs");
	rv_sym.sec_sid_to_ctx = (void *)rv_resolve_opt("security_sid_to_context");
	rv_sym.sec_ctx_to_sid = (void *)rv_resolve_opt("security_context_to_sid");
	rv_sym.avc_ss_reset = (void *)rv_resolve_opt("avc_ss_reset");
	rv_sym.avc_policy_seqno = (void *)rv_resolve_opt("avc_policy_seqno");
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0)
	rv_sym.selinux_state = (void *)rv_resolve_opt("selinux_state");
	rv_sym.selinux_avc = (void *)rv_resolve_opt("selinux_avc");
#endif
	rv_sym.nm_put_super = (const void *)rv_resolve_opt("nm_hijacked_put_super");
	rv_sym.nm_drop_inode = (const void *)rv_resolve_opt("nm_hijacked_drop_inode");
	rv_sym.nm_evict_inode = (const void *)rv_resolve_opt("nm_hijacked_evict_inode");
	return 0;
}

#ifdef MODULE
noinline __nocfi int rv_kern_path(const char *name, unsigned int flags, struct path *path)
{
	return rv_sym.kern_path(name, flags, path);
}

noinline __nocfi struct file *rv_dentry_open(const struct path *path, int flags,
					     const struct cred *cred)
{
	return rv_sym.dentry_open(path, flags, cred);
}

noinline __nocfi void rv_path_put(const struct path *path)
{
	if (likely(rv_sym.path_put))
		rv_sym.path_put(path);
}

noinline __nocfi struct vfsmount *rv_mntget(struct vfsmount *mnt)
{
	return rv_sym.mntget ? rv_sym.mntget(mnt) : NULL;
}

noinline __nocfi struct dentry *rv_lookup_one(const char *name, struct dentry *base, int len)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
	struct qstr q = QSTR_INIT(name, len);

	if (!rv_sym.lookup_one_unlocked)
		return ERR_PTR(-ENOENT);
	return rv_sym.lookup_one_unlocked(&nop_mnt_idmap, &q, base);
#else
	if (!rv_sym.lookup_one_len_unlocked)
		return ERR_PTR(-ENOENT);
	return rv_sym.lookup_one_len_unlocked(name, base, len);
#endif
}

noinline __nocfi ssize_t rv_vfs_getxattr(struct dentry *dentry, struct inode *inode,
					 const char *name, void *value, size_t size)
{
	if (!rv_sym.vfs_getxattr)
		return -EOPNOTSUPP;
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 12, 0) && LINUX_VERSION_CODE >= KERNEL_VERSION(5, 2, 0)
	return rv_sym.vfs_getxattr(dentry, inode, name, value, size, 0);
#else
	return rv_sym.vfs_getxattr(dentry, inode, name, value, size);
#endif
}

noinline __nocfi int rv_vfs_setxattr(RV_IDMAP_ARG struct dentry *dentry, const char *name,
				     const void *value, size_t size, int flags)
{
	if (!rv_sym.vfs_setxattr)
		return -EOPNOTSUPP;
	return rv_sym.vfs_setxattr(RV_IDMAP_CALL dentry, name, value, size, flags);
}

noinline __nocfi int rv_vfs_removexattr(RV_IDMAP_ARG struct dentry *dentry, const char *name)
{
	if (!rv_sym.vfs_removexattr)
		return -EOPNOTSUPP;
	return rv_sym.vfs_removexattr(RV_IDMAP_CALL dentry, name);
}

noinline __nocfi void rv_shrink_dcache_parent(struct dentry *parent)
{
	if (parent && rv_sym.shrink_dcache_parent)
		rv_sym.shrink_dcache_parent(parent);
}

noinline __nocfi struct file *rv_filp_open(const char *filename, int flags, umode_t mode)
{
	if (!rv_sym.filp_open)
		return ERR_PTR(-EOPNOTSUPP);
	return rv_sym.filp_open(filename, flags, mode);
}

noinline __nocfi int rv_filp_close(struct file *filp, fl_owner_t id)
{
	if (!rv_sym.filp_close)
		return -EOPNOTSUPP;
	return rv_sym.filp_close(filp, id);
}

noinline __nocfi ssize_t rv_kernel_read(struct file *file, void *buf, size_t count, loff_t *pos)
{
	if (!rv_sym.kernel_read)
		return -EOPNOTSUPP;
	return rv_sym.kernel_read(file, buf, count, pos);
}

noinline __nocfi ssize_t rv_kernel_write(struct file *file, const void *buf, size_t count, loff_t *pos)
{
	if (!rv_sym.kernel_write)
		return -EOPNOTSUPP;
	return rv_sym.kernel_write(file, buf, count, pos);
}

noinline __nocfi int rv_generic_mmap(struct file *file, struct vm_area_struct *vma, bool writable)
{
	if (writable && rv_sym.generic_rw_mmap)
		return rv_sym.generic_rw_mmap(file, vma);
	return rv_sym.generic_ro_mmap ? rv_sym.generic_ro_mmap(file, vma) : -EOPNOTSUPP;
}
#else /* Tier 0A built-in: direct kCFI-native kernel calls */
int rv_kern_path(const char *name, unsigned int flags, struct path *path)
{
	return kern_path(name, flags, path);
}

struct file *rv_dentry_open(const struct path *path, int flags, const struct cred *cred)
{
	return dentry_open(path, flags, cred);
}

void rv_path_put(const struct path *path)
{
	path_put(path);
}

struct vfsmount *rv_mntget(struct vfsmount *mnt)
{
	return mntget(mnt);
}

struct dentry *rv_lookup_one(const char *name, struct dentry *base, int len)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
	struct qstr q = QSTR_INIT(name, len);

	return lookup_one_unlocked(&nop_mnt_idmap, &q, base);
#else
	return lookup_one_len_unlocked(name, base, len);
#endif
}

ssize_t rv_vfs_getxattr(struct dentry *dentry, struct inode *inode,
			const char *name, void *value, size_t size)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 12, 0) && LINUX_VERSION_CODE >= KERNEL_VERSION(5, 2, 0)
	return __vfs_getxattr(dentry, inode, name, value, size, 0);
#else
	return __vfs_getxattr(dentry, inode, name, value, size);
#endif
}

int rv_vfs_setxattr(RV_IDMAP_ARG struct dentry *dentry, const char *name,
		    const void *value, size_t size, int flags)
{
	return vfs_setxattr(RV_IDMAP_CALL dentry, name, value, size, flags);
}

int rv_vfs_removexattr(RV_IDMAP_ARG struct dentry *dentry, const char *name)
{
	return vfs_removexattr(RV_IDMAP_CALL dentry, name);
}

void rv_shrink_dcache_parent(struct dentry *parent)
{
	shrink_dcache_parent(parent);
}

struct file *rv_filp_open(const char *filename, int flags, umode_t mode)
{
	return filp_open(filename, flags, mode);
}

int rv_filp_close(struct file *filp, fl_owner_t id)
{
	return filp_close(filp, id);
}

ssize_t rv_kernel_read(struct file *file, void *buf, size_t count, loff_t *pos)
{
	return kernel_read(file, buf, count, pos);
}

ssize_t rv_kernel_write(struct file *file, const void *buf, size_t count, loff_t *pos)
{
	return kernel_write(file, buf, count, pos);
}

int rv_generic_mmap(struct file *file, struct vm_area_struct *vma, bool writable)
{
	return writable ? generic_file_mmap(file, vma) : generic_file_readonly_mmap(file, vma);
}
#endif

noinline __nocfi void rv_erofs_unregister_sysfs(struct super_block *sb)
{
	if (sb && rv_sym.erofs_unregister_sysfs)
		rv_sym.erofs_unregister_sysfs(sb);
}

noinline __nocfi int rv_mod_refcount(void)
{
#if defined(MODULE) && defined(CONFIG_MODULE_UNLOAD)
	if (rv_sym.module_refcount)
		return rv_sym.module_refcount(THIS_MODULE);
#endif
	return 0;
}

noinline __nocfi int rv_sec_sid_to_ctx(u32 sid, char **scontext, u32 *scontext_len)
{
	if (!rv_sym.sec_sid_to_ctx)
		return -ENOENT;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
	return rv_sym.sec_sid_to_ctx(sid, scontext, scontext_len);
#else
	return rv_sym.selinux_state ?
		rv_sym.sec_sid_to_ctx(rv_sym.selinux_state, sid, scontext, scontext_len) : -ENOENT;
#endif
}

noinline __nocfi int rv_sec_ctx_to_sid(const char *scontext, u32 *out_sid, gfp_t gfp)
{
	if (!rv_sym.sec_ctx_to_sid || !scontext)
		return -ENOENT;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
	return rv_sym.sec_ctx_to_sid(scontext, (u32)strlen(scontext), out_sid, gfp);
#else
	return rv_sym.selinux_state ?
		rv_sym.sec_ctx_to_sid(rv_sym.selinux_state, scontext,
				      (u32)strlen(scontext), out_sid, gfp) : -ENOENT;
#endif
}

noinline __nocfi void rv_se_flush_avc(void)
{
	u32 seqno = 0;

	if (!rv_sym.avc_ss_reset)
		return;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
	if (rv_sym.avc_policy_seqno)
		seqno = rv_sym.avc_policy_seqno();
	rv_sym.avc_ss_reset(seqno);
#else
	if (!rv_sym.selinux_avc)
		return;
	if (rv_sym.avc_policy_seqno && rv_sym.selinux_state)
		seqno = rv_sym.avc_policy_seqno(rv_sym.selinux_state);
	rv_sym.avc_ss_reset(rv_sym.selinux_avc, seqno);
#endif
}

#else /* !CONFIG_KPROBES (built-in without kprobes) */

void rv_refresh_nomount_syms(void) {}
int rv_resolve_symbols(void) { return 0; }
int rv_kern_path(const char *name, unsigned int flags, struct path *path)
{
	return kern_path(name, flags, path);
}
struct file *rv_dentry_open(const struct path *path, int flags, const struct cred *cred)
{
	return dentry_open(path, flags, cred);
}
void rv_path_put(const struct path *path) { path_put(path); }
struct vfsmount *rv_mntget(struct vfsmount *mnt) { return mntget(mnt); }
struct dentry *rv_lookup_one(const char *name, struct dentry *base, int len)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
	struct qstr q = QSTR_INIT(name, len);

	return lookup_one_unlocked(&nop_mnt_idmap, &q, base);
#else
	return lookup_one_len_unlocked(name, base, len);
#endif
}
ssize_t rv_vfs_getxattr(struct dentry *dentry, struct inode *inode,
			const char *name, void *value, size_t size)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 12, 0) && LINUX_VERSION_CODE >= KERNEL_VERSION(5, 2, 0)
	return __vfs_getxattr(dentry, inode, name, value, size, 0);
#else
	return __vfs_getxattr(dentry, inode, name, value, size);
#endif
}

int rv_vfs_setxattr(RV_IDMAP_ARG struct dentry *dentry, const char *name,
		    const void *value, size_t size, int flags)
{
	return vfs_setxattr(RV_IDMAP_CALL dentry, name, value, size, flags);
}

int rv_vfs_removexattr(RV_IDMAP_ARG struct dentry *dentry, const char *name)
{
	return vfs_removexattr(RV_IDMAP_CALL dentry, name);
}

void rv_shrink_dcache_parent(struct dentry *parent)
{
	shrink_dcache_parent(parent);
}
struct file *rv_filp_open(const char *filename, int flags, umode_t mode)
{
	return filp_open(filename, flags, mode);
}
int rv_filp_close(struct file *filp, fl_owner_t id)
{
	return filp_close(filp, id);
}
ssize_t rv_kernel_read(struct file *file, void *buf, size_t count, loff_t *pos)
{
	return kernel_read(file, buf, count, pos);
}
ssize_t rv_kernel_write(struct file *file, const void *buf, size_t count, loff_t *pos)
{
	return kernel_write(file, buf, count, pos);
}
int rv_generic_mmap(struct file *file, struct vm_area_struct *vma, bool writable)
{
	return writable ? generic_file_mmap(file, vma) : generic_file_readonly_mmap(file, vma);
}
void rv_erofs_unregister_sysfs(struct super_block *sb) { (void)sb; }
int rv_mod_refcount(void) { return 0; }
int rv_sec_sid_to_ctx(u32 sid, char **scontext, u32 *scontext_len)
{
	(void)sid; (void)scontext; (void)scontext_len;
	return -ENOENT;
}
int rv_sec_ctx_to_sid(const char *scontext, u32 *out_sid, gfp_t gfp)
{
	(void)scontext; (void)out_sid; (void)gfp;
	return -ENOENT;
}
void rv_se_flush_avc(void) {}
#endif

/* --- Atomic Transaction Lifecycle --- */
static void rv_tx_free(struct rv_tx_state *tx)
{
	struct rv_tx_rule_op *rop, *rtmp;
	struct rv_tx_del_op *dop, *dtmp;
	u32 i;

	if (!tx)
		return;
	if (tx->staged_pools) {
		for (i = 1; i < RV_MAX_POOLS; i++) {
			if (tx->staged_pools->pools[i])
				rv_pool_put(tx->staged_pools->pools[i]);
		}
		kfree(tx->staged_pools);
	}
	if (tx->staged_se_table) {
		for (i = 1; i < RV_MAX_SE_CTX; i++)
			kfree(tx->staged_se_table->ctx[i]);
		kfree(tx->staged_se_table);
	}
	kfree(tx->staged_avc);
	list_for_each_entry_safe(rop, rtmp, &tx->add_ops, list) {
		list_del(&rop->list);
		kfree(rop->vpath);
		kfree(rop->rpath);
		kfree(rop);
	}
	list_for_each_entry_safe(dop, dtmp, &tx->del_ops, list) {
		list_del(&dop->list);
		kfree(dop->vpath);
		kfree(dop);
	}
	kfree(tx);
}

static int rv_tx_ensure_staged_pools(struct rv_tx_state *tx)
{
	struct rv_pool_table *old, *nt;
	u32 i;

	if (tx->staged_pools)
		return 0;
	nt = kzalloc(sizeof(*nt), GFP_KERNEL);
	if (!nt)
		return -ENOMEM;

	if (tx->tx_flags & RV_TX_DELTA) {
		old = rcu_dereference_protected(rv_active_pools, lockdep_is_held(&rv_mutex));
		if (old) {
			for (i = 1; i < RV_MAX_POOLS; i++) {
				if (old->pools[i]) {
					rv_pool_get(old->pools[i]);
					nt->pools[i] = old->pools[i];
					nt->count++;
				}
			}
		}
	}
	tx->staged_pools = nt;
	tx->pools_touched = true;
	return 0;
}

static int rv_tx_ensure_staged_se(struct rv_tx_state *tx)
{
	struct rv_se_table *old, *nt;
	u32 i;

	if (tx->staged_se_table)
		return 0;
	nt = kzalloc(sizeof(*nt), GFP_KERNEL);
	if (!nt)
		return -ENOMEM;

	if (tx->tx_flags & RV_TX_DELTA) {
		old = rcu_dereference_protected(rv_active_se_table, lockdep_is_held(&rv_mutex));
		if (old) {
			for (i = 1; i < RV_MAX_SE_CTX; i++) {
				if (old->ctx[i] && old->len[i]) {
					nt->ctx[i] = kmemdup(old->ctx[i], old->len[i], GFP_KERNEL);
					if (nt->ctx[i]) {
						nt->len[i] = old->len[i];
						nt->count++;
					}
				}
			}
		}
	}
	tx->staged_se_table = nt;
	tx->se_table_touched = true;
	return 0;
}

/* --- Copy-up root dir & credentials --- */
bool rv_copyup_ready_locked(void)
{
#if defined(MODULE) && defined(CONFIG_KPROBES)
	return rv_sym.filp_open && rv_sym.filp_close &&
	       rv_sym.kernel_read && rv_sym.kernel_write;
#else
	return true;
#endif
}

int rv_set_copyup_dir_locked(const char *dir, size_t len)
{
	struct path p;
	char *copy;
	int err;

	if (!len) {
		kfree(rv_copyup_dir);
		rv_copyup_dir = NULL;
		if (rv_copyup_cred) {
			put_cred(rv_copyup_cred);
			rv_copyup_cred = NULL;
		}
		return 0;
	}
	if (!rv_copyup_ready_locked())
		return -EOPNOTSUPP;
	if (len >= PATH_MAX || dir[0] != '/')
		return -EINVAL;

	copy = kmemdup_nul(dir, len, GFP_KERNEL);
	if (!copy)
		return -ENOMEM;
	while (len > 1 && copy[len - 1] == '/')
		copy[--len] = '\0';

	err = rv_kern_path(copy, LOOKUP_FOLLOW, &p);
	if (err) {
		kfree(copy);
		return err;
	}
	if (!d_backing_inode(p.dentry) || !S_ISDIR(d_backing_inode(p.dentry)->i_mode)) {
		rv_path_put(&p);
		kfree(copy);
		return -ENOTDIR;
	}
	rv_path_put(&p);

	kfree(rv_copyup_dir);
	rv_copyup_dir = copy;
	if (rv_copyup_cred)
		put_cred(rv_copyup_cred);
	rv_copyup_cred = get_cred(current_cred());
	return 0;
}

/* --- Payload Command Dispatcher --- */
static void rv_fill_info_locked(struct rv_info_reply *rep)
{
	u32 rules = 0, opq = 0;

	memset(rep, 0, sizeof(*rep));
	rep->abi_version = RV_ABI_VERSION;
	rep->features = RV_FEAT_MULTIPAGE | RV_FEAT_TX_ATOMIC | RV_FEAT_DETACHED_POOLS |
			RV_FEAT_UID_BLOOM | RV_FEAT_SELINUX_INHERIT | RV_FEAT_DIRECT_PAGECACHE |
			RV_FEAT_STOCK_INO | RV_FEAT_UID_BATCH | RV_FEAT_TELEMETRY |
			RV_FEAT_INLINE_SYMLINK;
	if (rv_copyup_ready_locked())
		rep->features |= RV_FEAT_COPY_UP;
#ifndef MODULE
	rep->features |= RV_FEAT_BUILTIN;
#endif
#if defined(CONFIG_KRETPROBES) && defined(CONFIG_KPROBES)
	rep->features |= RV_FEAT_SELINUX_AVC | RV_FEAT_LOOP_STEALTH;
#endif
	rep->features |= RV_FEAT_PANIC_GUARD;
	rep->epoch = (u64)atomic64_read(&rv_epoch);
	rep->hits_lookup = (u64)atomic64_read(&rv_hits_lookup);
	rep->hits_open = (u64)atomic64_read(&rv_hits_open);
	rv_vfs_get_counts_locked(&rules, &opq);
	rep->active_rules = rules;
	rep->active_opaque = opq;
	rep->active_pools = rv_pool_active_count();
	rep->active_uids = rv_uid_count_locked();
	rv_stealth_get_stats(&rep->stealth_hooks_ok, &rep->stealth_hooks_total,
			     &rep->se_avc_rules, &rep->avc_hook_armed, &rep->loop_stealth_armed);
	rep->inflight = (s32)rv_inflight_sum();
	rep->isolated_blocked = READ_ONCE(rv_block_isolated_uids) ? 1 : 0;
	rep->tx_in_progress = rv_cur_tx ? 1 : 0;
	strscpy(rep->version, RV_DRIVER_VERSION, sizeof(rep->version));
}

static int rv_handle_cmd(struct rv_payload_hdr *hdr, char *data, size_t avail)
{
	int status = 0;

	if (hdr->abi_version != RV_ABI_VERSION)
		return -EPROTONOSUPPORT;

	mutex_lock(&rv_mutex);

	switch (hdr->cmd) {
	case RV_CMD_GET_INFO: {
		struct rv_info_reply rep;

		if (avail < sizeof(rep)) {
			status = -ENOSPC;
			break;
		}
		rv_fill_info_locked(&rep);
		memcpy(data, &rep, sizeof(rep));
		hdr->data_size = sizeof(rep);
		break;
	}

	case RV_CMD_TX_BEGIN: {
		struct rv_tx_state *tx;
		u32 tflags = hdr->arg0;

		if (rv_cur_tx) {
			/* Discard stale abandoned transaction safely */
			rv_tx_free(rv_cur_tx);
			rv_cur_tx = NULL;
		}
		if (!(tflags & (RV_TX_FULL_REPLACE | RV_TX_DELTA)))
			tflags = RV_TX_DELTA;

		tx = kzalloc(sizeof(*tx), GFP_KERNEL);
		if (!tx) {
			status = -ENOMEM;
			break;
		}
		tx->tx_id = rv_tx_seq++;
		tx->tx_flags = tflags;
		INIT_LIST_HEAD(&tx->del_ops);
		INIT_LIST_HEAD(&tx->add_ops);
		rv_cur_tx = tx;
		hdr->arg0 = tx->tx_id;
		break;
	}

	case RV_CMD_TX_SET_SE_TABLE: {
		char *p = data;
		char *end = data + hdr->data_size;

		if (!rv_cur_tx || hdr->data_size > avail) {
			status = -EINVAL;
			break;
		}
		status = rv_tx_ensure_staged_se(rv_cur_tx);
		if (status)
			break;

		while (p < end) {
			struct rv_se_ctx_wire w;
			char *copy;

			if ((size_t)(end - p) < sizeof(w)) {
				status = -EINVAL;
				break;
			}
			memcpy(&w, p, sizeof(w));
			p += sizeof(w);
			if (w.ctx_id == 0 || w.ctx_id >= RV_MAX_SE_CTX ||
			    w.ctx_len == 0 || w.ctx_len >= RV_SE_CTX_MAX ||
			    (size_t)(end - p) < w.ctx_len) {
				status = -EINVAL;
				break;
			}
			copy = kmemdup_nul(p, w.ctx_len, GFP_KERNEL);
			if (!copy) {
				status = -ENOMEM;
				break;
			}
			if (rv_cur_tx->staged_se_table->ctx[w.ctx_id])
				kfree(rv_cur_tx->staged_se_table->ctx[w.ctx_id]);
			else
				rv_cur_tx->staged_se_table->count++;
			rv_cur_tx->staged_se_table->ctx[w.ctx_id] = copy;
			rv_cur_tx->staged_se_table->len[w.ctx_id] = (u16)(w.ctx_len + 1);
			p += w.ctx_len;
		}
		break;
	}

	case RV_CMD_TX_BIND_POOL: {
		char *p = data;
		char *end = data + hdr->data_size;

		if (!rv_cur_tx || hdr->data_size > avail) {
			status = -EINVAL;
			break;
		}
		status = rv_tx_ensure_staged_pools(rv_cur_tx);
		if (status)
			break;

		while (p < end) {
			struct rv_pool_bind_wire w;

			if ((size_t)(end - p) < sizeof(w)) {
				status = -EINVAL;
				break;
			}
			memcpy(&w, p, sizeof(w));
			p += sizeof(w);
			if (w.pool_id == 0 || w.pool_id >= RV_MAX_POOLS) {
				status = -EINVAL;
				break;
			}
			if (w.flags & RV_POOL_F_UNBIND) {
				if (rv_cur_tx->staged_pools->pools[w.pool_id]) {
					rv_pool_put(rv_cur_tx->staged_pools->pools[w.pool_id]);
					rv_cur_tx->staged_pools->pools[w.pool_id] = NULL;
					rv_cur_tx->staged_pools->count--;
				}
				continue;
			}
			if (w.flags & RV_POOL_F_KEEP_EXISTING)
				continue;

			{
				struct rv_pool *pool = rv_pool_create_from_fd(w.pool_id, w.flags, w.mnt_fd);

				if (IS_ERR(pool)) {
					status = PTR_ERR(pool);
					break;
				}
				if (rv_cur_tx->staged_pools->pools[w.pool_id])
					rv_pool_put(rv_cur_tx->staged_pools->pools[w.pool_id]);
				else
					rv_cur_tx->staged_pools->count++;
				rv_cur_tx->staged_pools->pools[w.pool_id] = pool;
			}
		}
		break;
	}

	case RV_CMD_TX_ADD_RULES: {
		char *p = data;
		char *end = data + hdr->data_size;

		if (!rv_cur_tx || hdr->data_size > avail) {
			status = -EINVAL;
			break;
		}
		while (p < end) {
			struct rv_rule_wire w;
			struct rv_tx_rule_op *op;

			if ((size_t)(end - p) < sizeof(w)) {
				status = -EINVAL;
				break;
			}
			memcpy(&w, p, sizeof(w));
			p += sizeof(w);
			if (!w.vpath_len || w.vpath_len >= PATH_MAX ||
			    w.rpath_len >= PATH_MAX ||
			    (size_t)(end - p) < (size_t)w.vpath_len + w.rpath_len) {
				status = -EINVAL;
				break;
			}
			op = kzalloc(sizeof(*op), GFP_KERNEL);
			if (!op) {
				status = -ENOMEM;
				break;
			}
			op->wire = w;
			op->vpath = kmemdup_nul(p, w.vpath_len, GFP_KERNEL);
			p += w.vpath_len;
			if (w.rpath_len) {
				op->rpath = kmemdup_nul(p, w.rpath_len, GFP_KERNEL);
				p += w.rpath_len;
			}
			if (!op->vpath || (w.rpath_len && !op->rpath)) {
				kfree(op->vpath);
				kfree(op->rpath);
				kfree(op);
				status = -ENOMEM;
				break;
			}
			list_add_tail(&op->list, &rv_cur_tx->add_ops);
			rv_cur_tx->add_count++;
		}
		hdr->arg1 = rv_cur_tx->add_count;
		break;
	}

	case RV_CMD_TX_DEL_RULES: {
		char *p = data;
		char *end = data + hdr->data_size;

		if (!rv_cur_tx || hdr->data_size > avail) {
			status = -EINVAL;
			break;
		}
		while (p < end) {
			struct rv_del_wire w;
			struct rv_tx_del_op *op;

			if ((size_t)(end - p) < sizeof(w)) {
				status = -EINVAL;
				break;
			}
			memcpy(&w, p, sizeof(w));
			p += sizeof(w);
			if (w.vpath_len >= PATH_MAX || (size_t)(end - p) < w.vpath_len) {
				status = -EINVAL;
				break;
			}
			op = kzalloc(sizeof(*op), GFP_KERNEL);
			if (!op) {
				status = -ENOMEM;
				break;
			}
			op->wire = w;
			if (w.vpath_len) {
				op->vpath = kmemdup_nul(p, w.vpath_len, GFP_KERNEL);
				p += w.vpath_len;
				if (!op->vpath) {
					kfree(op);
					status = -ENOMEM;
					break;
				}
			}
			list_add_tail(&op->list, &rv_cur_tx->del_ops);
			rv_cur_tx->del_count++;
		}
		hdr->arg1 = rv_cur_tx->del_count;
		break;
	}

	case RV_CMD_TX_SET_SE_AVC: {
		u32 cnt;

		if (!rv_cur_tx || hdr->data_size > avail ||
		    (hdr->data_size % sizeof(struct rv_se_avc_wire)) != 0) {
			status = -EINVAL;
			break;
		}
		cnt = hdr->data_size / sizeof(struct rv_se_avc_wire);
		if (cnt > RV_MAX_SE_AVC) {
			status = -E2BIG;
			break;
		}
		kfree(rv_cur_tx->staged_avc);
		rv_cur_tx->staged_avc = NULL;
		rv_cur_tx->staged_avc_count = cnt;
		rv_cur_tx->avc_touched = true;
		if (cnt > 0) {
			rv_cur_tx->staged_avc = kmemdup(data, hdr->data_size, GFP_KERNEL);
			if (!rv_cur_tx->staged_avc)
				status = -ENOMEM;
		}
		break;
	}

	case RV_CMD_TX_COMMIT: {
		if (!rv_cur_tx) {
			status = -EINVAL;
			break;
		}
		status = rv_vfs_apply_tx_locked(rv_cur_tx);
		rv_tx_free(rv_cur_tx);
		rv_cur_tx = NULL;
		hdr->arg0 = (u32)atomic64_read(&rv_epoch);
		break;
	}

	case RV_CMD_TX_ABORT: {
		if (rv_cur_tx) {
			rv_tx_free(rv_cur_tx);
			rv_cur_tx = NULL;
		}
		break;
	}

	case RV_CMD_UID_ADD:
		status = rv_uid_add_locked((uid_t)hdr->arg0);
		break;

	case RV_CMD_UID_DEL:
		status = rv_uid_del_locked((uid_t)hdr->arg0);
		break;

	case RV_CMD_UID_CLEAR:
		rv_uid_clear_locked();
		break;

	case RV_CMD_UID_SET_ISOLATED:
		rv_uid_set_isolated(hdr->arg0 != 0);
		break;

	case RV_CMD_UID_SET_BATCH:
		if (hdr->data_size > avail || (hdr->data_size % sizeof(u32)) != 0) {
			status = -EINVAL;
			break;
		}
		status = rv_uid_set_batch_locked((const u32 *)data,
						 hdr->data_size / sizeof(u32));
		break;

	case RV_CMD_SET_COPYUP_DIR:
		if (hdr->data_size > avail) {
			status = -EINVAL;
			break;
		}
		status = rv_set_copyup_dir_locked(data, hdr->data_size);
		break;

	case RV_CMD_UID_LIST: {
		u32 written = 0, next_idx = ~0U;

		rv_uid_list_copy((u32 *)data, (u32)(avail / sizeof(u32)),
				 hdr->arg0, &written, &next_idx);
		hdr->data_size = written * sizeof(u32);
		hdr->arg0 = next_idx;
		break;
	}

	case RV_CMD_LIST_RULES: {
		u32 written = 0, next_cur = ~0U;

		status = rv_vfs_list_rules_locked(data, avail, hdr->arg0, &written, &next_cur);
		hdr->data_size = written;
		hdr->arg0 = next_cur;
		break;
	}

	case RV_CMD_LIST_POOLS: {
		u32 written = 0;

		status = rv_vfs_list_pools_locked(data, avail, &written);
		hdr->data_size = written;
		break;
	}

	case RV_CMD_STATS_BY_TAG: {
		u32 written = 0;

		status = rv_vfs_stats_by_tag_locked(data, avail, &written);
		hdr->data_size = written;
		break;
	}

	case RV_CMD_CLEAR_ALL: {
		u32 cflags = hdr->arg0 ? hdr->arg0 :
			(RV_CLEAR_RULES | RV_CLEAR_UIDS | RV_CLEAR_POOLS | RV_CLEAR_SE_AVC);

		if (rv_cur_tx) {
			rv_tx_free(rv_cur_tx);
			rv_cur_tx = NULL;
		}
		rv_vfs_clear_locked(cflags);
		break;
	}

	default:
		status = -EOPNOTSUPP;
		break;
	}

	mutex_unlock(&rv_mutex);
	return status;
}

static __no_sanitize_undefined int rv_process_user_payload(unsigned long user_addr, u32 size)
{
	struct page *pages_stack[16];
	struct page **pages = pages_stack;
	unsigned long pg_off = offset_in_page(user_addr);
	unsigned int nr_pages;
	void *kaddr;
	struct rv_payload_hdr *hdr;
	size_t avail;
	int pinned, i, ret = -EFAULT;

	if (!size)
		size = RV_MIN_PAYLOAD;
	if (size < sizeof(*hdr) || size > RV_MAX_PAYLOAD || pg_off + sizeof(*hdr) > PAGE_SIZE)
		return -EINVAL;

	nr_pages = (unsigned int)((pg_off + size + PAGE_SIZE - 1) >> PAGE_SHIFT);
	if (nr_pages > ARRAY_SIZE(pages_stack)) {
		pages = kmalloc_array(nr_pages, sizeof(*pages), GFP_KERNEL);
		if (!pages)
			return -ENOMEM;
	}

	pinned = get_user_pages_fast(user_addr & PAGE_MASK, nr_pages, FOLL_WRITE, pages);
	if (pinned != (int)nr_pages) {
		ret = pinned < 0 ? pinned : -EFAULT;
		goto out_put;
	}

	if (nr_pages == 1) {
		kaddr = kmap(pages[0]);
	} else {
		kaddr = vmap(pages, nr_pages, VM_MAP, PAGE_KERNEL);
		if (!kaddr) {
			ret = -ENOMEM;
			goto out_put;
		}
	}

	hdr = (struct rv_payload_hdr *)((char *)kaddr + pg_off);
	if (hdr->magic != RV_MAGIC)
		goto out_unmap;

	avail = size - sizeof(*hdr);
	hdr->status = rv_handle_cmd(hdr, (char *)(hdr + 1), avail);
	ret = 0;

out_unmap:
	if (nr_pages == 1)
		kunmap(pages[0]);
	else
		vunmap(kaddr);
	for (i = 0; i < pinned; i++) {
		struct page *head = compound_head(pages[i]);

		if (i == 0 || head != compound_head(pages[i - 1]))
			set_page_dirty_lock(head);
	}

out_put:
	for (i = 0; i < pinned; i++)
		put_page(pages[i]);
	if (pages != pages_stack)
		kfree(pages);
	return ret;
}

/* --- Keyring control entry (zero /dev, /proc, /sys footprint) --- */
static int rv_key_preparse(struct key_preparsed_payload *prep)
{
	struct rv_key_desc desc;

	if (!capable(CAP_SYS_ADMIN))
		return -ENODEV;
	if (prep->datalen != sizeof(desc))
		return -EINVAL;

	memcpy(&desc, prep->data, sizeof(desc));
	if (unlikely(desc.flags || desc.total_size < sizeof(struct rv_payload_hdr) ||
		     desc.total_size > RV_MAX_PAYLOAD))
		return -EINVAL;

	if (desc.user_addr)
		rv_process_user_payload((unsigned long)desc.user_addr, desc.total_size);
	return -ECANCELED;
}

static int rv_key_instantiate(struct key *key, struct key_preparsed_payload *prep)
{
	(void)key;
	(void)prep;
	return -EINVAL;
}

static void rv_key_free_preparse(struct key_preparsed_payload *prep)
{
	(void)prep;
}

static struct key_type rv_key_type = {
	.name = RV_KEY_TYPE_NAME,
	.preparse = rv_key_preparse,
	.free_preparse = rv_key_free_preparse,
	.instantiate = rv_key_instantiate,
};

/* --- Init / Exit --- */
static int __init reqvfs_init(void)
{
	int ret;

	ret = rv_resolve_symbols();
	if (ret)
		return ret;

	rv_wq = alloc_workqueue("reqvfs_wq", WQ_UNBOUND | WQ_MEM_RECLAIM, 1);
	if (!rv_wq)
		return -ENOMEM;

	get_random_bytes(&rv_name_salt, sizeof(rv_name_salt));
	rv_vfs_init();
	rv_stealth_init();
	rv_register_panic_notifier();

	ret = register_key_type(&rv_key_type);
	if (ret) {
		rv_err("register_key_type(\"%s\") failed: %d\n", RV_KEY_TYPE_NAME, ret);
		rv_unregister_panic_notifier();
		rv_stealth_exit();
		rv_vfs_exit();
		destroy_workqueue(rv_wq);
		rv_wq = NULL;
		return ret;
	}

#ifdef MODULE
	/* Self-hide /sys/module/reqvfs for LKM stealth */
	rv_mod_kobj_parent = THIS_MODULE->mkobj.kobj.parent;
	kobject_del(&THIS_MODULE->mkobj.kobj);
#endif

	rv_info("v%s initialized (%s, abi=%u)\n", RV_DRIVER_VERSION,
#ifdef MODULE
		"Tier 0B LKM",
#else
		"Tier 0A Built-In",
#endif
		RV_ABI_VERSION);
	return 0;
}

#ifdef MODULE
static void __exit reqvfs_exit(void)
{
	WRITE_ONCE(rv_shutting_down, true);

	if (!THIS_MODULE->mkobj.kobj.state_in_sysfs && rv_mod_kobj_parent) {
		if (kobject_add(&THIS_MODULE->mkobj.kobj, rv_mod_kobj_parent,
				"%s", THIS_MODULE->name))
			rv_warn("failed to restore module kobject on exit\n");
	}

	unregister_key_type(&rv_key_type);
	rv_unregister_panic_notifier();
	rv_stealth_exit();

	mutex_lock(&rv_mutex);
	if (rv_cur_tx) {
		rv_tx_free(rv_cur_tx);
		rv_cur_tx = NULL;
	}
	{
		struct rv_se_table *old_se = rcu_dereference_protected(rv_active_se_table,
								       lockdep_is_held(&rv_mutex));
		RCU_INIT_POINTER(rv_active_se_table, NULL);
		if (old_se)
			rv_se_table_free_rcu(old_se);
	}
	rv_set_copyup_dir_locked(NULL, 0);
	mutex_unlock(&rv_mutex);

	rv_vfs_exit();

	if (rv_wq) {
		flush_workqueue(rv_wq);
		destroy_workqueue(rv_wq);
		rv_wq = NULL;
	}
	rv_info("unloaded cleanly\n");
}
#endif

MODULE_LICENSE("GPL");
#ifdef MODULE
MODULE_VERSION(RV_DRIVER_VERSION);
#endif
MODULE_AUTHOR("RYM-REQUIEM");
MODULE_DESCRIPTION("RequiemVFS Universal Zero-Mount VFS Engine");

#ifdef MODULE
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
MODULE_IMPORT_NS("ANDROID_GKI_VFS_EXPORT_ONLY");
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
MODULE_IMPORT_NS(ANDROID_GKI_VFS_EXPORT_ONLY);
#endif
module_init(reqvfs_init);
module_exit(reqvfs_exit);
#else
late_initcall(reqvfs_init);
#endif
