// SPDX-License-Identifier: GPL-2.0
/*
 * RequiemVFS Lazy-Armed Stealth, Optional SELinux AVC & Panic Guard
 *
 * Zero-overhead rule:
 *  - Loop/mount/partition hiding kretprobes are ONLY registered when >= 1 loop pool is active.
 *  - SELinux security_compute_av kretprobe is ONLY registered when >= 1 AVC rule is configured.
 *  - Module hiding probe (m_show) is ONLY registered when built as Tier 0B LKM (#ifdef MODULE).
 *  - Panic notifier is always armed to emit PANIC_MARKER into pstore/ramoops for Safe Mode recovery.
 */
#include "reqvfs_internal.h"

static DEFINE_SPINLOCK(rv_hidden_lock);
static LIST_HEAD(rv_hidden_pools);
static bool rv_panic_registered;

void rv_stealth_track_pool(struct rv_pool *pool)
{
	unsigned long flags;

	if (!pool || (!pool->hidden_mnt && !pool->hidden_sb && !pool->hidden_disk &&
		      !pool->hidden_dev && !pool->hidden_lo))
		return;

	spin_lock_irqsave(&rv_hidden_lock, flags);
	if (!pool->hidden_tracked) {
		list_add_tail_rcu(&pool->hidden_node, &rv_hidden_pools);
		pool->hidden_tracked = true;
	}
	spin_unlock_irqrestore(&rv_hidden_lock, flags);
}

void rv_stealth_untrack_pool(struct rv_pool *pool)
{
	unsigned long flags;

	if (!pool)
		return;

	spin_lock_irqsave(&rv_hidden_lock, flags);
	if (pool->hidden_tracked) {
		list_del_rcu(&pool->hidden_node);
		pool->hidden_tracked = false;
	}
	spin_unlock_irqrestore(&rv_hidden_lock, flags);
}

/* --- Panic notifier -> pstore/ramoops Safe Mode trigger --- */
static int rv_panic_notify(struct notifier_block *nb, unsigned long action, void *data)
{
	const char *msg = (const char *)data;
	long inf = rv_inflight_sum();

	pr_emerg("requiemvfs: PANIC_MARKER msg=\"%s\"%s inflight=%ld epoch=%lld hits=%lld open=%lld pools=%u\n",
		 msg ? msg : "unknown",
		 inf > 0 ? " [PANIC_INFLIGHT]" : "",
		 inf,
		 (long long)atomic64_read(&rv_epoch),
		 (long long)atomic64_read(&rv_hits_lookup),
		 (long long)atomic64_read(&rv_hits_open),
		 rv_pool_active_count());
	return NOTIFY_DONE;
}

static struct notifier_block rv_panic_nb = {
	.notifier_call = rv_panic_notify,
	.priority = 100,
};

noinline __nocfi void rv_register_panic_notifier(void)
{
	int err = -ENOENT;

	if (rv_panic_registered)
		return;
#if defined(MODULE) && defined(CONFIG_KPROBES)
	if (rv_sym.panic_notifier_list && rv_sym.atomic_notifier_reg)
		err = rv_sym.atomic_notifier_reg(rv_sym.panic_notifier_list, &rv_panic_nb);
#else
	err = atomic_notifier_chain_register(&panic_notifier_list, &rv_panic_nb);
#endif
	if (!err)
		rv_panic_registered = true;
}

noinline __nocfi void rv_unregister_panic_notifier(void)
{
	if (!rv_panic_registered)
		return;
#if defined(MODULE) && defined(CONFIG_KPROBES)
	if (rv_sym.panic_notifier_list && rv_sym.atomic_notifier_unreg)
		rv_sym.atomic_notifier_unreg(rv_sym.panic_notifier_list, &rv_panic_nb);
#else
	atomic_notifier_chain_unregister(&panic_notifier_list, &rv_panic_nb);
#endif
	rv_panic_registered = false;
}

#if defined(CONFIG_KRETPROBES) && defined(CONFIG_KPROBES)

static inline unsigned long rv_pt_arg(const struct pt_regs *regs, int idx)
{
#if defined(CONFIG_ARM64)
	return (idx >= 0 && idx < 8) ? (unsigned long)regs->regs[idx] : 0;
#elif defined(CONFIG_ARM)
	return (idx >= 0 && idx < 4) ? (unsigned long)regs->uregs[idx] : 0;
#elif defined(CONFIG_X86_64)
	switch (idx) {
	case 0: return regs->di;
	case 1: return regs->si;
	case 2: return regs->dx;
	case 3: return regs->cx;
	case 4: return regs->r8;
	case 5: return regs->r9;
	default: return 0;
	}
#elif defined(CONFIG_RISCV)
	switch (idx) {
	case 0: return regs->a0;
	case 1: return regs->a1;
	case 2: return regs->a2;
	case 3: return regs->a3;
	case 4: return regs->a4;
	case 5: return regs->a5;
	default: return 0;
	}
#else
	(void)regs;
	(void)idx;
	return 0;
#endif
}

static bool rv_match_hidden_rcu(enum rv_hide_key key, const void *ptr)
{
	struct rv_pool *p;
	bool matched = false;

	if (!ptr)
		return false;

	rcu_read_lock();
	list_for_each_entry_rcu(p, &rv_hidden_pools, hidden_node) {
		switch (key) {
		case RV_HIDE_MNT:
			if (p->hidden_mnt == ptr)
				matched = true;
			break;
		case RV_HIDE_SB:
			if (p->hidden_sb == ptr)
				matched = true;
			break;
		case RV_HIDE_DISK:
			if (p->hidden_disk == ptr)
				matched = true;
			break;
		case RV_HIDE_DEV:
			if (p->hidden_dev == ptr)
				matched = true;
			break;
		case RV_HIDE_LO:
			if (p->hidden_lo == ptr)
				matched = true;
			break;
		}
		if (matched)
			break;
	}
	rcu_read_unlock();
	return matched;
}

struct rv_seq_rp_data {
	struct seq_file *m;
	size_t old_count;
	bool hide;
};

struct rv_sys_rp_data {
	char *buf;
	bool hide;
};

static int rv_hide_seq_common(struct kretprobe_instance *ri, struct seq_file *m,
			      enum rv_hide_key key, const void *ptr)
{
	struct rv_seq_rp_data *d = (struct rv_seq_rp_data *)ri->data;

	d->hide = false;
	if (!m || !rv_match_hidden_rcu(key, ptr))
		return 1;
	d->m = m;
	d->old_count = m->count;
	d->hide = true;
	return 0;
}

static int rv_hide_mnt_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_file *m = (struct seq_file *)rv_pt_arg(regs, 0);
	struct vfsmount *mnt = (struct vfsmount *)rv_pt_arg(regs, 1);

	return rv_hide_seq_common(ri, m, RV_HIDE_MNT, mnt);
}

static int rv_hide_disk_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_file *m = (struct seq_file *)rv_pt_arg(regs, 0);
	void *v = (void *)rv_pt_arg(regs, 1);

	return rv_hide_seq_common(ri, m, RV_HIDE_DISK, v);
}

static int rv_hide_seq_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rv_seq_rp_data *d = (struct rv_seq_rp_data *)ri->data;

	if (d->hide && d->m && d->m->count > d->old_count)
		d->m->count = d->old_count;
	return 0;
}

static int rv_hide_sys_dev_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rv_sys_rp_data *d = (struct rv_sys_rp_data *)ri->data;
	struct device *dev = (struct device *)rv_pt_arg(regs, 0);
	char *buf = (char *)rv_pt_arg(regs, 2);

	d->hide = false;
	if (!dev || !rv_match_hidden_rcu(RV_HIDE_DEV, dev))
		return 1;
	d->buf = buf;
	d->hide = true;
	return 0;
}

static int rv_hide_loop_do_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rv_sys_rp_data *d = (struct rv_sys_rp_data *)ri->data;
	void *lo = (void *)rv_pt_arg(regs, 0);
	char *buf = (char *)rv_pt_arg(regs, 1);

	d->hide = false;
	if (!lo || !rv_match_hidden_rcu(RV_HIDE_LO, lo))
		return 1;
	d->buf = buf;
	d->hide = true;
	return 0;
}

static int rv_hide_sys_enoent_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rv_sys_rp_data *d = (struct rv_sys_rp_data *)ri->data;

	if (d->hide)
		regs_set_return_value(regs, (unsigned long)(long)-ENOENT);
	return 0;
}

static int rv_hide_sys_enxio_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rv_sys_rp_data *d = (struct rv_sys_rp_data *)ri->data;

	if (d->hide)
		regs_set_return_value(regs, (unsigned long)(long)-ENXIO);
	return 0;
}

static int rv_hide_part_zero_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rv_sys_rp_data *d = (struct rv_sys_rp_data *)ri->data;

	if (d->hide && d->buf) {
		memcpy(d->buf, "0\n", 3);
		regs_set_return_value(regs, 2);
	}
	return 0;
}

static int rv_hide_part_stat_zero_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	static const char zstat[] =
		"       0        0        0        0        0        0        0        0        0        0        0        0        0        0        0        0        0\n";
	struct rv_sys_rp_data *d = (struct rv_sys_rp_data *)ri->data;

	if (d->hide && d->buf) {
		memcpy(d->buf, zstat, sizeof(zstat));
		regs_set_return_value(regs, sizeof(zstat) - 1);
	}
	return 0;
}

static int rv_hide_part_inflight_zero_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	static const char zinf[] = "       0        0\n";
	struct rv_sys_rp_data *d = (struct rv_sys_rp_data *)ri->data;

	if (d->hide && d->buf) {
		memcpy(d->buf, zinf, sizeof(zinf));
		regs_set_return_value(regs, sizeof(zinf) - 1);
	}
	return 0;
}

static int rv_hide_loop_status_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rv_sys_rp_data *d = (struct rv_sys_rp_data *)ri->data;
	void *lo = (void *)rv_pt_arg(regs, 0);

	d->hide = false;
	if (!lo || !rv_match_hidden_rcu(RV_HIDE_LO, lo))
		return 1;
	d->hide = true;
	return 0;
}

static int rv_hide_loop_status_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rv_sys_rp_data *d = (struct rv_sys_rp_data *)ri->data;

	if (d->hide)
		regs_set_return_value(regs, (unsigned long)(long)-ENXIO);
	return 0;
}

#ifdef MODULE
static int rv_hide_mod_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rv_seq_rp_data *d = (struct rv_seq_rp_data *)ri->data;
	struct seq_file *m = (struct seq_file *)rv_pt_arg(regs, 0);
	void *p = (void *)rv_pt_arg(regs, 1);

	d->hide = false;
	if (!m || p != &THIS_MODULE->list)
		return 1;
	if (uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return 1;
	d->m = m;
	d->old_count = m->count;
	d->hide = true;
	return 0;
}

static struct kretprobe rv_mod_hide_rp;
static bool rv_mod_hide_armed;
#endif

struct rv_hide_probe {
	const char *sym;
	kretprobe_handler_t entry;
	kretprobe_handler_t ret;
	size_t data_size;
	int fallback_of;
	struct kretprobe rp;
	bool registered;
};

static struct rv_hide_probe rv_loop_probes[] = {
	{ "show_vfsmnt",                    rv_hide_mnt_entry,         rv_hide_seq_ret,         sizeof(struct rv_seq_rp_data), -1 },
	{ "show_mountinfo",                 rv_hide_mnt_entry,         rv_hide_seq_ret,         sizeof(struct rv_seq_rp_data), -1 },
	{ "show_vfsstat",                   rv_hide_mnt_entry,         rv_hide_seq_ret,         sizeof(struct rv_seq_rp_data), -1 },
	{ "show_partition",                 rv_hide_disk_entry,        rv_hide_seq_ret,         sizeof(struct rv_seq_rp_data), -1 },
	{ "diskstats_show",                 rv_hide_disk_entry,        rv_hide_seq_ret,         sizeof(struct rv_seq_rp_data), -1 },
	{ "part_size_show",                 rv_hide_sys_dev_entry,     rv_hide_part_zero_ret,          sizeof(struct rv_sys_rp_data), -1 },
	{ "part_ro_show",                   rv_hide_sys_dev_entry,     rv_hide_part_zero_ret,          sizeof(struct rv_sys_rp_data), -1 },
	{ "disk_ro_show",                   rv_hide_sys_dev_entry,     rv_hide_part_zero_ret,          sizeof(struct rv_sys_rp_data), -1 },
	{ "part_stat_show",                 rv_hide_sys_dev_entry,     rv_hide_part_stat_zero_ret,     sizeof(struct rv_sys_rp_data), -1 },
	{ "part_inflight_show",             rv_hide_sys_dev_entry,     rv_hide_part_inflight_zero_ret, sizeof(struct rv_sys_rp_data), -1 },
	{ "loop_attr_backing_file_show",    rv_hide_sys_dev_entry,     rv_hide_sys_enoent_ret,         sizeof(struct rv_sys_rp_data), -1 },
	{ "loop_attr_offset_show",          rv_hide_sys_dev_entry,     rv_hide_sys_enxio_ret,          sizeof(struct rv_sys_rp_data), -1 },
	{ "loop_attr_sizelimit_show",       rv_hide_sys_dev_entry,     rv_hide_sys_enxio_ret,          sizeof(struct rv_sys_rp_data), -1 },
	{ "loop_attr_autoclear_show",       rv_hide_sys_dev_entry,     rv_hide_sys_enxio_ret,          sizeof(struct rv_sys_rp_data), -1 },
	{ "loop_attr_dio_show",             rv_hide_sys_dev_entry,     rv_hide_sys_enxio_ret,          sizeof(struct rv_sys_rp_data), -1 },
	{ "loop_attr_partscan_show",        rv_hide_sys_dev_entry,     rv_hide_sys_enxio_ret,          sizeof(struct rv_sys_rp_data), -1 },
	{ "loop_get_status",                rv_hide_loop_status_entry, rv_hide_loop_status_ret,        sizeof(struct rv_sys_rp_data), -1 },
	/* Fallbacks if primary symbols are inlined */
	{ "loop_attr_do_show_backing_file", rv_hide_loop_do_entry,     rv_hide_sys_enoent_ret,         sizeof(struct rv_sys_rp_data), 10 },
	{ "loop_attr_do_show_offset",       rv_hide_loop_do_entry,     rv_hide_sys_enxio_ret,          sizeof(struct rv_sys_rp_data), 11 },
	{ "loop_attr_do_show_sizelimit",    rv_hide_loop_do_entry,     rv_hide_sys_enxio_ret,          sizeof(struct rv_sys_rp_data), 12 },
	{ "loop_attr_do_show_autoclear",    rv_hide_loop_do_entry,     rv_hide_sys_enxio_ret,          sizeof(struct rv_sys_rp_data), 13 },
	{ "loop_attr_do_show_dio",          rv_hide_loop_do_entry,     rv_hide_sys_enxio_ret,          sizeof(struct rv_sys_rp_data), 14 },
	{ "loop_attr_do_show_partscan",     rv_hide_loop_do_entry,     rv_hide_sys_enxio_ret,          sizeof(struct rv_sys_rp_data), 15 },
};

static bool rv_loop_probes_armed;
static u32 rv_loop_probes_ok;
static u32 rv_loop_probes_total;

static bool rv_probe_covered(int fallback_of)
{
	while (fallback_of >= 0 && fallback_of < (int)ARRAY_SIZE(rv_loop_probes)) {
		if (rv_loop_probes[fallback_of].registered)
			return true;
		fallback_of = rv_loop_probes[fallback_of].fallback_of;
	}
	return false;
}

void rv_stealth_sync_loop_probes_locked(u32 active_loop_pools)
{
	size_t i;
	u32 ok = 0, total = 0;

	if (active_loop_pools > 0 && !rv_loop_probes_armed) {
		for (i = 0; i < ARRAY_SIZE(rv_loop_probes); i++) {
			struct rv_hide_probe *p = &rv_loop_probes[i];

			if (rv_probe_covered(p->fallback_of)) {
				p->registered = false;
				continue;
			}
			if (p->fallback_of < 0)
				total++;

			memset(&p->rp, 0, sizeof(p->rp));
			p->rp.kp.symbol_name = p->sym;
			p->rp.entry_handler = p->entry;
			p->rp.handler = p->ret;
			p->rp.data_size = p->data_size;
			p->rp.maxactive = 64;
			if (register_kretprobe(&p->rp) == 0) {
				p->registered = true;
				ok++;
			} else {
				p->registered = false;
			}
		}
		rv_loop_probes_ok = ok;
		rv_loop_probes_total = total;
		rv_loop_probes_armed = true;
		rv_dbg("loop stealth armed: %u/%u probes\n", ok, total);
	} else if (active_loop_pools == 0 && rv_loop_probes_armed) {
		for (i = 0; i < ARRAY_SIZE(rv_loop_probes); i++) {
			if (rv_loop_probes[i].registered) {
				unregister_kretprobe(&rv_loop_probes[i].rp);
				rv_loop_probes[i].registered = false;
			}
		}
		rv_loop_probes_ok = 0;
		rv_loop_probes_total = 0;
		rv_loop_probes_armed = false;
		rv_dbg("loop stealth disarmed (0 loop pools)\n");
	}
}

/* --- Optional lazy-armed SELinux AVC engine (0 probes when avc_count == 0) --- */
#define RV_SE_CACHE_SIZE   256
#define RV_SE_PENDING_MAX  32

struct rv_se_av_head {
	u32 allowed;
};

struct rv_se_rp_data {
	struct rv_se_av_head *avd;
	u32 grant_mask;
};

struct rv_se_rule_ent {
	char src_type[RV_SE_TYPE_MAX];
	char tgt_type[RV_SE_TYPE_MAX];
	u32 src_sid;
	u32 tgt_sid;
	u16 tclass;
	u32 grant_mask;
};

struct rv_se_sid_cache {
	u32 sid;
	u64 src_mask;
	u64 tgt_mask;
};

struct rv_se_ruleset {
	struct rcu_head rcu;
	u32 count;
	u32 tclass_mask;
	bool has_other_tclass;
	struct rv_se_sid_cache cache[RV_SE_CACHE_SIZE];
	struct rv_se_rule_ent rules[];
};

static struct rv_se_ruleset __rcu *rv_se_active;
static struct kretprobe rv_se_rp;
static bool rv_se_rp_armed;
static atomic_t rv_se_pending[RV_SE_PENDING_MAX];

static void rv_se_resolve_work_fn(struct work_struct *work);
static DECLARE_WORK(rv_se_work, rv_se_resolve_work_fn);

static inline const struct rv_se_sid_cache *
rv_se_cache_find(struct rv_se_ruleset *rs, u32 sid)
{
	u32 idx = ((sid * 0x9e370001U) >> 24) & (RV_SE_CACHE_SIZE - 1);
	u32 step;

	for (step = 0; step < RV_SE_CACHE_SIZE; step++) {
		struct rv_se_sid_cache *e = &rs->cache[idx];
		u32 esid = smp_load_acquire(&e->sid);

		if (!esid)
			return NULL;
		if (esid == sid)
			return e;
		idx = (idx + 1) & (RV_SE_CACHE_SIZE - 1);
	}
	return NULL;
}

static void rv_se_cache_insert(struct rv_se_ruleset *rs, u32 sid,
			       u64 src_mask, u64 tgt_mask)
{
	u32 idx = ((sid * 0x9e370001U) >> 24) & (RV_SE_CACHE_SIZE - 1);
	u32 step;

	for (step = 0; step < RV_SE_CACHE_SIZE; step++) {
		struct rv_se_sid_cache *e = &rs->cache[idx];

		if (e->sid == sid)
			return;
		if (!e->sid) {
			e->src_mask = src_mask;
			e->tgt_mask = tgt_mask;
			smp_store_release(&e->sid, sid);
			return;
		}
		idx = (idx + 1) & (RV_SE_CACHE_SIZE - 1);
	}
}

static void rv_se_enqueue_sid(u32 sid)
{
	u32 i;

	if ((int)sid <= 0 || !rv_wq || !rv_sym.sec_sid_to_ctx || READ_ONCE(rv_shutting_down))
		return;
	for (i = 0; i < RV_SE_PENDING_MAX; i++) {
		int cur = atomic_read(&rv_se_pending[i]);

		if ((u32)cur == sid)
			return;
		if (cur == 0 && atomic_cmpxchg(&rv_se_pending[i], 0, (int)sid) == 0) {
			queue_work(rv_wq, &rv_se_work);
			return;
		}
	}
}

static void rv_se_resolve_work_fn(struct work_struct *work)
{
	struct rv_se_ruleset *rs;
	bool updated = false;
	u32 i;

	(void)work;
	for (i = 0; i < RV_SE_PENDING_MAX; i++) {
		int raw = atomic_xchg(&rv_se_pending[i], 0);
		u32 sid = (u32)raw;
		char *ctx = NULL;
		u32 len = 0;
		char *p1, *p2, *p3;
		size_t tlen;
		u64 src_mask = 0, tgt_mask = 0;

		if (raw <= 0)
			continue;
		if (rv_sec_sid_to_ctx(sid, &ctx, &len) != 0 || !ctx)
			continue;

		p1 = strchr(ctx, ':');
		p2 = p1 ? strchr(p1 + 1, ':') : NULL;
		if (p2) {
			const char *tp = p2 + 1;

			p3 = strchr(tp, ':');
			tlen = p3 ? (size_t)(p3 - tp) : strlen(tp);

			mutex_lock(&rv_mutex);
			rs = rcu_dereference_protected(rv_se_active, lockdep_is_held(&rv_mutex));
			if (rs && !READ_ONCE(rv_shutting_down) && !rv_se_cache_find(rs, sid)) {
				u32 r;

				for (r = 0; r < rs->count; r++) {
					struct rv_se_rule_ent *rule = &rs->rules[r];

					if (strlen(rule->src_type) == tlen &&
					    !strncmp(tp, rule->src_type, tlen)) {
						src_mask |= BIT_ULL(r);
						if (!READ_ONCE(rule->src_sid))
							WRITE_ONCE(rule->src_sid, sid);
					}
					if (strlen(rule->tgt_type) == tlen &&
					    !strncmp(tp, rule->tgt_type, tlen)) {
						tgt_mask |= BIT_ULL(r);
						if (!READ_ONCE(rule->tgt_sid))
							WRITE_ONCE(rule->tgt_sid, sid);
					}
				}
				rv_se_cache_insert(rs, sid, src_mask, tgt_mask);
				if (src_mask || tgt_mask)
					updated = true;
			}
			mutex_unlock(&rv_mutex);
		}
		kfree(ctx);
	}
	if (updated && rv_se_rp_armed && !READ_ONCE(rv_shutting_down))
		rv_se_flush_avc();
}

static int rv_se_compute_av_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rv_se_rp_data *d = (struct rv_se_rp_data *)ri->data;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
	u32 ssid = (u32)rv_pt_arg(regs, 0);
	u32 tsid = (u32)rv_pt_arg(regs, 1);
	u16 tclass = (u16)rv_pt_arg(regs, 2);
	struct rv_se_av_head *avd = (struct rv_se_av_head *)rv_pt_arg(regs, 3);
#else
	u32 ssid = (u32)rv_pt_arg(regs, 1);
	u32 tsid = (u32)rv_pt_arg(regs, 2);
	u16 tclass = (u16)rv_pt_arg(regs, 3);
	struct rv_se_av_head *avd = (struct rv_se_av_head *)rv_pt_arg(regs, 4);
#endif
	struct rv_se_ruleset *rs;
	const struct rv_se_sid_cache *src_ce = NULL, *tgt_ce = NULL;
	bool src_looked = false, tgt_looked = false;
	bool enq_src = false, enq_tgt = false;
	u32 mask = 0, i;

	if (READ_ONCE(rv_shutting_down) || !ssid || !tsid || !avd)
		return 1;

	rcu_read_lock();
	rs = rcu_dereference(rv_se_active);
	if (rs && rs->count) {
		if (tclass < 32) {
			if (!(rs->tclass_mask & (1U << tclass)))
				goto out_rcu;
		} else if (!rs->has_other_tclass) {
			goto out_rcu;
		}

		for (i = 0; i < rs->count; i++) {
			const struct rv_se_rule_ent *rule = &rs->rules[i];
			u32 r_src, r_tgt;
			bool src_ok, tgt_ok;

			if (rule->tclass != tclass)
				continue;

			r_src = READ_ONCE(rule->src_sid);
			if (r_src == ssid) {
				src_ok = true;
			} else {
				if (!src_looked) {
					src_ce = rv_se_cache_find(rs, ssid);
					src_looked = true;
				}
				src_ok = src_ce && (src_ce->src_mask & BIT_ULL(i));
				if (!src_ok && !r_src && !src_ce && !enq_src) {
					rv_se_enqueue_sid(ssid);
					enq_src = true;
				}
			}
			if (!src_ok)
				continue;

			r_tgt = READ_ONCE(rule->tgt_sid);
			if (r_tgt == tsid) {
				tgt_ok = true;
			} else {
				if (!tgt_looked) {
					tgt_ce = rv_se_cache_find(rs, tsid);
					tgt_looked = true;
				}
				tgt_ok = tgt_ce && (tgt_ce->tgt_mask & BIT_ULL(i));
				if (!tgt_ok && !tgt_ce && !enq_tgt) {
					rv_se_enqueue_sid(tsid);
					enq_tgt = true;
				}
			}
			if (tgt_ok)
				mask |= rule->grant_mask;
		}
	}
out_rcu:
	rcu_read_unlock();

	if (!mask)
		return 1;
	d->avd = avd;
	d->grant_mask = mask;
	return 0;
}

static int rv_se_compute_av_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rv_se_rp_data *d = (struct rv_se_rp_data *)ri->data;

	if (d->avd && d->grant_mask)
		d->avd->allowed |= d->grant_mask;
	return 0;
}

static void rv_se_seed_sids(struct rv_se_rule_ent *rule)
{
	char ctx[RV_SE_CTX_MAX];
	u32 sid = 0;

	if (!rv_sym.sec_ctx_to_sid)
		return;
	snprintf(ctx, sizeof(ctx), "u:r:%s:s0", rule->src_type);
	if (!rv_sec_ctx_to_sid(ctx, &sid, GFP_KERNEL) && sid)
		WRITE_ONCE(rule->src_sid, sid);

	sid = 0;
	if (rule->tclass == RV_SECLASS_PROCESS)
		snprintf(ctx, sizeof(ctx), "u:r:%s:s0", rule->tgt_type);
	else
		snprintf(ctx, sizeof(ctx), "u:object_r:%s:s0", rule->tgt_type);
	if (!rv_sec_ctx_to_sid(ctx, &sid, GFP_KERNEL) && sid) {
		WRITE_ONCE(rule->tgt_sid, sid);
		return;
	}
	if (rule->tclass == RV_SECLASS_DIR) {
		snprintf(ctx, sizeof(ctx), "u:r:%s:s0", rule->tgt_type);
		if (!rv_sec_ctx_to_sid(ctx, &sid, GFP_KERNEL) && sid)
			WRITE_ONCE(rule->tgt_sid, sid);
	}
}

int rv_stealth_apply_avc_locked(const struct rv_se_avc_wire *rules, u32 count)
{
	struct rv_se_ruleset *new_rs = NULL, *old_rs;
	u32 i;

	if (count > RV_MAX_SE_AVC)
		return -E2BIG;

	if (count > 0) {
		new_rs = kzalloc(sizeof(*new_rs) + (size_t)count * sizeof(new_rs->rules[0]),
				 GFP_KERNEL);
		if (!new_rs)
			return -ENOMEM;
		new_rs->count = count;
		for (i = 0; i < count; i++) {
			strscpy(new_rs->rules[i].src_type, rules[i].src_type, RV_SE_TYPE_MAX);
			strscpy(new_rs->rules[i].tgt_type, rules[i].tgt_type, RV_SE_TYPE_MAX);
			new_rs->rules[i].tclass = rules[i].tclass;
			new_rs->rules[i].grant_mask = rules[i].grant_mask;
			if (rules[i].tclass < 32)
				new_rs->tclass_mask |= (1U << rules[i].tclass);
			else
				new_rs->has_other_tclass = true;
			rv_se_seed_sids(&new_rs->rules[i]);
		}
	}

	for (i = 0; i < RV_SE_PENDING_MAX; i++)
		atomic_set(&rv_se_pending[i], 0);

	old_rs = rcu_dereference_protected(rv_se_active, lockdep_is_held(&rv_mutex));
	rcu_assign_pointer(rv_se_active, new_rs);
	if (old_rs)
		kfree_rcu(old_rs, rcu);

	if (count > 0 && !rv_se_rp_armed && rv_sym.sec_sid_to_ctx) {
		memset(&rv_se_rp, 0, sizeof(rv_se_rp));
		rv_se_rp.kp.symbol_name = "security_compute_av";
		rv_se_rp.entry_handler = rv_se_compute_av_entry;
		rv_se_rp.handler = rv_se_compute_av_ret;
		rv_se_rp.data_size = sizeof(struct rv_se_rp_data);
		rv_se_rp.maxactive = 64;
		if (register_kretprobe(&rv_se_rp) == 0)
			rv_se_rp_armed = true;
	} else if (count == 0 && rv_se_rp_armed) {
		unregister_kretprobe(&rv_se_rp);
		rv_se_rp_armed = false;
	}

	if (rv_se_rp_armed || old_rs)
		rv_se_flush_avc();
	return 0;
}

void rv_stealth_clear_avc_locked(void)
{
	rv_stealth_apply_avc_locked(NULL, 0);
}

int rv_stealth_init(void)
{
#ifdef MODULE
	memset(&rv_mod_hide_rp, 0, sizeof(rv_mod_hide_rp));
	rv_mod_hide_rp.kp.symbol_name = "m_show";
	rv_mod_hide_rp.entry_handler = rv_hide_mod_entry;
	rv_mod_hide_rp.handler = rv_hide_seq_ret;
	rv_mod_hide_rp.data_size = sizeof(struct rv_seq_rp_data);
	rv_mod_hide_rp.maxactive = 32;
	if (register_kretprobe(&rv_mod_hide_rp) == 0)
		rv_mod_hide_armed = true;
#endif
	return 0;
}

void rv_stealth_exit(void)
{
	mutex_lock(&rv_mutex);
	rv_stealth_clear_avc_locked();
	rv_stealth_sync_loop_probes_locked(0);
	mutex_unlock(&rv_mutex);
#ifdef MODULE
	if (rv_mod_hide_armed) {
		unregister_kretprobe(&rv_mod_hide_rp);
		rv_mod_hide_armed = false;
	}
#endif
	cancel_work_sync(&rv_se_work);
}

void rv_stealth_get_stats(u32 *ok, u32 *total, u32 *avc_rules,
			  u8 *avc_armed, u8 *loop_armed)
{
	struct rv_se_ruleset *rs;

	*ok = rv_loop_probes_ok;
	*total = rv_loop_probes_total;
	*avc_armed = rv_se_rp_armed ? 1 : 0;
	*loop_armed = rv_loop_probes_armed ? 1 : 0;

	rcu_read_lock();
	rs = rcu_dereference(rv_se_active);
	*avc_rules = rs ? rs->count : 0;
	rcu_read_unlock();
}

#else /* !CONFIG_KRETPROBES || !CONFIG_KPROBES */

void rv_stealth_sync_loop_probes_locked(u32 active_loop_pools) { (void)active_loop_pools; }
int rv_stealth_apply_avc_locked(const struct rv_se_avc_wire *rules, u32 count)
{
	(void)rules;
	return count ? -EOPNOTSUPP : 0;
}
void rv_stealth_clear_avc_locked(void) {}
int rv_stealth_init(void) { return 0; }
void rv_stealth_exit(void) {}
void rv_stealth_get_stats(u32 *ok, u32 *total, u32 *avc_rules,
			  u8 *avc_armed, u8 *loop_armed)
{
	*ok = 0;
	*total = 0;
	*avc_rules = 0;
	*avc_armed = 0;
	*loop_armed = 0;
}

#endif
