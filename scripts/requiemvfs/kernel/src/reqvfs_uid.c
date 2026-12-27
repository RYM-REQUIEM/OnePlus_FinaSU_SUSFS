// SPDX-License-Identifier: GPL-2.0
/*
 * RequiemVFS UID Isolation & 1024-bit Bloom Filter Engine
 *
 * Hot-path cost when no UIDs are isolated: 1 hardware NOP (static_branch_unlikely).
 * Hot-path cost when UIDs are active: 1 RCU pointer load + 1 bitmask test in L1 cache.
 */
#include "reqvfs_internal.h"

DEFINE_STATIC_KEY_FALSE(rv_uid_check_key);
bool rv_block_isolated_uids;

static struct rv_uid_array __rcu *rv_uids;

static inline void rv_uid_bloom_set(struct rv_uid_array *arr, uid_t uid)
{
	arr->bloom[(uid >> 6) & (RV_UID_BLOOM_WORDS - 1)] |= 1ULL << (uid & 63);
}

static __always_inline bool rv_is_isolated_uid_blocked(uid_t uid)
{
	if (unlikely(READ_ONCE(rv_block_isolated_uids))) {
		uid_t app_id = uid % 100000U;

		return app_id >= 90000U && app_id <= 99999U;
	}
	return false;
}

static inline void rv_uid_key_sync(bool has_uids)
{
	if (has_uids) {
		if (!static_branch_unlikely(&rv_uid_check_key))
			static_branch_enable(&rv_uid_check_key);
	} else {
		if (static_branch_unlikely(&rv_uid_check_key))
			static_branch_disable(&rv_uid_check_key);
	}
}

bool rv_is_uid_blocked_rcu(uid_t uid)
{
	struct rv_uid_array *arr;
	u32 lo, hi;

	if (rv_is_isolated_uid_blocked(uid))
		return true;

	if (likely(!static_branch_unlikely(&rv_uid_check_key)))
		return false;

	arr = rcu_dereference(rv_uids);
	if (!arr || !arr->count)
		return false;

	if (!rv_uid_bloom_test(arr, uid))
		return false;

	/* Binary search on sorted uids[] */
	lo = 0;
	hi = arr->count;
	while (lo < hi) {
		u32 mid = lo + ((hi - lo) >> 1);
		uid_t v = arr->uids[mid];

		if (v == uid)
			return true;
		if (v < uid)
			lo = mid + 1;
		else
			hi = mid;
	}
	return false;
}

bool rv_is_uid_blocked(uid_t uid)
{
	bool blocked;

	if (likely(!static_branch_unlikely(&rv_uid_check_key)))
		return rv_is_isolated_uid_blocked(uid);

	rcu_read_lock();
	blocked = rv_is_uid_blocked_rcu(uid);
	rcu_read_unlock();
	return blocked;
}

int rv_uid_add_locked(uid_t uid)
{
	struct rv_uid_array *old = rcu_dereference_protected(rv_uids, lockdep_is_held(&rv_mutex));
	struct rv_uid_array *arr;
	u32 old_cnt = old ? old->count : 0;
	u32 i, pos = 0;

	if (old) {
		for (i = 0; i < old_cnt; i++) {
			if (old->uids[i] == uid)
				return 0; /* Idempotent */
			if (old->uids[i] < uid)
				pos = i + 1;
		}
	}

	arr = kzalloc(sizeof(*arr) + (size_t)(old_cnt + 1) * sizeof(uid_t), GFP_KERNEL);
	if (!arr)
		return -ENOMEM;

	arr->count = old_cnt + 1;
	for (i = 0; i < pos; i++) {
		arr->uids[i] = old->uids[i];
		rv_uid_bloom_set(arr, arr->uids[i]);
	}
	arr->uids[pos] = uid;
	rv_uid_bloom_set(arr, uid);
	for (i = pos; i < old_cnt; i++) {
		arr->uids[i + 1] = old->uids[i];
		rv_uid_bloom_set(arr, arr->uids[i + 1]);
	}

	rcu_assign_pointer(rv_uids, arr);
	rv_uid_key_sync(true);
	if (old)
		kfree_rcu(old, rcu);
	return 0;
}

int rv_uid_del_locked(uid_t uid)
{
	struct rv_uid_array *old = rcu_dereference_protected(rv_uids, lockdep_is_held(&rv_mutex));
	struct rv_uid_array *arr = NULL;
	u32 i, out = 0;
	bool found = false;

	if (!old || !old->count)
		return -ENOENT;

	for (i = 0; i < old->count; i++) {
		if (old->uids[i] == uid) {
			found = true;
			break;
		}
	}
	if (!found)
		return -ENOENT;

	if (old->count > 1) {
		arr = kzalloc(sizeof(*arr) + (size_t)(old->count - 1) * sizeof(uid_t), GFP_KERNEL);
		if (!arr)
			return -ENOMEM;
		arr->count = old->count - 1;
		for (i = 0; i < old->count; i++) {
			if (old->uids[i] == uid)
				continue;
			arr->uids[out++] = old->uids[i];
			rv_uid_bloom_set(arr, old->uids[i]);
		}
	}

	rcu_assign_pointer(rv_uids, arr);
	rv_uid_key_sync(arr != NULL);
	kfree_rcu(old, rcu);
	return 0;
}

int rv_uid_set_batch_locked(const u32 *uids, u32 count)
{
	struct rv_uid_array *old = rcu_dereference_protected(rv_uids, lockdep_is_held(&rv_mutex));
	struct rv_uid_array *arr = NULL;
	u32 i, j, uniq = 0;

	if (count > 8192U)
		return -E2BIG;

	if (count > 0) {
		arr = kzalloc(sizeof(*arr) + (size_t)count * sizeof(uid_t), GFP_KERNEL);
		if (!arr)
			return -ENOMEM;
		for (i = 0; i < count; i++)
			arr->uids[i] = (uid_t)uids[i];
		/* insertion sort small/moderate array and deduplicate in place */
		for (i = 1; i < count; i++) {
			uid_t key = arr->uids[i];

			j = i;
			while (j > 0 && arr->uids[j - 1] > key) {
				arr->uids[j] = arr->uids[j - 1];
				j--;
			}
			arr->uids[j] = key;
		}
		for (i = 0; i < count; i++) {
			if (uniq == 0 || arr->uids[i] != arr->uids[uniq - 1]) {
				arr->uids[uniq++] = arr->uids[i];
				rv_uid_bloom_set(arr, arr->uids[i]);
			}
		}
		arr->count = uniq;
	}

	rcu_assign_pointer(rv_uids, arr);
	rv_uid_key_sync(arr != NULL && arr->count > 0);
	if (old)
		kfree_rcu(old, rcu);
	return 0;
}

void rv_uid_clear_locked(void)
{
	struct rv_uid_array *old = rcu_dereference_protected(rv_uids, lockdep_is_held(&rv_mutex));

	RCU_INIT_POINTER(rv_uids, NULL);
	rv_uid_key_sync(false);
	if (old)
		kfree_rcu(old, rcu);
}

u32 rv_uid_count_locked(void)
{
	struct rv_uid_array *arr = rcu_dereference_protected(rv_uids, lockdep_is_held(&rv_mutex));

	return arr ? arr->count : 0;
}

int rv_uid_list_copy(u32 *dst, u32 max_items, u32 start_idx, u32 *out_written, u32 *out_next)
{
	struct rv_uid_array *arr;
	u32 written = 0;
	u32 idx = start_idx;

	rcu_read_lock();
	arr = rcu_dereference(rv_uids);
	if (arr) {
		while (idx < arr->count && written < max_items) {
			dst[written++] = (u32)arr->uids[idx++];
		}
	}
	*out_written = written;
	*out_next = (arr && idx < arr->count) ? idx : ~0U;
	rcu_read_unlock();
	return 0;
}

void rv_uid_set_isolated(bool block)
{
	WRITE_ONCE(rv_block_isolated_uids, block);
}
