/* SPDX-License-Identifier: GPL-2.0 */
/*
 * RequiemVFS UAPI — Shared Binary Protocol (Kernel C11 <-> Userspace C++20)
 *
 * Transport: multipage add_key("reqvfs", "ctl", &rv_key_desc, sizeof(rv_key_desc), -1)
 * Zero /dev, /proc, or /sys nodes required. Up to 1 MiB per single syscall.
 */
#ifndef _REQUIEM_VFS_UAPI_H
#define _REQUIEM_VFS_UAPI_H

#ifdef __KERNEL__
#include <linux/types.h>
#define RV_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#else
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
#define RV_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define RV_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif
#endif

#define RV_KEY_TYPE_NAME     "reqvfs"
#define RV_KEY_DESC_NAME     "ctl"

#define RV_MAGIC             0x5245515646533031ULL /* "REQVFS01" */
#define RV_ABI_VERSION       1U
#define RV_DRIVER_VERSION    "1.0.0"

#define RV_MAX_PAYLOAD       (1024U * 1024U)       /* 1 MiB multipage envelope */
#define RV_MIN_PAYLOAD       4096U
#define RV_MAX_POOLS         64U                   /* pool 0 = host fs, 1..63 = detached fd pools */
#define RV_MAX_SE_CTX        256U                  /* interned SELinux context table */
#define RV_MAX_SE_AVC        64U                   /* optional lazy-armed AVC rules */
#define RV_SE_TYPE_MAX       64U
#define RV_SE_CTX_MAX        128U
#define RV_OWNER_INHERIT     0xFFFFFFFFU

/* Driver capability / feature flags reported in rv_info_reply.features */
#define RV_FEAT_BUILTIN          (1U << 0)
#define RV_FEAT_MULTIPAGE        (1U << 1)
#define RV_FEAT_TX_ATOMIC        (1U << 2)
#define RV_FEAT_DETACHED_POOLS   (1U << 3)
#define RV_FEAT_UID_BLOOM        (1U << 4)
#define RV_FEAT_SELINUX_INHERIT  (1U << 5)
#define RV_FEAT_SELINUX_AVC      (1U << 6)
#define RV_FEAT_LOOP_STEALTH     (1U << 7)
#define RV_FEAT_PANIC_GUARD      (1U << 8)
#define RV_FEAT_DIRECT_PAGECACHE (1U << 9)
#define RV_FEAT_STOCK_INO        (1U << 10)
#define RV_FEAT_UID_BATCH        (1U << 11)
#define RV_FEAT_TELEMETRY        (1U << 12)
#define RV_FEAT_INLINE_SYMLINK   (1U << 13)
#define RV_FEAT_COPY_UP          (1U << 14)

/* Transaction flags (RV_CMD_TX_BEGIN arg0) */
#define RV_TX_FULL_REPLACE   (1U << 0) /* Replace entire rule/pool table atomically */
#define RV_TX_DELTA          (1U << 1) /* Copy-on-write delta on top of live rules */

/* Rule flags (rv_rule_wire.flags) */
#define RV_F_IS_DIR          (1U << 0) /* Backing target is a directory */
#define RV_F_VIRTUAL_DIR     (1U << 1) /* Synthetic intermediate directory */
#define RV_F_WHITEOUT        (1U << 2) /* Hide target entry (-ENOENT / omit from readdir) */
#define RV_F_OPAQUE          (1U << 3) /* Hide all stock children of this directory */
#define RV_F_SYMLINK         (1U << 4) /* Backing target is a symlink */
#define RV_F_WRITABLE        (1U << 5) /* Allow write_iter / setattr / fsync on host backing */
#define RV_F_PRESERVE_DAC    (1U << 6) /* Keep explicit/backing DAC instead of cloning stock */
#define RV_F_STOCK_TIMES     (1U << 7) /* Clone target partition/stock timestamps */
#define RV_F_SPOOF_STOCK_INO (1U << 8) /* Clone native stock st_ino on replaced entries */
#define RV_F_INLINE_SYMLINK  (1U << 9) /* rpath holds symlink target inline in kernel memory */
#define RV_F_COPY_UP         (1U << 10) /* Transparent in-kernel copy-up on write over RO/pool */

/* Delete flags (rv_del_wire.flags) */
#define RV_DEL_EXACT         (1U << 0) /* Match vpath + uid/deny range */
#define RV_DEL_BY_TAG        (1U << 1) /* Drop every rule matching mod_tag */
#define RV_DEL_PREFIX        (1U << 2) /* Drop rules under vpath prefix */

/* Clear flags (RV_CMD_CLEAR_ALL arg0) */
#define RV_CLEAR_RULES       (1U << 0)
#define RV_CLEAR_UIDS        (1U << 1)
#define RV_CLEAR_POOLS       (1U << 2)
#define RV_CLEAR_SE_AVC      (1U << 3)
#define RV_CLEAR_DETACH_SB   (1U << 4) /* Unhook superblocks & drain RCU for rmmod */

/* SELinux AVC class constants (matching Android/Linux policy classes) */
#define RV_SECLASS_PROCESS   2U
#define RV_SECLASS_FILE      7U
#define RV_SECLASS_DIR       8U

/* SELinux AVC permission bitmasks */
#define RV_SEPERM_FILE_READ     (1U << 1)
#define RV_SEPERM_FILE_GETATTR  (1U << 4)
#define RV_SEPERM_FILE_EXECUTE  (1U << 14)
#define RV_SEPERM_FILE_OPEN     (1U << 18)
#define RV_SEPERM_DIR_SEARCH    (1U << 28)
#define RV_SEPERM_PROC_SETSCHED (1U << 9)

enum rv_cmd {
	RV_CMD_UNSPEC            = 0,
	RV_CMD_GET_INFO          = 1,

	/* Atomic transaction commands */
	RV_CMD_TX_BEGIN          = 10,
	RV_CMD_TX_SET_SE_TABLE   = 11,
	RV_CMD_TX_BIND_POOL      = 12,
	RV_CMD_TX_ADD_RULES      = 13,
	RV_CMD_TX_DEL_RULES      = 14,
	RV_CMD_TX_SET_SE_AVC     = 15,
	RV_CMD_TX_COMMIT         = 16,
	RV_CMD_TX_ABORT          = 17,

	/* Per-UID isolation / stealth commands */
	RV_CMD_UID_ADD           = 20,
	RV_CMD_UID_DEL           = 21,
	RV_CMD_UID_CLEAR         = 22,
	RV_CMD_UID_LIST          = 23,
	RV_CMD_UID_SET_ISOLATED  = 24,
	RV_CMD_UID_SET_BATCH     = 25,
	RV_CMD_SET_COPYUP_DIR    = 26,

	/* Diagnostics / inspection / teardown */
	RV_CMD_LIST_RULES        = 30,
	RV_CMD_LIST_POOLS        = 31,
	RV_CMD_STATS_BY_TAG      = 32,
	RV_CMD_CLEAR_ALL         = 40,
};

/* Passed as data payload to add_key(2) */
struct rv_key_desc {
	uint64_t user_addr;
	uint32_t total_size;
	uint32_t flags;
} __attribute__((packed));

RV_STATIC_ASSERT(sizeof(struct rv_key_desc) == 16, "rv_key_desc size mismatch");

/* Header at the start of the page-aligned shared user buffer */
struct rv_payload_hdr {
	uint64_t magic;
	uint32_t abi_version;
	uint32_t cmd;
	int32_t  status;
	uint32_t arg0;
	uint32_t arg1;
	uint32_t data_size;
} __attribute__((packed));

RV_STATIC_ASSERT(sizeof(struct rv_payload_hdr) == 32, "rv_payload_hdr size mismatch");

/* Reply body for RV_CMD_GET_INFO */
struct rv_info_reply {
	uint32_t abi_version;
	uint32_t features;
	uint64_t epoch;
	uint64_t hits_lookup;
	uint64_t hits_open;
	uint32_t active_rules;
	uint32_t active_opaque;
	uint32_t active_pools;
	uint32_t active_uids;
	uint32_t se_avc_rules;
	uint32_t stealth_hooks_ok;
	uint32_t stealth_hooks_total;
	int32_t  inflight;
	uint8_t  isolated_blocked;
	uint8_t  tx_in_progress;
	uint8_t  avc_hook_armed;
	uint8_t  loop_stealth_armed;
	char     version[32];
} __attribute__((packed));

RV_STATIC_ASSERT(sizeof(struct rv_info_reply) == 100, "rv_info_reply size mismatch");

/* Entry for RV_CMD_TX_BIND_POOL */
struct rv_pool_bind_wire {
	uint16_t pool_id;      /* 1..63 */
	uint16_t flags;        /* RV_POOL_F_* */
	int32_t  mnt_fd;       /* O_RDONLY|O_DIRECTORY fd of detached fsmount() or dir */
} __attribute__((packed));

#define RV_POOL_F_DETACHED_LOOP (1U << 0) /* Expect loop backing; arm stealth if loop bdev */
#define RV_POOL_F_KEEP_EXISTING (1U << 1) /* Delta TX: keep existing pinned pool_id */
#define RV_POOL_F_UNBIND        (1U << 2) /* Delta TX: drop pool_id on commit */

RV_STATIC_ASSERT(sizeof(struct rv_pool_bind_wire) == 8, "rv_pool_bind_wire size mismatch");

/* Entry for RV_CMD_TX_SET_SE_TABLE: header followed by ctx_len bytes (no NUL required) */
struct rv_se_ctx_wire {
	uint16_t ctx_id;       /* 1..255 (0 reserved for auto-inherit) */
	uint16_t ctx_len;
} __attribute__((packed));

RV_STATIC_ASSERT(sizeof(struct rv_se_ctx_wire) == 4, "rv_se_ctx_wire size mismatch");

/* Entry for RV_CMD_TX_ADD_RULES and RV_CMD_LIST_RULES */
struct rv_rule_wire {
	uint32_t flags;
	uint32_t uid_start;
	uint32_t uid_end;
	uint32_t deny_start;
	uint32_t deny_end;
	uint32_t mode;         /* 0 = inherit, else S_IFMT-masked permission bits (e.g. 0644) */
	uint32_t uid_owner;    /* RV_OWNER_INHERIT = inherit */
	uint32_t gid_owner;    /* RV_OWNER_INHERIT = inherit */
	uint16_t pool_id;      /* 0 = absolute host path, 1..63 = relative to pool root */
	uint16_t se_ctx_id;    /* 0 = auto-inherit stock/parent context */
	uint16_t mod_tag;      /* Module tag ID for O(1)/atomic per-module unload/reload */
	uint16_t reserved;
	uint16_t vpath_len;
	uint16_t rpath_len;
} __attribute__((packed));

RV_STATIC_ASSERT(sizeof(struct rv_rule_wire) == 44, "rv_rule_wire size mismatch");

/* Entry for RV_CMD_TX_DEL_RULES: followed by vpath_len bytes (may be 0 for RV_DEL_BY_TAG) */
struct rv_del_wire {
	uint32_t flags;
	uint32_t uid_start;
	uint32_t uid_end;
	uint32_t deny_start;
	uint32_t deny_end;
	uint16_t mod_tag;
	uint16_t vpath_len;
} __attribute__((packed));

RV_STATIC_ASSERT(sizeof(struct rv_del_wire) == 24, "rv_del_wire size mismatch");

/* Entry for RV_CMD_TX_SET_SE_AVC */
struct rv_se_avc_wire {
	uint16_t tclass;
	uint16_t reserved;
	uint32_t grant_mask;
	char     src_type[RV_SE_TYPE_MAX];
	char     tgt_type[RV_SE_TYPE_MAX];
} __attribute__((packed));

RV_STATIC_ASSERT(sizeof(struct rv_se_avc_wire) == 136, "rv_se_avc_wire size mismatch");

/* Reply entry for RV_CMD_LIST_POOLS */
struct rv_pool_info_wire {
	uint16_t pool_id;
	uint16_t flags;
	uint32_t rule_refs;
	uint32_t is_loop;
	uint32_t fs_magic;
} __attribute__((packed));

RV_STATIC_ASSERT(sizeof(struct rv_pool_info_wire) == 16, "rv_pool_info_wire size mismatch");

/* Reply entry for RV_CMD_STATS_BY_TAG */
struct rv_tag_stat_wire {
	uint16_t mod_tag;
	uint16_t reserved;
	uint32_t rule_count;
	uint64_t hits_lookup;
	uint64_t hits_open;
} __attribute__((packed));

RV_STATIC_ASSERT(sizeof(struct rv_tag_stat_wire) == 24, "rv_tag_stat_wire size mismatch");

#endif /* _REQUIEM_VFS_UAPI_H */
