// SPDX-License-Identifier: GPL-2.0
// chmod() 에서 LSM 훅의 eBPF 프로그램까지
// 리눅스 커널 v7.0 에서 필요한 함수만 그대로 옮겼다. 읽기용이라 따로 컴파일되지 않는다.
// 저작권은 각 원본 파일의 저작자에게 있다. 원본 위치는 함수마다 적었다.

// ----------------------------------------------------------------------
// 1. 이름으로 파일을 찾는다
// https://github.com/torvalds/linux/blob/v7.0/fs/open.c#L669-L692
// ----------------------------------------------------------------------
static int do_fchmodat(int dfd, const char __user *filename, umode_t mode,
		       unsigned int flags)
{
	struct path path;
	int error;
	unsigned int lookup_flags;

	if (unlikely(flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)))
		return -EINVAL;

	lookup_flags = (flags & AT_SYMLINK_NOFOLLOW) ? 0 : LOOKUP_FOLLOW;
	CLASS(filename_uflags, name)(filename, flags);
retry:
	error = filename_lookup(dfd, name, lookup_flags, &path, NULL);
	if (!error) {
		error = chmod_common(&path, mode);
		path_put(&path);
		if (retry_estale(error, lookup_flags)) {
			lookup_flags |= LOOKUP_REVAL;
			goto retry;
		}
	}
	return error;
}

// ----------------------------------------------------------------------
// 2. 권한을 바꾸기 전에 security_path_chmod() 로 묻고, 0 이 아니면 그만둔다
// https://github.com/torvalds/linux/blob/v7.0/fs/open.c#L620-L651
// ----------------------------------------------------------------------
int chmod_common(const struct path *path, umode_t mode)
{
	struct inode *inode = path->dentry->d_inode;
	struct delegated_inode delegated_inode = { };
	struct iattr newattrs;
	int error;

	error = mnt_want_write(path->mnt);
	if (error)
		return error;
retry_deleg:
	error = inode_lock_killable(inode);
	if (error)
		goto out_mnt_unlock;
	error = security_path_chmod(path, mode);
	if (error)
		goto out_unlock;
	newattrs.ia_mode = (mode & S_IALLUGO) | (inode->i_mode & ~S_IALLUGO);
	newattrs.ia_valid = ATTR_MODE | ATTR_CTIME;
	error = notify_change(mnt_idmap(path->mnt), path->dentry,
			      &newattrs, &delegated_inode);
out_unlock:
	inode_unlock(inode);
	if (is_delegated(&delegated_inode)) {
		error = break_deleg_wait(&delegated_inode);
		if (!error)
			goto retry_deleg;
	}
out_mnt_unlock:
	mnt_drop_write(path->mnt);
	return error;
}

// ----------------------------------------------------------------------
// 3. 훅에 등록된 함수를 차례로 부른다
// https://github.com/torvalds/linux/blob/v7.0/security/security.c#L1552-L1557
// ----------------------------------------------------------------------
int security_path_chmod(const struct path *path, umode_t mode)
{
	if (unlikely(IS_PRIVATE(d_backing_inode(path->dentry))))
		return 0;
	return call_int_hook(path_chmod, path, mode);
}

// ----------------------------------------------------------------------
// 4. 훅마다 하나씩 있는 빈 함수를 만드는 매크로. path_chmod 훅에서는 bpf_lsm_path_chmod() 가 된다
// https://github.com/torvalds/linux/blob/v7.0/kernel/bpf/bpf_lsm.c#L24-L28
// ----------------------------------------------------------------------
#define LSM_HOOK(RET, DEFAULT, NAME, ...)	\
__weak noinline RET bpf_lsm_##NAME(__VA_ARGS__)	\
{						\
	return DEFAULT;				\
}

// ----------------------------------------------------------------------
// 5. 빈 함수를 훅에 등록하는 목록
// https://github.com/torvalds/linux/blob/v7.0/security/bpf/hooks.c#L10-L16
// ----------------------------------------------------------------------
static struct security_hook_list bpf_lsm_hooks[] __ro_after_init = {
	#define LSM_HOOK(RET, DEFAULT, NAME, ...) \
	LSM_HOOK_INIT(NAME, bpf_lsm_##NAME),
	#include <linux/lsm_hook_defs.h>
	#undef LSM_HOOK
	LSM_HOOK_INIT(inode_free_security, bpf_inode_storage_free),
};
