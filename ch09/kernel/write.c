// SPDX-License-Identifier: GPL-2.0
// write() 에서 쓰기 전 확인까지
// 리눅스 커널 v7.0 에서 필요한 함수만 그대로 옮겼다. 읽기용이라 따로 컴파일되지 않는다.
// 저작권은 각 원본 파일의 저작자에게 있다. 원본 위치는 함수마다 적었다.

// ----------------------------------------------------------------------
// 1. vfs_write(): rw_verify_area() 가 0 이 아니면 쓰지 않고 돌아간다
// https://github.com/torvalds/linux/blob/v7.0/fs/read_write.c#L668-L698
// ----------------------------------------------------------------------
ssize_t vfs_write(struct file *file, const char __user *buf, size_t count, loff_t *pos)
{
	ssize_t ret;

	if (!(file->f_mode & FMODE_WRITE))
		return -EBADF;
	if (!(file->f_mode & FMODE_CAN_WRITE))
		return -EINVAL;
	if (unlikely(!access_ok(buf, count)))
		return -EFAULT;

	ret = rw_verify_area(WRITE, file, pos, count);
	if (ret)
		return ret;
	if (count > MAX_RW_COUNT)
		count =  MAX_RW_COUNT;
	file_start_write(file);
	if (file->f_op->write)
		ret = file->f_op->write(file, buf, count, pos);
	else if (file->f_op->write_iter)
		ret = new_sync_write(file, buf, count, pos);
	else
		ret = -EINVAL;
	if (ret > 0) {
		fsnotify_modify(file);
		add_wchar(current, ret);
	}
	inc_syscw(current);
	file_end_write(file);
	return ret;
}

// ----------------------------------------------------------------------
// 2. rw_verify_area(): 위치를 확인하고 security_file_permission() 으로 묻는다
// https://github.com/torvalds/linux/blob/v7.0/fs/read_write.c#L453-L480
// ----------------------------------------------------------------------
int rw_verify_area(int read_write, struct file *file, const loff_t *ppos, size_t count)
{
	int mask = read_write == READ ? MAY_READ : MAY_WRITE;
	int ret;

	if (unlikely((ssize_t) count < 0))
		return -EINVAL;

	if (ppos) {
		loff_t pos = *ppos;

		if (unlikely(pos < 0)) {
			if (!unsigned_offsets(file))
				return -EINVAL;
			if (count >= -pos) /* both values are in 0..LLONG_MAX */
				return -EOVERFLOW;
		} else if (unlikely((loff_t) (pos + count) < 0)) {
			if (!unsigned_offsets(file))
				return -EINVAL;
		}
	}

	ret = security_file_permission(file, mask);
	if (ret)
		return ret;

	return fsnotify_file_area_perm(file, mask, ppos, count);
}

// ----------------------------------------------------------------------
// 3. security_file_permission(): 훅에 등록된 함수를 차례로 부른다
// https://github.com/torvalds/linux/blob/v7.0/security/security.c#L2365-L2368
// ----------------------------------------------------------------------
int security_file_permission(struct file *file, int mask)
{
	return call_int_hook(file_permission, file, mask);
}
