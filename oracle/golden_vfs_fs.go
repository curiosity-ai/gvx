package main

// vtfs is a small in-memory filesystem that drives pkg/sentry/vfs for the
// vfs golden data (golden_vfs.go). It resolves paths the way tmpfs does
// (stepLocked, walkParentDirLocked, resolveLocked) with one lock and no
// page accounting. tests/Gvx.Tests/VfsTestFs.cs is its line-by-line twin.

import (
	"bytes"
	"io"
	"sort"
	"strconv"
	"sync"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

type vtFSType struct{}

func (vtFSType) Name() string                { return "vtfs" }
func (vtFSType) Release(ctx context.Context) {}

func (vtFSType) GetFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, source string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	minor, err := vfsObj.GetAnonBlockDevMinor()
	if err != nil {
		return nil, nil, err
	}
	fs := &vtFilesystem{devMinor: minor, source: source, mopts: opts.Data}
	fs.vfsfs.Init(vfsObj, vtFSType{}, fs)
	root := fs.newDentry(fs.newInode(linux.ModeDirectory|0755, creds))
	root.inode.nlink = 2
	return &fs.vfsfs, &root.vfsd, nil
}

type vtFilesystem struct {
	vfsfs    vfs.Filesystem
	mu       sync.Mutex
	devMinor uint32
	nextIno  uint64
	source   string
	mopts    string
}

type vtInode struct {
	fs       *vtFilesystem
	ino      uint64
	mode     linux.FileMode
	uid      auth.KUID
	gid      auth.KGID
	nlink    uint32
	children map[string]*vtDentry
	target   string
	data     []byte
	watches  vfs.Watches
	locks    vfs.FileLocks
}

type vtDentry struct {
	vfsd   vfs.Dentry
	parent *vtDentry
	name   string
	inode  *vtInode
}

func (fs *vtFilesystem) newInode(mode linux.FileMode, creds *auth.Credentials) *vtInode {
	fs.nextIno++
	i := &vtInode{fs: fs, ino: fs.nextIno, mode: mode, uid: creds.FilesystemKUID, gid: creds.FilesystemKGID, nlink: 1}
	if mode.IsDir() {
		i.children = make(map[string]*vtDentry)
	}
	return i
}

func (fs *vtFilesystem) newDentry(i *vtInode) *vtDentry {
	d := &vtDentry{inode: i}
	d.vfsd.Init(d)
	return d
}

func (i *vtInode) isDir() bool { return i.mode.IsDir() }

func (i *vtInode) checkPermissions(creds *auth.Credentials, ats vfs.AccessTypes) error {
	return vfs.GenericCheckPermissions(creds, ats, i.mode, nil, i.uid, i.gid)
}

func (d *vtDentry) IncRef()                       {}
func (d *vtDentry) TryIncRef() bool               { return true }
func (d *vtDentry) DecRef(context.Context)        {}
func (d *vtDentry) Watches() *vfs.Watches         { return &d.inode.watches }
func (d *vtDentry) OnZeroWatches(context.Context) {}
func (d *vtDentry) LandlockSlot() vfs.LandlockSlot {
	return nil
}

func (d *vtDentry) InotifyWithParent(ctx context.Context, events, cookie uint32, et vfs.EventType) {
	if d.inode.isDir() {
		events |= linux.IN_ISDIR
	}
	deleted := d.vfsd.IsDead()
	if d.parent != nil {
		d.parent.inode.watches.Notify(ctx, d.name, events, cookie, et, deleted)
	}
	d.inode.watches.Notify(ctx, "", events, cookie, et, deleted)
}

func (fs *vtFilesystem) MountSource() string { return fs.source }

func (fs *vtFilesystem) Release(ctx context.Context) {
	fs.vfsfs.VirtualFilesystem().PutAnonBlockDevMinor(fs.devMinor)
}
func (fs *vtFilesystem) Sync(ctx context.Context) error             { return nil }
func (fs *vtFilesystem) DrainDentryCache(ctx context.Context) error { return linuxerr.EOPNOTSUPP }
func (fs *vtFilesystem) MountOptions() string                       { return fs.mopts }

func vtStep(ctx context.Context, rp *vfs.ResolvingPath, d *vtDentry) (*vtDentry, bool, error) {
	if !d.inode.isDir() {
		return nil, false, linuxerr.ENOTDIR
	}
	if err := d.inode.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
		return nil, false, err
	}
	name := rp.Component()
	if name == "." {
		rp.Advance()
		return d, false, nil
	}
	if name == ".." {
		if isRoot, err := rp.CheckRoot(ctx, &d.vfsd); err != nil {
			return nil, false, err
		} else if isRoot || d.parent == nil {
			rp.Advance()
			return d, false, nil
		}
		if err := rp.CheckMount(ctx, &d.parent.vfsd); err != nil {
			return nil, false, err
		}
		rp.Advance()
		return d.parent, false, nil
	}
	if len(name) > linux.NAME_MAX {
		return nil, false, linuxerr.ENAMETOOLONG
	}
	child, ok := d.inode.children[name]
	if !ok {
		return nil, false, linuxerr.ENOENT
	}
	if err := rp.CheckMount(ctx, &child.vfsd); err != nil {
		return nil, false, err
	}
	if child.inode.mode.FileType() == linux.ModeSymlink && rp.ShouldFollowSymlink() {
		followed, err := rp.HandleSymlink(child.inode.target)
		return d, followed, err
	}
	rp.Advance()
	return child, false, nil
}

func vtWalkParent(ctx context.Context, rp *vfs.ResolvingPath, d *vtDentry) (*vtDentry, error) {
	for !rp.Final() {
		next, _, err := vtStep(ctx, rp, d)
		if err != nil {
			return nil, err
		}
		d = next
	}
	if !d.inode.isDir() {
		return nil, linuxerr.ENOTDIR
	}
	return d, nil
}

func vtResolve(ctx context.Context, rp *vfs.ResolvingPath) (*vtDentry, error) {
	d := rp.Start().Impl().(*vtDentry)
	if rp.Done() && d.inode.mode.FileType() == linux.ModeSymlink && rp.ShouldFollowSymlink() {
		if _, err := rp.HandleSymlink(d.inode.target); err != nil {
			return nil, err
		}
	} else {
		for !rp.Done() {
			next, _, err := vtStep(ctx, rp, d)
			if err != nil {
				return nil, err
			}
			d = next
		}
	}
	if rp.MustBeDir() && !d.inode.isDir() {
		return nil, linuxerr.ENOTDIR
	}
	return d, nil
}

func (fs *vtFilesystem) insertChild(parent, child *vtDentry, name string) {
	child.parent = parent
	child.name = name
	parent.inode.children[name] = child
}

func (fs *vtFilesystem) doCreate(ctx context.Context, rp *vfs.ResolvingPath, dir bool, create func(parent *vtDentry, name string) error) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	parent, err := vtWalkParent(ctx, rp, rp.Start().Impl().(*vtDentry))
	if err != nil {
		return err
	}
	if err := parent.inode.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
		return err
	}
	name := rp.Component()
	if name == "." || name == ".." {
		return linuxerr.EEXIST
	}
	if len(name) > linux.NAME_MAX {
		return linuxerr.ENAMETOOLONG
	}
	if _, ok := parent.inode.children[name]; ok {
		return linuxerr.EEXIST
	}
	if !dir && rp.MustBeDir() {
		return linuxerr.ENOENT
	}
	if parent.vfsd.IsDead() {
		return linuxerr.ENOENT
	}
	mnt := rp.Mount()
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	if err := parent.inode.checkPermissions(rp.Credentials(), vfs.MayWrite); err != nil {
		return err
	}
	if err := create(parent, name); err != nil {
		return err
	}
	ev := uint32(linux.IN_CREATE)
	if dir {
		ev |= linux.IN_ISDIR
	}
	parent.inode.watches.Notify(ctx, name, ev, 0, vfs.InodeEvent, false)
	return nil
}

func (fs *vtFilesystem) AccessAt(ctx context.Context, rp *vfs.ResolvingPath, creds *auth.Credentials, ats vfs.AccessTypes) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	d, err := vtResolve(ctx, rp)
	if err != nil {
		return err
	}
	if err := d.inode.checkPermissions(creds, ats); err != nil {
		return err
	}
	return vfs.CheckMountAccess(rp, ats, d.inode.mode)
}

func (fs *vtFilesystem) GetDentryAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.GetDentryOptions) (*vfs.Dentry, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	d, err := vtResolve(ctx, rp)
	if err != nil {
		return nil, err
	}
	if opts.CheckSearchable {
		if !d.inode.isDir() {
			return nil, linuxerr.ENOTDIR
		}
		if err := d.inode.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
			return nil, err
		}
	}
	d.IncRef()
	return &d.vfsd, nil
}

func (fs *vtFilesystem) GetParentDentryAt(ctx context.Context, rp *vfs.ResolvingPath) (*vfs.Dentry, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	d, err := vtWalkParent(ctx, rp, rp.Start().Impl().(*vtDentry))
	if err != nil {
		return nil, err
	}
	d.IncRef()
	return &d.vfsd, nil
}

func (fs *vtFilesystem) LinkAt(ctx context.Context, rp *vfs.ResolvingPath, vd vfs.VirtualDentry) error {
	return fs.doCreate(ctx, rp, false, func(parent *vtDentry, name string) error {
		if rp.Mount() != vd.Mount() {
			return linuxerr.EXDEV
		}
		i := vd.Dentry().Impl().(*vtDentry).inode
		if i.isDir() {
			return linuxerr.EPERM
		}
		if err := vfs.MayLink(rp.Credentials(), i.mode, nil, i.uid, i.gid); err != nil {
			return err
		}
		if i.nlink == 0 {
			return linuxerr.ENOENT
		}
		i.nlink++
		i.watches.Notify(ctx, "", linux.IN_ATTRIB, 0, vfs.InodeEvent, false)
		fs.insertChild(parent, fs.newDentry(i), name)
		return nil
	})
}

func (fs *vtFilesystem) MkdirAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.MkdirOptions) error {
	return fs.doCreate(ctx, rp, true, func(parent *vtDentry, name string) error {
		child := fs.newDentry(fs.newInode(linux.ModeDirectory|opts.Mode, rp.Credentials()))
		child.inode.nlink = 2
		parent.inode.nlink++
		fs.insertChild(parent, child, name)
		return nil
	})
}

func (fs *vtFilesystem) MknodAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.MknodOptions) error {
	return fs.doCreate(ctx, rp, false, func(parent *vtDentry, name string) error {
		switch opts.Mode.FileType() {
		case linux.S_IFREG, linux.S_IFIFO, linux.S_IFSOCK, linux.S_IFCHR, linux.S_IFBLK:
		default:
			return linuxerr.EINVAL
		}
		fs.insertChild(parent, fs.newDentry(fs.newInode(opts.Mode, rp.Credentials())), name)
		return nil
	})
}

func (fs *vtFilesystem) OpenAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	if opts.Flags&linux.O_TMPFILE != 0 {
		return nil, linuxerr.EOPNOTSUPP
	}
	if opts.Flags&linux.O_CREAT == 0 {
		fs.mu.Lock()
		d, err := vtResolve(ctx, rp)
		fs.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return d.open(ctx, rp, &opts, false)
	}
	mustCreate := opts.Flags&linux.O_EXCL != 0
	start := rp.Start().Impl().(*vtDentry)
	fs.mu.Lock()
	unlocked := false
	unlock := func() {
		if !unlocked {
			fs.mu.Unlock()
			unlocked = true
		}
	}
	defer unlock()
	if rp.Done() {
		if rp.MustBeDir() {
			return nil, linuxerr.EISDIR
		}
		if mustCreate {
			return nil, linuxerr.EEXIST
		}
		unlock()
		return start.open(ctx, rp, &opts, false)
	}
afterTrailingSymlink:
	parent, err := vtWalkParent(ctx, rp, start)
	if err != nil {
		return nil, err
	}
	if err := parent.inode.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
		return nil, err
	}
	if rp.MustBeDir() {
		return nil, linuxerr.EISDIR
	}
	name := rp.Component()
	child, followed, err := vtStep(ctx, rp, parent)
	if followed {
		if mustCreate {
			return nil, linuxerr.EEXIST
		}
		if err != nil {
			return nil, err
		}
		start = parent
		goto afterTrailingSymlink
	}
	if linuxerr.Equals(linuxerr.ENOENT, err) {
		if parent.vfsd.IsDead() {
			return nil, linuxerr.ENOENT
		}
		if err := parent.inode.checkPermissions(rp.Credentials(), vfs.MayWrite); err != nil {
			return nil, err
		}
		if err := rp.Mount().CheckBeginWrite(); err != nil {
			return nil, err
		}
		defer rp.Mount().EndWrite()
		child := fs.newDentry(fs.newInode(linux.ModeRegular|opts.Mode, rp.Credentials()))
		fs.insertChild(parent, child, name)
		unlock()
		fd, err := child.open(ctx, rp, &opts, true)
		if err != nil {
			return nil, err
		}
		fd.SetCreated()
		parent.inode.watches.Notify(ctx, name, linux.IN_CREATE, 0, vfs.PathEvent, false)
		return fd, nil
	}
	if err != nil {
		return nil, err
	}
	if mustCreate {
		return nil, linuxerr.EEXIST
	}
	if rp.MustBeDir() && !child.inode.isDir() {
		return nil, linuxerr.ENOTDIR
	}
	unlock()
	return child.open(ctx, rp, &opts, false)
}

func (d *vtDentry) open(ctx context.Context, rp *vfs.ResolvingPath, opts *vfs.OpenOptions, afterCreate bool) (*vfs.FileDescription, error) {
	ats := vfs.AccessTypesForOpenFlags(opts)
	if !afterCreate {
		if err := d.inode.checkPermissions(rp.Credentials(), ats); err != nil {
			return nil, err
		}
	}
	switch d.inode.mode.FileType() {
	case linux.ModeRegular:
		fd := &vtRegularFD{inode: d.inode}
		fd.LockFD.Init(&d.inode.locks)
		if err := fd.vfsfd.Init(fd, opts.Flags, rp.Credentials(), rp.Mount(), &d.vfsd, &vfs.FileDescriptionOptions{AllowDirectIO: true}); err != nil {
			return nil, err
		}
		if !afterCreate && opts.Flags&linux.O_TRUNC != 0 {
			d.inode.data = nil
		}
		return &fd.vfsfd, nil
	case linux.ModeDirectory:
		if opts.Flags&linux.O_CREAT != 0 {
			return nil, linuxerr.EISDIR
		}
		if ats&vfs.MayWrite != 0 {
			return nil, linuxerr.EISDIR
		}
		fd := &vtDirFD{dentry: d}
		fd.LockFD.Init(&d.inode.locks)
		if err := fd.vfsfd.Init(fd, opts.Flags, rp.Credentials(), rp.Mount(), &d.vfsd, &vfs.FileDescriptionOptions{AllowDirectIO: true}); err != nil {
			return nil, err
		}
		return &fd.vfsfd, nil
	case linux.ModeSymlink:
		return nil, linuxerr.ELOOP
	default:
		return nil, linuxerr.ENXIO
	}
}

func (fs *vtFilesystem) ReadlinkAt(ctx context.Context, rp *vfs.ResolvingPath) (string, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	d, err := vtResolve(ctx, rp)
	if err != nil {
		return "", err
	}
	if d.inode.mode.FileType() != linux.ModeSymlink {
		return "", linuxerr.EINVAL
	}
	return d.inode.target, nil
}

func vtIsAncestor(d, d2 *vtDentry) bool {
	if d == d2 {
		return false
	}
	for d2 != nil && d2 != d {
		d2 = d2.parent
	}
	return d2 != nil
}

func (fs *vtFilesystem) RenameAt(ctx context.Context, rp *vfs.ResolvingPath, oldParentVD vfs.VirtualDentry, oldName string, opts vfs.RenameOptions) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	newParent, err := vtWalkParent(ctx, rp, rp.Start().Impl().(*vtDentry))
	if err != nil {
		return err
	}
	if opts.Flags&^linux.RENAME_NOREPLACE != 0 {
		return linuxerr.EINVAL
	}
	newName := rp.Component()
	if newName == "." || newName == ".." {
		if opts.Flags&linux.RENAME_NOREPLACE != 0 {
			return linuxerr.EEXIST
		}
		return linuxerr.EBUSY
	}
	mnt := rp.Mount()
	if mnt != oldParentVD.Mount() {
		return linuxerr.EXDEV
	}
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	oldParent := oldParentVD.Dentry().Impl().(*vtDentry)
	if err := oldParent.inode.checkPermissions(rp.Credentials(), vfs.MayWrite|vfs.MayExec); err != nil {
		return err
	}
	renamed, ok := oldParent.inode.children[oldName]
	if !ok {
		return linuxerr.ENOENT
	}
	if renamed.inode.isDir() {
		if renamed == newParent || vtIsAncestor(renamed, newParent) {
			return linuxerr.EINVAL
		}
	} else if opts.MustBeDir || rp.MustBeDir() {
		return linuxerr.ENOTDIR
	}
	if err := newParent.inode.checkPermissions(rp.Credentials(), vfs.MayWrite|vfs.MayExec); err != nil {
		return err
	}
	replaced, ok := newParent.inode.children[newName]
	if ok {
		if opts.Flags&linux.RENAME_NOREPLACE != 0 {
			return linuxerr.EEXIST
		}
		if replaced.inode.isDir() {
			if !renamed.inode.isDir() {
				return linuxerr.EISDIR
			}
			if len(replaced.inode.children) != 0 {
				return linuxerr.ENOTEMPTY
			}
		} else if rp.MustBeDir() || renamed.inode.isDir() {
			return linuxerr.ENOTDIR
		}
	}
	if renamed == replaced {
		return nil
	}
	vfsObj := rp.VirtualFilesystem()
	mntns := vfs.MountNamespaceFromContext(ctx)
	defer mntns.DecRef(ctx)
	var replacedVFSD *vfs.Dentry
	if replaced != nil {
		replacedVFSD = &replaced.vfsd
	}
	handle, err := vfsObj.PrepareRenameDentry(mntns, &renamed.vfsd, replacedVFSD)
	if err != nil {
		return err
	}
	vfsObj.RenameBegin(&handle)
	if replaced != nil {
		delete(newParent.inode.children, newName)
		replaced.inode.nlink--
	}
	delete(oldParent.inode.children, oldName)
	fs.insertChild(newParent, renamed, newName)
	toDecRef := vfsObj.CommitRenameReplaceDentry(ctx, &handle, &renamed.vfsd, replacedVFSD)
	for _, r := range toDecRef {
		r.DecRef(ctx)
	}
	vfs.InotifyRename(ctx, &renamed.inode.watches, &oldParent.inode.watches, &newParent.inode.watches, oldName, newName, renamed.inode.isDir())
	return nil
}

func (fs *vtFilesystem) RmdirAt(ctx context.Context, rp *vfs.ResolvingPath) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	parent, err := vtWalkParent(ctx, rp, rp.Start().Impl().(*vtDentry))
	if err != nil {
		return err
	}
	if err := parent.inode.checkPermissions(rp.Credentials(), vfs.MayWrite|vfs.MayExec); err != nil {
		return err
	}
	name := rp.Component()
	if name == "." {
		return linuxerr.EINVAL
	}
	if name == ".." {
		return linuxerr.ENOTEMPTY
	}
	child, ok := parent.inode.children[name]
	if !ok {
		return linuxerr.ENOENT
	}
	if !child.inode.isDir() {
		return linuxerr.ENOTDIR
	}
	if len(child.inode.children) != 0 {
		return linuxerr.ENOTEMPTY
	}
	mnt := rp.Mount()
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	vfsObj := rp.VirtualFilesystem()
	mntns := vfs.MountNamespaceFromContext(ctx)
	defer mntns.DecRef(ctx)
	if err := vfsObj.PrepareDeleteDentry(mntns, &child.vfsd); err != nil {
		return err
	}
	delete(parent.inode.children, name)
	child.inode.nlink = 0
	parent.inode.nlink--
	parent.inode.watches.Notify(ctx, name, linux.IN_DELETE|linux.IN_ISDIR, 0, vfs.InodeEvent, true)
	child.inode.watches.HandleDeletion(ctx)
	for _, r := range vfsObj.CommitDeleteDentry(ctx, &child.vfsd) {
		r.DecRef(ctx)
	}
	return nil
}

func (fs *vtFilesystem) UnlinkAt(ctx context.Context, rp *vfs.ResolvingPath) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	parent, err := vtWalkParent(ctx, rp, rp.Start().Impl().(*vtDentry))
	if err != nil {
		return err
	}
	if err := parent.inode.checkPermissions(rp.Credentials(), vfs.MayWrite|vfs.MayExec); err != nil {
		return err
	}
	name := rp.Component()
	if name == "." || name == ".." {
		return linuxerr.EISDIR
	}
	child, ok := parent.inode.children[name]
	if !ok {
		return linuxerr.ENOENT
	}
	if child.inode.isDir() {
		return linuxerr.EISDIR
	}
	if rp.MustBeDir() {
		return linuxerr.ENOTDIR
	}
	mnt := rp.Mount()
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	vfsObj := rp.VirtualFilesystem()
	mntns := vfs.MountNamespaceFromContext(ctx)
	defer mntns.DecRef(ctx)
	if err := vfsObj.PrepareDeleteDentry(mntns, &child.vfsd); err != nil {
		return err
	}
	delete(parent.inode.children, name)
	child.inode.nlink--
	vfs.InotifyRemoveChild(ctx, &child.inode.watches, &parent.inode.watches, name)
	if child.inode.nlink == 0 {
		child.inode.watches.HandleDeletion(ctx)
	}
	for _, r := range vfsObj.CommitDeleteDentry(ctx, &child.vfsd) {
		r.DecRef(ctx)
	}
	return nil
}

func (i *vtInode) setStat(creds *auth.Credentials, opts *vfs.SetStatOptions) error {
	if opts.Stat.Mask == 0 {
		return nil
	}
	if opts.Stat.Mask&^(linux.STATX_MODE|linux.STATX_UID|linux.STATX_GID|linux.STATX_SIZE) != 0 {
		return linuxerr.EPERM
	}
	if err := vfs.CheckSetStat(context.Background(), creds, opts, i.mode, nil, i.uid, i.gid); err != nil {
		return err
	}
	if opts.Stat.Mask&linux.STATX_SIZE != 0 {
		if i.mode.FileType() != linux.ModeRegular {
			return linuxerr.EINVAL
		}
		n := make([]byte, opts.Stat.Size)
		copy(n, i.data)
		i.data = n
	}
	if opts.Stat.Mask&linux.STATX_MODE != 0 {
		i.mode = i.mode.FileType() | linux.FileMode(opts.Stat.Mode&^linux.S_IFMT)
	}
	if opts.Stat.Mask&linux.STATX_UID != 0 {
		i.uid = auth.KUID(opts.Stat.UID)
	}
	if opts.Stat.Mask&linux.STATX_GID != 0 {
		i.gid = auth.KGID(opts.Stat.GID)
	}
	return nil
}

func (fs *vtFilesystem) SetStatAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.SetStatOptions) error {
	fs.mu.Lock()
	d, err := vtResolve(ctx, rp)
	if err == nil {
		err = d.inode.setStat(rp.Credentials(), &opts)
	}
	fs.mu.Unlock()
	if err != nil {
		return err
	}
	if ev := vfs.InotifyEventFromStatMask(opts.Stat.Mask); ev != 0 {
		d.InotifyWithParent(ctx, ev, 0, vfs.InodeEvent)
	}
	return nil
}

func (i *vtInode) statTo(stat *linux.Statx) {
	stat.Mask = linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_NLINK | linux.STATX_UID | linux.STATX_GID | linux.STATX_INO | linux.STATX_SIZE
	stat.Blksize = 4096
	stat.Nlink = i.nlink
	stat.UID = uint32(i.uid)
	stat.GID = uint32(i.gid)
	stat.Mode = uint16(i.mode)
	stat.Ino = i.ino
	stat.Size = uint64(len(i.data))
	if i.mode.FileType() == linux.ModeSymlink {
		stat.Size = uint64(len(i.target))
	}
	stat.DevMajor = linux.UNNAMED_MAJOR
	stat.DevMinor = i.fs.devMinor
}

func (fs *vtFilesystem) StatAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.StatOptions) (linux.Statx, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	d, err := vtResolve(ctx, rp)
	if err != nil {
		return linux.Statx{}, err
	}
	var stat linux.Statx
	d.inode.statTo(&stat)
	rp.AddMountRootAttr(&d.vfsd, &stat)
	return stat, nil
}

func (fs *vtFilesystem) StatFSAt(ctx context.Context, rp *vfs.ResolvingPath) (linux.Statfs, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if _, err := vtResolve(ctx, rp); err != nil {
		return linux.Statfs{}, err
	}
	return vfs.GenericStatFS(0x5654), nil
}

func (fs *vtFilesystem) SymlinkAt(ctx context.Context, rp *vfs.ResolvingPath, target string) error {
	return fs.doCreate(ctx, rp, false, func(parent *vtDentry, name string) error {
		child := fs.newDentry(fs.newInode(linux.ModeSymlink|0777, rp.Credentials()))
		child.inode.target = target
		fs.insertChild(parent, child, name)
		return nil
	})
}

func (fs *vtFilesystem) resolveOnly(ctx context.Context, rp *vfs.ResolvingPath) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	_, err := vtResolve(ctx, rp)
	return err
}

func (fs *vtFilesystem) ListXattrAt(ctx context.Context, rp *vfs.ResolvingPath, size uint64) ([]string, error) {
	if err := fs.resolveOnly(ctx, rp); err != nil {
		return nil, err
	}
	return nil, linuxerr.EOPNOTSUPP
}

func (fs *vtFilesystem) GetXattrAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.GetXattrOptions) (string, error) {
	if err := fs.resolveOnly(ctx, rp); err != nil {
		return "", err
	}
	return "", linuxerr.EOPNOTSUPP
}

func (fs *vtFilesystem) SetXattrAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.SetXattrOptions) error {
	if err := fs.resolveOnly(ctx, rp); err != nil {
		return err
	}
	return linuxerr.EOPNOTSUPP
}

func (fs *vtFilesystem) RemoveXattrAt(ctx context.Context, rp *vfs.ResolvingPath, name string) error {
	if err := fs.resolveOnly(ctx, rp); err != nil {
		return err
	}
	return linuxerr.EOPNOTSUPP
}

func (fs *vtFilesystem) GetPosixACLAt(ctx context.Context, rp *vfs.ResolvingPath, t vfs.ACLType) (*vfs.PosixACL, error) {
	return nil, fs.resolveOnly(ctx, rp)
}

func (fs *vtFilesystem) SetPosixACLAt(ctx context.Context, rp *vfs.ResolvingPath, t vfs.ACLType, acl *vfs.PosixACL, clearSGID bool) (*vfs.PosixACL, linux.FileMode, error) {
	if err := fs.resolveOnly(ctx, rp); err != nil {
		return nil, 0, err
	}
	return nil, 0, linuxerr.EOPNOTSUPP
}

func (fs *vtFilesystem) BoundEndpointAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.BoundEndpointOptions) (transport.BoundEndpoint, error) {
	if err := fs.resolveOnly(ctx, rp); err != nil {
		return nil, err
	}
	return nil, linuxerr.ECONNREFUSED
}

func (fs *vtFilesystem) PrependPath(ctx context.Context, vfsroot, vd vfs.VirtualDentry, b *fspath.Builder) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	mnt := vd.Mount()
	d := vd.Dentry().Impl().(*vtDentry)
	for {
		if mnt == vfsroot.Mount() && &d.vfsd == vfsroot.Dentry() {
			return vfs.PrependPathAtVFSRootError{}
		}
		if mnt != nil && &d.vfsd == mnt.Root() {
			return nil
		}
		if d.parent == nil {
			return vfs.PrependPathAtNonMountRootError{}
		}
		b.PrependComponent(d.name)
		d = d.parent
	}
}

func (fs *vtFilesystem) IsDescendant(vfsroot, vd vfs.VirtualDentry) bool {
	d := vd.Dentry().Impl().(*vtDentry)
	for d != nil && &d.vfsd != vfsroot.Dentry() {
		d = d.parent
	}
	return d != nil
}

func (fs *vtFilesystem) WalkAncestors(vd *vfs.Dentry, visit func(*vfs.Dentry) bool) {
	for d := vd.Impl().(*vtDentry); d != nil; d = d.parent {
		if !visit(&d.vfsd) {
			return
		}
	}
}

// vtRegularFD is a regular file.
type vtRegularFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.LockFD
	inode *vtInode
	off   int64
}

func (fd *vtRegularFD) Release(context.Context) {}

func (fd *vtRegularFD) Stat(ctx context.Context, opts vfs.StatOptions) (linux.Statx, error) {
	var stat linux.Statx
	fd.inode.fs.mu.Lock()
	fd.inode.statTo(&stat)
	fd.inode.fs.mu.Unlock()
	return stat, nil
}

func (fd *vtRegularFD) SetStat(ctx context.Context, opts vfs.SetStatOptions) error {
	fd.inode.fs.mu.Lock()
	defer fd.inode.fs.mu.Unlock()
	return fd.inode.setStat(auth.CredentialsFromContext(ctx), &opts)
}

func (fd *vtRegularFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	fd.inode.fs.mu.Lock()
	defer fd.inode.fs.mu.Unlock()
	if offset >= int64(len(fd.inode.data)) {
		return 0, io.EOF
	}
	n, err := dst.CopyOut(ctx, fd.inode.data[offset:])
	return int64(n), err
}

func (fd *vtRegularFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	n, err := fd.PRead(ctx, dst, fd.off, opts)
	fd.off += n
	return n, err
}

func (fd *vtRegularFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	fd.inode.fs.mu.Lock()
	defer fd.inode.fs.mu.Unlock()
	if fd.vfsfd.StatusFlags()&linux.O_APPEND != 0 {
		offset = int64(len(fd.inode.data))
	}
	buf := make([]byte, src.NumBytes())
	n, err := src.CopyIn(ctx, buf)
	if end := offset + int64(n); end > int64(len(fd.inode.data)) {
		nd := make([]byte, end)
		copy(nd, fd.inode.data)
		fd.inode.data = nd
	}
	copy(fd.inode.data[offset:], buf[:n])
	return int64(n), err
}

func (fd *vtRegularFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	if fd.vfsfd.StatusFlags()&linux.O_APPEND != 0 {
		fd.inode.fs.mu.Lock()
		fd.off = int64(len(fd.inode.data))
		fd.inode.fs.mu.Unlock()
	}
	n, err := fd.PWrite(ctx, src, fd.off, opts)
	fd.off += n
	return n, err
}

func (fd *vtRegularFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	switch whence {
	case linux.SEEK_SET:
	case linux.SEEK_CUR:
		offset += fd.off
	case linux.SEEK_END:
		fd.inode.fs.mu.Lock()
		offset += int64(len(fd.inode.data))
		fd.inode.fs.mu.Unlock()
	default:
		return 0, linuxerr.EINVAL
	}
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	fd.off = offset
	return offset, nil
}

// vtDirFD is a directory.
type vtDirFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DirectoryFileDescriptionDefaultImpl
	vfs.LockFD
	dentry *vtDentry
	off    int64
}

func (fd *vtDirFD) Release(context.Context) {}

func (fd *vtDirFD) Allocate(ctx context.Context, mode, offset, length uint64) error {
	return fd.DirectoryFileDescriptionDefaultImpl.Allocate(ctx, mode, offset, length)
}

func (fd *vtDirFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	return fd.DirectoryFileDescriptionDefaultImpl.PRead(ctx, dst, offset, opts)
}

func (fd *vtDirFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	return fd.DirectoryFileDescriptionDefaultImpl.Read(ctx, dst, opts)
}

func (fd *vtDirFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	return fd.DirectoryFileDescriptionDefaultImpl.PWrite(ctx, src, offset, opts)
}

func (fd *vtDirFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	return fd.DirectoryFileDescriptionDefaultImpl.Write(ctx, src, opts)
}

func (fd *vtDirFD) Stat(ctx context.Context, opts vfs.StatOptions) (linux.Statx, error) {
	var stat linux.Statx
	fd.dentry.inode.fs.mu.Lock()
	fd.dentry.inode.statTo(&stat)
	fd.dentry.inode.fs.mu.Unlock()
	return stat, nil
}

func (fd *vtDirFD) SetStat(ctx context.Context, opts vfs.SetStatOptions) error {
	fd.dentry.inode.fs.mu.Lock()
	defer fd.dentry.inode.fs.mu.Unlock()
	return fd.dentry.inode.setStat(auth.CredentialsFromContext(ctx), &opts)
}

func (fd *vtDirFD) IterDirents(ctx context.Context, cb vfs.IterDirentsCallback) error {
	fs := fd.dentry.inode.fs
	fs.mu.Lock()
	d := fd.dentry
	parent := d
	if d.parent != nil {
		parent = d.parent
	}
	ents := []vfs.Dirent{
		{Name: ".", Type: linux.DT_DIR, Ino: d.inode.ino},
		{Name: "..", Type: linux.DT_DIR, Ino: parent.inode.ino},
	}
	names := make([]string, 0, len(d.inode.children))
	for name := range d.inode.children {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		c := d.inode.children[name]
		ents = append(ents, vfs.Dirent{Name: name, Type: linux.FileMode(c.inode.mode).DirentType(), Ino: c.inode.ino})
	}
	fs.mu.Unlock()
	for fd.off < int64(len(ents)) {
		e := ents[fd.off]
		e.NextOff = fd.off + 1
		if err := cb.Handle(e); err != nil {
			return err
		}
		fd.off++
	}
	return nil
}

func (fd *vtDirFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	if whence != linux.SEEK_SET || offset < 0 {
		return 0, linuxerr.EINVAL
	}
	fd.off = offset
	return offset, nil
}

// vtEventFD is an anonymous file with settable readiness, for epoll tests.
type vtEventFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	q     waiter.Queue
	mu    sync.Mutex
	ready waiter.EventMask
}

func (fd *vtEventFD) Release(context.Context) {}
func (fd *vtEventFD) Epollable() bool         { return true }

func (fd *vtEventFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	return fd.ready & mask
}

func (fd *vtEventFD) EventRegister(e *waiter.Entry) error {
	fd.q.EventRegister(e)
	return nil
}

func (fd *vtEventFD) EventUnregister(e *waiter.Entry) { fd.q.EventUnregister(e) }

func (fd *vtEventFD) setReady(m waiter.EventMask) {
	fd.mu.Lock()
	fd.ready = m
	fd.mu.Unlock()
	if m != 0 {
		fd.q.Notify(m)
	}
}

// vtDynFD is a DynamicBytesFileDescriptionImpl over a counting source.
type vtDynFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DynamicBytesFileDescriptionImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
}

func (fd *vtDynFD) Release(context.Context) {}

func (fd *vtDynFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	return fd.DynamicBytesFileDescriptionImpl.PRead(ctx, dst, offset, opts)
}

func (fd *vtDynFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	return fd.DynamicBytesFileDescriptionImpl.Read(ctx, dst, opts)
}

func (fd *vtDynFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	return fd.DynamicBytesFileDescriptionImpl.PWrite(ctx, src, offset, opts)
}

func (fd *vtDynFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	return fd.DynamicBytesFileDescriptionImpl.Write(ctx, src, opts)
}

func (fd *vtDynFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	return fd.DynamicBytesFileDescriptionImpl.Seek(ctx, offset, whence)
}

// vtGen generates "gen N <data>\n" and counts calls.
type vtGen struct {
	data  string
	calls int
	wrote []byte
}

func (g *vtGen) Generate(ctx context.Context, buf *bytes.Buffer) error {
	g.calls++
	buf.WriteString("gen ")
	buf.WriteString(strconv.Itoa(g.calls))
	buf.WriteString(" ")
	buf.WriteString(g.data)
	buf.WriteString(string(g.wrote))
	buf.WriteString("\n")
	return nil
}

func (g *vtGen) Write(ctx context.Context, fd *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	b := make([]byte, src.NumBytes())
	n, err := src.CopyIn(ctx, b)
	g.wrote = append(g.wrote, b[:n]...)
	return int64(n), err
}
