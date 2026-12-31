// Linux bridge: serves a Volume as a folder through FUSE (libfuse 3). EXPERIMENTAL.
//
// Only the user who mounted the volume can use the folder (no allow_other; the kernel checks the
// permission bits, default_permissions). Mounted with sudo (a volume on a drive), the folder and its
// files belong to the user who ran sudo, and nobody else gets in either.
//
// Names compare without case, as on Windows (a volume opens everywhere): "A" and "a" are one name.
// Changes are committed every few seconds, on fsync, when much is pending, and when unmounted.
#if !defined(_WIN32) && defined(CHAFF_HAVE_FUSE)

#define FUSE_USE_VERSION 31
#include <fuse.h>

#include "Mount.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <new>
#include <pwd.h>
#include <string>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <thread>
#include <unistd.h>
#include <vector>

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1 << 1)
#endif

namespace chaff::volume {

namespace {

constexpr uint64_t kCommitWhenPending = 64ull << 20;
constexpr auto kCommitEvery = std::chrono::seconds(5);
constexpr uint64_t kUnixEpoch = 116444736000000000ull;   // 1970-01-01 in 100 ns units since 1601

int ErrnoOf(FsError::Code c)
{
    switch (c) {
    case FsError::Code::NotFound:    return ENOENT;
    case FsError::Code::Exists:      return EEXIST;
    case FsError::Code::NotEmpty:    return ENOTEMPTY;
    case FsError::Code::NotFolder:   return ENOTDIR;
    case FsError::Code::IsFolder:    return EISDIR;
    case FsError::Code::InvalidName: return EINVAL;
    case FsError::Code::NoSpace:     return ENOSPC;
    case FsError::Code::ReadOnly:    return EROFS;
    case FsError::Code::Corrupt:     return EIO;
    case FsError::Code::Invalid:     return EINVAL;
    }
    return EIO;
}

// An errno to return as it is.
struct Errno { int value; };

// Runs an operation; no exception ever goes back into libfuse. Returns 0 or more, or -errno.
template <class F>
int Guard(F&& f) noexcept
{
    try {
        return f();
    } catch (const Errno& e) {
        return -e.value;
    } catch (const FsError& e) {
        return -ErrnoOf(e.code);
    } catch (const std::bad_alloc&) {
        return -ENOMEM;
    } catch (...) {
        return -EIO;      // the store failed, or the volume is damaged
    }
}

timespec ToSpec(uint64_t t)
{
    timespec s{};
    if (t > kUnixEpoch) {
        const uint64_t u = t - kUnixEpoch;
        s.tv_sec = (time_t)(u / 10000000);
        s.tv_nsec = (long)(u % 10000000) * 100;
    }
    return s;
}

uint64_t FromSpec(const timespec& s)
{
    if (s.tv_sec < 0) return kUnixEpoch;
    return kUnixEpoch + (uint64_t)s.tv_sec * 10000000 + (uint64_t)s.tv_nsec / 100;
}

struct FileCtx {
    Ino ino = 0;
    bool folder = false;
    bool append = false;
};

FileCtx& Ctx(const fuse_file_info* fi) { return *reinterpret_cast<FileCtx*>((uintptr_t)fi->fh); }

struct Split {
    std::string parent, leaf;
};

// "/a/b/c" -> "/a/b" and "c".
Split SplitPath(const char* path)
{
    const std::string p(path);
    const size_t i = p.find_last_of('/');
    if (i == std::string::npos) return { "/", p };
    return { i == 0 ? std::string("/") : p.substr(0, i), p.substr(i + 1) };
}

bool FindProgram(const char* name)
{
    std::string path = std::getenv("PATH") ? std::getenv("PATH") : "";
    path += ":/usr/bin:/bin:/usr/sbin:/sbin";
    size_t start = 0;
    while (start <= path.size()) {
        const size_t end = path.find(':', start);
        const std::string dir = path.substr(start, end == std::string::npos ? std::string::npos : end - start);
        if (!dir.empty() && ::access((dir + "/" + name).c_str(), X_OK) == 0) return true;
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return false;
}

} // namespace

struct Mount::Impl {
    Impl(Volume& v, bool ro) : vol(v), readOnly(ro) {}

    Volume& vol;
    bool readOnly;
    fuse* f = nullptr;
    std::string where;
    bool madeFolder = false;     // the folder was made for the mount, and goes with it
    dev_t device = 0;            // the mount's device: its FUSE connection is /sys/fs/fuse/connections/<minor>
    uid_t uid = 0;               // the owner of every file (the user, also under sudo)
    gid_t gid = 0;
    bool othersOut = false;      // mounted as root for a user: group and others get no permission bits
    std::thread loop;

    // Open files and folders, from open to release.
    struct Opened {
        std::string path;
        bool folder = false;
        uint32_t pid = 0;
    };
    mutable std::mutex openMu;
    std::map<const void*, Opened> opened;

    void Track(const void* ctx, const char* path, bool folder)
    {
        std::lock_guard<std::mutex> lock(openMu);
        opened[ctx] = Opened{ path ? std::string(path) : std::string(), folder, (uint32_t)fuse_get_context()->pid };
    }
    void Untrack(const void* ctx)
    {
        std::lock_guard<std::mutex> lock(openMu);
        opened.erase(ctx);
    }
    void Renamed(const std::string& from, const std::string& to)
    {
        std::lock_guard<std::mutex> lock(openMu);
        for (auto& [ctx, o] : opened) {
            if (o.path == from) o.path = to;
            else if (o.path.size() > from.size() && o.path.compare(0, from.size(), from) == 0 && o.path[from.size()] == '/')
                o.path = to + o.path.substr(from.size());
        }
    }

    std::thread committer;
    std::mutex mu;
    std::condition_variable cv;
    bool stopping = false;

    static Impl& Get() { return *static_cast<Impl*>(fuse_get_context()->private_data); }

    // The folder at `path`.
    Attr Parent(const std::string& path)
    {
        const Attr a = vol.Resolve(path);
        if (a.type != NodeType::Folder) throw Errno{ ENOTDIR };
        return a;
    }

    Attr Of(const char* path, const fuse_file_info* fi)
    {
        if (fi && fi->fh) return vol.GetAttr(Ctx(fi).ino);
        return vol.Resolve(path);
    }

    void Fill(const Attr& a, struct stat* st) const
    {
        std::memset(st, 0, sizeof(*st));
        mode_t perm = a.mode & 07777;
        if (!perm) {
            // Made on Windows: no permission bits kept. The read-only attribute takes the write bits away.
            perm = a.type == NodeType::Folder ? 0755 : 0644;
            if (a.attributes & kAttrReadOnly) perm &= ~0222;
        }
        if (othersOut) perm &= ~077;
        switch (a.type) {
        case NodeType::Folder:  st->st_mode = S_IFDIR | perm; st->st_nlink = 2; break;
        case NodeType::Symlink: st->st_mode = S_IFLNK | 0777; st->st_nlink = 1; break;
        default:                st->st_mode = S_IFREG | perm; st->st_nlink = 1; break;
        }
        st->st_ino = (ino_t)a.ino;
        st->st_uid = uid;
        st->st_gid = gid;
        st->st_size = (off_t)a.size;
        st->st_blksize = kBlock;
        st->st_blocks = (blkcnt_t)((a.allocated + 511) / 512);
        st->st_mtim = ToSpec(a.modified);
        st->st_atim = st->st_mtim;      // access times are not kept (they would turn every read into a write)
        st->st_ctim = ToSpec(a.changed);
    }

    void CommitIfLarge()
    {
        if (vol.PendingBytes() >= kCommitWhenPending) vol.Commit();
    }
};

namespace {

using Impl = Mount::Impl;

void* OpInit(fuse_conn_info*, fuse_config* cfg)
{
    cfg->use_ino = 1;
    cfg->entry_timeout = 1.0;
    cfg->attr_timeout = 1.0;
    cfg->negative_timeout = 0;
    cfg->hard_remove = 1;     // a removed file goes at once (no .fuse_hidden files left in the volume)
    return fuse_get_context()->private_data;
}

int OpGetattr(const char* path, struct stat* st, fuse_file_info* fi)
{
    return Guard([&] {
        Impl& m = Impl::Get();
        m.Fill(m.Of(path, fi), st);
        return 0;
    });
}

int OpReadlink(const char* path, char* buf, size_t size)
{
    return Guard([&] {
        Impl& m = Impl::Get();
        const Attr a = m.vol.Resolve(path);
        if (a.type != NodeType::Symlink) return -EINVAL;
        const std::string target = m.vol.ReadSymlink(a.ino);
        if (!size) return 0;
        const size_t n = std::min(target.size(), size - 1);
        std::memcpy(buf, target.data(), n);
        buf[n] = '\0';
        return 0;
    });
}

int OpMkdir(const char* path, mode_t mode)
{
    return Guard([&] {
        Impl& m = Impl::Get();
        const Split s = SplitPath(path);
        m.vol.Create(m.Parent(s.parent).ino, s.leaf, NodeType::Folder, 0, (uint16_t)(mode & 07777));
        return 0;
    });
}

int OpUnlink(const char* path)
{
    return Guard([&] {
        Impl& m = Impl::Get();
        const Split s = SplitPath(path);
        const Attr parent = m.Parent(s.parent);
        if (m.vol.Lookup(parent.ino, s.leaf).type == NodeType::Folder) return -EISDIR;
        m.vol.Remove(parent.ino, s.leaf);
        return 0;
    });
}

int OpRmdir(const char* path)
{
    return Guard([&] {
        Impl& m = Impl::Get();
        const Split s = SplitPath(path);
        const Attr parent = m.Parent(s.parent);
        if (m.vol.Lookup(parent.ino, s.leaf).type != NodeType::Folder) return -ENOTDIR;
        m.vol.Remove(parent.ino, s.leaf);
        return 0;
    });
}

int OpSymlink(const char* target, const char* path)
{
    return Guard([&] {
        Impl& m = Impl::Get();
        const Split s = SplitPath(path);
        m.vol.CreateSymlink(m.Parent(s.parent).ino, s.leaf, target);
        return 0;
    });
}

int OpRename(const char* from, const char* to, unsigned int flags)
{
    return Guard([&] {
        if (flags & RENAME_EXCHANGE) return -EINVAL;
        Impl& m = Impl::Get();
        const Split a = SplitPath(from), b = SplitPath(to);
        const Attr fromParent = m.Parent(a.parent), toParent = m.Parent(b.parent);
        const Attr moving = m.vol.Lookup(fromParent.ino, a.leaf);
        Attr target;
        if (m.vol.TryLookup(toParent.ino, b.leaf, target) && target.ino != moving.ino) {
            if (flags & RENAME_NOREPLACE) return -EEXIST;
            const bool folder = moving.type == NodeType::Folder, targetFolder = target.type == NodeType::Folder;
            if (folder && !targetFolder) return -ENOTDIR;
            if (!folder && targetFolder) return -EISDIR;
        }
        m.vol.Rename(fromParent.ino, a.leaf, toParent.ino, b.leaf, (flags & RENAME_NOREPLACE) == 0);
        m.Renamed(from, to);
        return 0;
    });
}

int OpChmod(const char* path, mode_t mode, fuse_file_info* fi)
{
    return Guard([&] {
        Impl& m = Impl::Get();
        const Attr a = m.Of(path, fi);
        m.vol.SetMode(a.ino, (uint16_t)(mode & 07777));
        return 0;
    });
}

int OpChown(const char*, uid_t uid, gid_t gid, fuse_file_info*)
{
    // Every file belongs to the user who mounted the volume: no other owner can be kept.
    Impl& m = Impl::Get();
    if ((uid == (uid_t)-1 || uid == m.uid) && (gid == (gid_t)-1 || gid == m.gid)) return 0;
    return -EPERM;
}

int OpTruncate(const char* path, off_t size, fuse_file_info* fi)
{
    return Guard([&] {
        Impl& m = Impl::Get();
        if (size < 0) return -EINVAL;
        const Attr a = m.Of(path, fi);
        if (a.type == NodeType::Folder) return -EISDIR;
        m.vol.Truncate(a.ino, (uint64_t)size);
        m.CommitIfLarge();
        return 0;
    });
}

int OpOpen(const char* path, fuse_file_info* fi)
{
    return Guard([&] {
        Impl& m = Impl::Get();
        const Attr a = m.vol.Resolve(path);
        if (a.type == NodeType::Folder) return -EISDIR;
        const bool writing = (fi->flags & O_ACCMODE) != O_RDONLY;
        if (writing && m.readOnly) return -EROFS;
        if (writing && (fi->flags & O_TRUNC)) m.vol.Truncate(a.ino, 0);
        auto* c = new FileCtx{ a.ino, false, (fi->flags & O_APPEND) != 0 };
        fi->fh = (uint64_t)(uintptr_t)c;
        m.Track(c, path, false);
        return 0;
    });
}

int OpCreate(const char* path, mode_t mode, fuse_file_info* fi)
{
    return Guard([&] {
        Impl& m = Impl::Get();
        const Split s = SplitPath(path);
        const Attr a = m.vol.Create(m.Parent(s.parent).ino, s.leaf, NodeType::File, kAttrArchive, (uint16_t)(mode & 07777));
        auto* c = new FileCtx{ a.ino, false, (fi->flags & O_APPEND) != 0 };
        fi->fh = (uint64_t)(uintptr_t)c;
        m.Track(c, path, false);
        return 0;
    });
}

int OpRead(const char*, char* buf, size_t size, off_t offset, fuse_file_info* fi)
{
    return Guard([&] {
        Impl& m = Impl::Get();
        const FileCtx& c = Ctx(fi);
        if (offset < 0) return -EINVAL;
        if ((uint64_t)offset >= m.vol.GetAttr(c.ino).size) return 0;
        return (int)m.vol.Read(c.ino, (uint64_t)offset, reinterpret_cast<uint8_t*>(buf), size);
    });
}

int OpWrite(const char*, const char* buf, size_t size, off_t offset, fuse_file_info* fi)
{
    return Guard([&] {
        Impl& m = Impl::Get();
        const FileCtx& c = Ctx(fi);
        if (offset < 0) return -EINVAL;
        // Without the kernel's write-back cache, O_APPEND is the file system's to honor.
        const uint64_t at = c.append ? m.vol.GetAttr(c.ino).size : (uint64_t)offset;
        m.vol.Write(c.ino, at, reinterpret_cast<const uint8_t*>(buf), size);
        m.CommitIfLarge();
        return (int)size;
    });
}

int OpStatfs(const char*, struct statvfs* st)
{
    return Guard([&] {
        const VolumeInfo i = Impl::Get().vol.Info();
        std::memset(st, 0, sizeof(*st));
        st->f_bsize = kBlock;
        st->f_frsize = kBlock;
        st->f_blocks = i.totalBytes / kBlock;
        st->f_bfree = i.freeBytes / kBlock;
        st->f_bavail = st->f_bfree;
        st->f_files = 1u << 30;
        st->f_ffree = 1u << 30;
        st->f_favail = st->f_ffree;
        st->f_namemax = 255;
        return 0;
    });
}

int OpRelease(const char*, fuse_file_info* fi)
{
    Impl& m = Impl::Get();
    auto* c = reinterpret_cast<FileCtx*>((uintptr_t)fi->fh);
    m.Untrack(c);
    delete c;
    return 0;
}

int OpFsync(const char*, int, fuse_file_info*)
{
    return Guard([&] {
        Impl::Get().vol.Commit();
        return 0;
    });
}

int OpOpendir(const char* path, fuse_file_info* fi)
{
    return Guard([&] {
        Impl& m = Impl::Get();
        const Attr a = m.vol.Resolve(path);
        if (a.type != NodeType::Folder) return -ENOTDIR;
        auto* c = new FileCtx{ a.ino, true, false };
        fi->fh = (uint64_t)(uintptr_t)c;
        m.Track(c, path, true);
        return 0;
    });
}

int OpReaddir(const char*, void* buf, fuse_fill_dir_t filler, off_t, fuse_file_info* fi, fuse_readdir_flags)
{
    return Guard([&] {
        Impl& m = Impl::Get();
        const FileCtx& c = Ctx(fi);
        struct stat st;
        m.Fill(m.vol.GetAttr(c.ino), &st);
        filler(buf, ".", &st, 0, (fuse_fill_dir_flags)0);
        filler(buf, "..", nullptr, 0, (fuse_fill_dir_flags)0);
        for (const DirEntry& e : m.vol.ReadDir(c.ino)) {
            m.Fill(e.attr, &st);
            if (filler(buf, e.name.c_str(), &st, 0, (fuse_fill_dir_flags)0)) break;
        }
        return 0;
    });
}

int OpReleasedir(const char* path, fuse_file_info* fi) { return OpRelease(path, fi); }

int OpUtimens(const char* path, const timespec tv[2], fuse_file_info* fi)
{
    return Guard([&] {
        Impl& m = Impl::Get();
        const Attr a = m.Of(path, fi);
        const uint64_t now = Now();
        uint64_t modified = now;                   // tv == nullptr: both are "now"
        if (tv) {
            if (tv[1].tv_nsec == UTIME_OMIT) modified = 0;
            else if (tv[1].tv_nsec != UTIME_NOW) modified = FromSpec(tv[1]);
        }
        m.vol.SetTimes(a.ino, 0, modified, now);
        return 0;
    });
}

const fuse_operations& Operations()
{
    static const fuse_operations ops = [] {
        fuse_operations o{};
        o.init = OpInit;
        o.getattr = OpGetattr;
        o.readlink = OpReadlink;
        o.mkdir = OpMkdir;
        o.unlink = OpUnlink;
        o.rmdir = OpRmdir;
        o.symlink = OpSymlink;
        o.rename = OpRename;
        o.chmod = OpChmod;
        o.chown = OpChown;
        o.truncate = OpTruncate;
        o.open = OpOpen;
        o.create = OpCreate;
        o.read = OpRead;
        o.write = OpWrite;
        o.statfs = OpStatfs;
        o.release = OpRelease;
        o.fsync = OpFsync;
        o.opendir = OpOpendir;
        o.readdir = OpReaddir;
        o.releasedir = OpReleasedir;
        o.fsyncdir = OpFsync;
        o.utimens = OpUtimens;
        return o;
    }();
    return ops;
}

// The user the files belong to: the one who ran sudo, if this runs under sudo.
void Owner(uid_t& uid, gid_t& gid, std::string& home)
{
    uid = ::getuid();
    gid = ::getgid();
    const char* sudoUid = std::getenv("SUDO_UID");
    const char* sudoGid = std::getenv("SUDO_GID");
    if (uid == 0 && sudoUid && sudoGid) {
        uid = (uid_t)std::strtoul(sudoUid, nullptr, 10);
        gid = (gid_t)std::strtoul(sudoGid, nullptr, 10);
    }
    home.clear();
    if (const passwd* pw = ::getpwuid(uid)) home = pw->pw_dir ? pw->pw_dir : "";
    if (home.empty() && uid == ::getuid() && std::getenv("HOME")) home = std::getenv("HOME");
}

bool EmptyFolder(const std::string& path)
{
    std::error_code ec;
    return std::filesystem::is_directory(path, ec) && std::filesystem::is_empty(path, ec) && !ec;
}

// A new empty folder for the volume: ~/ChaffVault/<label> (" 2", " 3"... if taken).
std::string MakeDefaultFolder(const std::string& label, const std::string& home, uid_t uid, gid_t gid)
{
    if (home.empty()) throw Error("Cannot find your home folder: give the folder to mount the volume at.");
    const std::string base = home + "/ChaffVault";
    if (::mkdir(base.c_str(), 0700) == 0) {
        if (::getuid() == 0 && ::chown(base.c_str(), uid, gid) != 0) {}   // best effort: the folder works either way
    } else if (errno != EEXIST) {
        throw Error("Cannot create the folder " + base + ": " + std::strerror(errno) + ".");
    }
    std::string name;
    for (char ch : label.empty() ? std::string("Volume") : label) name += (ch == '/' || ch == '\0') ? '_' : ch;
    if (name == "." || name == "..") name = "Volume";
    for (int n = 1; n < 1000; ++n) {
        const std::string path = base + "/" + name + (n == 1 ? std::string() : " " + std::to_string(n));
        if (::mkdir(path.c_str(), 0700) == 0) {
            if (::getuid() == 0 && ::chown(path.c_str(), uid, gid) != 0) {}   // best effort: the folder works either way
            return path;
        }
        if (errno != EEXIST) throw Error("Cannot create the folder " + path + ": " + std::strerror(errno) + ".");
    }
    throw Error("Cannot find a free folder name in " + base + ".");
}

} // namespace

std::string Mount::Unavailable()
{
    if (::access("/dev/fuse", R_OK | W_OK) != 0)
        return "FUSE is not available (/dev/fuse cannot be opened). Volumes need it to appear as a folder: "
               "install the fuse3 package (sudo apt install fuse3) and try again.";
    if (::geteuid() != 0 && !FindProgram("fusermount3"))
        return "FUSE's fusermount3 is missing. Volumes need it to appear as a folder: install the fuse3 package "
               "(sudo apt install fuse3) and try again.";
    return {};
}

std::string Mount::Outdated() { return {}; }

Mount::Mount(Volume& volume, const std::string& mountPoint, bool readOnly)
    : m(std::make_unique<Impl>(volume, readOnly))
{
    const std::string why = Unavailable();
    if (!why.empty()) throw Error(why);

    std::string home;
    Owner(m->uid, m->gid, home);
    m->othersOut = ::getuid() == 0 && m->uid != 0;

    std::string dir;
    if (mountPoint.empty()) {
        dir = MakeDefaultFolder(volume.Info().label, home, m->uid, m->gid);
        m->madeFolder = true;
    } else {
        std::error_code ec;
        dir = std::filesystem::absolute(mountPoint, ec).lexically_normal().string();
        if (dir.size() > 1 && dir.back() == '/') dir.pop_back();
        if (!std::filesystem::exists(dir, ec)) {
            if (::mkdir(dir.c_str(), 0700) != 0)
                throw Error("Cannot create the folder " + dir + ": " + std::strerror(errno) + ".");
            if (::getuid() == 0 && ::chown(dir.c_str(), m->uid, m->gid) != 0) {}   // best effort: the folder works either way
            m->madeFolder = true;
        } else if (!EmptyFolder(dir)) {
            throw Error("Cannot mount at " + dir + ": it must be an empty folder (or a new one).");
        }
    }
    auto removeFolder = [&] {
        if (m->madeFolder) ::rmdir(dir.c_str());
    };

    // Mounted as root for a user: let that user in (the permission bits keep everyone else out).
    std::string options = "fsname=chaffvault,subtype=chaffvault,default_permissions";
    if (readOnly) options += ",ro";
    if (m->othersOut) options += ",allow_other";
    fuse_args args = FUSE_ARGS_INIT(0, nullptr);
    if (fuse_opt_add_arg(&args, "chaffvault") || fuse_opt_add_arg(&args, "-o") || fuse_opt_add_arg(&args, options.c_str())) {
        fuse_opt_free_args(&args);
        removeFolder();
        throw std::bad_alloc();
    }
    m->f = fuse_new(&args, &Operations(), sizeof(fuse_operations), m.get());
    fuse_opt_free_args(&args);
    if (!m->f) {
        removeFolder();
        throw Error("FUSE could not start the volume.");
    }
    if (fuse_mount(m->f, dir.c_str()) != 0) {
        fuse_destroy(m->f);
        m->f = nullptr;
        removeFolder();
        throw Error("Cannot mount the volume at " + dir + " (FUSE refused it; see the message above).");
    }
    m->where = dir;
    fuse* f = m->f;
    m->loop = std::thread([f] { fuse_loop_mt(f, 0); });
    // Only once requests are served: stat on the mount point is itself a request to this file system.
    struct stat st{};
    if (::stat(dir.c_str(), &st) == 0) m->device = st.st_dev;

    m->committer = std::thread([impl = m.get()] {
        std::unique_lock<std::mutex> lock(impl->mu);
        while (!impl->cv.wait_for(lock, kCommitEvery, [impl] { return impl->stopping; })) {
            lock.unlock();
            try { impl->vol.Commit(); } catch (...) {}   // reported again by the next commit
            lock.lock();
        }
    });
}

Mount::~Mount()
{
    try { Stop(); } catch (...) {}
}

std::string Mount::Where() const { return m->where; }

std::vector<Mount::OpenFile> Mount::OpenFiles() const
{
    std::vector<Impl::Opened> now;
    {
        std::lock_guard<std::mutex> lock(m->openMu);
        for (const auto& [ctx, o] : m->opened) now.push_back(o);
    }
    std::map<uint32_t, std::string> programs;
    std::vector<OpenFile> out;
    for (const Impl::Opened& o : now) {
        OpenFile f;
        f.path = m->where + (o.path == "/" ? std::string() : o.path);
        f.folder = o.folder;
        f.pid = o.pid;
        auto it = programs.find(o.pid);
        if (it == programs.end()) {
            std::string name;
            std::ifstream comm("/proc/" + std::to_string(o.pid) + "/comm");
            std::getline(comm, name);
            it = programs.emplace(o.pid, name).first;
        }
        f.program = it->second;
        out.push_back(std::move(f));
    }
    return out;
}

void Mount::Stop()
{
    if (m->f) {
        fuse_exit(m->f);
        // A lazy unmount: the folder is released at once. With files still open the connection would
        // last until they close; it is cut after a moment instead (they were warned about).
        fuse_unmount(m->f);
        if (m->loop.joinable()) {
            bool ended = false;
            for (int i = 0; i < 30 && !ended; ++i) {
                {
                    std::lock_guard<std::mutex> lock(m->openMu);
                    ended = m->opened.empty();
                }
                if (!ended) std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            if (!ended && m->device) {
                std::ofstream abort("/sys/fs/fuse/connections/" + std::to_string(minor(m->device)) + "/abort");
                abort << "1" << std::flush;
            }
            m->loop.join();
        }
        fuse_destroy(m->f);
        m->f = nullptr;
        if (m->madeFolder) ::rmdir(m->where.c_str());
    }
    if (m->committer.joinable()) {
        {
            std::lock_guard<std::mutex> lock(m->mu);
            m->stopping = true;
        }
        m->cv.notify_all();
        m->committer.join();
    }
    m->vol.Commit();
}

} // namespace chaff::volume

#endif
