#include "fim_engine.hpp"

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <openssl/evp.h>
#include <poll.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

namespace sentinel {

namespace {

std::string canonicalize_target(const std::string& raw_path) {
    std::error_code ec;
    std::filesystem::path p(raw_path);
    std::filesystem::path norm = std::filesystem::weakly_canonical(p, ec);
    if (ec) {
        return p.lexically_normal().string();
    }
    return norm.string();
}

std::string classify_mask(uint32_t mask) {
    if (mask & (IN_DELETE | IN_DELETE_SELF)) {
        return "DELETE";
    }
    if (mask & (IN_MOVED_FROM | IN_MOVE_SELF)) {
        return "MOVE";
    }
    if (mask & (IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_TO)) {
        return "MODIFY";
    }
    if (mask & IN_CREATE) {
        return "CREATE";
    }
    if (mask & IN_ATTRIB) {
        return "ATTRIB";
    }
    return "EVENT";
}

} // namespace

FimEngine::FimEngine() {
    inotify_fd_ = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (inotify_fd_ >= 0) {
        watcher_thread_ = std::thread(&FimEngine::watcher_loop, this);
    }
}

FimEngine::~FimEngine() {
    stop_requested_.store(true);
    if (watcher_thread_.joinable()) {
        watcher_thread_.join();
    }
    if (inotify_fd_ >= 0) {
        ::close(inotify_fd_);
        inotify_fd_ = -1;
    }
}

bool FimEngine::add_watch(const std::string& path) {
    if (path.empty() || path.find('\0') != std::string::npos || inotify_fd_ < 0) {
        return false;
    }

    std::string canon = canonicalize_target(path);
    std::filesystem::path fs_path(canon);
    std::string parent_dir = fs_path.has_parent_path() ? fs_path.parent_path().string() : ".";
    std::string filename = fs_path.filename().string();

    if (parent_dir.empty() || filename.empty()) {
        return false;
    }

    std::lock_guard<std::mutex> lock(mu_);
    if (targets_.find(canon) != targets_.end()) {
        return true;
    }
    if (targets_.size() >= kMaxWatchedTargets) {
        return false;
    }

    uint32_t mask = IN_MODIFY | IN_CLOSE_WRITE | IN_ATTRIB | IN_DELETE |
                    IN_DELETE_SELF | IN_MOVED_FROM | IN_MOVED_TO | IN_MOVE_SELF | IN_CREATE;
    int wd = ::inotify_add_watch(inotify_fd_, parent_dir.c_str(), mask);
    if (wd < 0) {
        return false;
    }

    WatchTarget target;
    target.canonical_path = canon;
    target.parent_dir = parent_dir;
    target.filename = filename;
    target.dir_wd = wd;

    targets_.emplace(canon, target);
    wd_to_paths_[wd].push_back(canon);
    return true;
}

bool FimEngine::remove_watch(const std::string& path) {
    if (path.empty() || inotify_fd_ < 0) {
        return false;
    }
    std::string canon = canonicalize_target(path);

    std::lock_guard<std::mutex> lock(mu_);
    auto it = targets_.find(canon);
    if (it == targets_.end()) {
        return false;
    }
    int wd = it->second.dir_wd;
    targets_.erase(it);

    auto wit = wd_to_paths_.find(wd);
    if (wit != wd_to_paths_.end()) {
        auto& vec = wit->second;
        vec.erase(std::remove(vec.begin(), vec.end(), canon), vec.end());
        if (vec.empty()) {
            ::inotify_rm_watch(inotify_fd_, wd);
            wd_to_paths_.erase(wit);
        }
    }
    return true;
}

std::vector<FimEvent> FimEngine::poll_events() {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<FimEvent> out;
    out.reserve(events_.size());
    while (!events_.empty()) {
        out.push_back(std::move(events_.front()));
        events_.pop_front();
    }
    return out;
}

void FimEngine::enqueue_event(FimEvent ev) {
    if (events_.size() >= kMaxEventQueue) {
        events_.pop_front();
    }
    events_.push_back(std::move(ev));
}

void FimEngine::watcher_loop() {
    alignas(struct inotify_event) char buffer[8192];
    while (!stop_requested_.load()) {
        struct pollfd pfd{};
        pfd.fd = inotify_fd_;
        pfd.events = POLLIN;
        int rc = ::poll(&pfd, 1, 200);
        if (rc <= 0) {
            continue;
        }
        if (!(pfd.revents & POLLIN)) {
            continue;
        }

        while (!stop_requested_.load()) {
            ssize_t len = ::read(inotify_fd_, buffer, sizeof(buffer));
            if (len <= 0) {
                break;
            }
            int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();

            std::lock_guard<std::mutex> lock(mu_);
            ssize_t idx = 0;
            while (idx < len) {
                const auto* ev = reinterpret_cast<const struct inotify_event*>(buffer + idx);
                auto wit = wd_to_paths_.find(ev->wd);
                if (wit != wd_to_paths_.end()) {
                    std::string ev_name = (ev->len > 0) ? std::string(ev->name) : std::string();
                    for (const auto& watched_path : wit->second) {
                        auto tit = targets_.find(watched_path);
                        if (tit == targets_.end()) {
                            continue;
                        }
                        if (ev_name.empty() || ev_name == tit->second.filename) {
                            FimEvent out_ev;
                            out_ev.timestamp_epoch_ms = now_ms;
                            out_ev.path = watched_path;
                            out_ev.event_type = classify_mask(ev->mask);
                            out_ev.raw_mask = ev->mask;
                            enqueue_event(std::move(out_ev));
                        }
                    }
                }
                idx += static_cast<ssize_t>(sizeof(struct inotify_event) + ev->len);
            }
        }
    }
}

bool FimEngine::compute_sha256(const std::string& path, std::string& out_hex, std::string& out_error) {
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        out_error = std::strerror(errno);
        return false;
    }

    struct stat st{};
    if (::fstat(fd, &st) != 0) {
        out_error = std::strerror(errno);
        ::close(fd);
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        out_error = "Target is not a regular file";
        ::close(fd);
        return false;
    }

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        out_error = "EVP_MD_CTX_new failed";
        ::close(fd);
        return false;
    }

    bool ok = (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1);
    unsigned char buf[65536];
    while (ok) {
        ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n > 0) {
            if (EVP_DigestUpdate(ctx, buf, static_cast<size_t>(n)) != 1) {
                ok = false;
                out_error = "EVP_DigestUpdate failed";
            }
        } else if (n == 0) {
            break;
        } else {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
            out_error = std::strerror(errno);
        }
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    if (ok && EVP_DigestFinal_ex(ctx, digest, &digest_len) != 1) {
        ok = false;
        out_error = "EVP_DigestFinal_ex failed";
    }

    EVP_MD_CTX_free(ctx);
    ::close(fd);

    if (!ok) {
        return false;
    }

    static constexpr char kHex[] = "0123456789abcdef";
    out_hex.clear();
    out_hex.reserve(digest_len * 2);
    for (unsigned int i = 0; i < digest_len; ++i) {
        out_hex.push_back(kHex[(digest[i] >> 4) & 0x0F]);
        out_hex.push_back(kHex[digest[i] & 0x0F]);
    }
    return true;
}

FimFileMetadata FimEngine::compute_file_metadata(const std::string& path) {
    FimFileMetadata meta;
    meta.path = path;

    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0) {
        meta.exists = false;
        meta.error = std::strerror(errno);
        return meta;
    }

    meta.exists = true;
    meta.size_bytes = static_cast<uint64_t>(st.st_size);
    meta.mtime_epoch = static_cast<int64_t>(st.st_mtime);
    meta.uid = st.st_uid;
    meta.gid = st.st_gid;

    char mode_buf[16];
    std::snprintf(mode_buf, sizeof(mode_buf), "%04o", static_cast<unsigned int>(st.st_mode & 07777));
    meta.mode_octal = mode_buf;

    if (S_ISREG(st.st_mode)) {
        std::string hex;
        std::string err;
        if (compute_sha256(path, hex, err)) {
            meta.sha256 = std::move(hex);
        } else {
            meta.error = std::move(err);
        }
    } else {
        meta.error = "Not a regular file";
    }
    return meta;
}

} // namespace sentinel
