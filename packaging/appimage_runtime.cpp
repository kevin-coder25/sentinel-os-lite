// Hardened Type-2 ELF64 + SquashFS AppImage Runtime for SentinelOS Lite (zero shell).
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <filesystem>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

namespace {

bool read_exact(int fd, void* buf, size_t n) {
    auto* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < n) {
        ssize_t r = ::read(fd, p + got, n - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            return false;
        }
        got += static_cast<size_t>(r);
    }
    return true;
}

bool compute_elf64_end(int fd, uint64_t& out_offset) {
    if (::lseek(fd, 0, SEEK_SET) < 0) return false;
    Elf64_Ehdr ehdr{};
    if (!read_exact(fd, &ehdr, sizeof(ehdr))) return false;
    if (std::memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 || ehdr.e_ident[EI_CLASS] != ELFCLASS64) {
        return false;
    }
    if (ehdr.e_shoff == 0 || ehdr.e_shnum == 0) {
        return false;
    }
    out_offset = static_cast<uint64_t>(ehdr.e_shoff) +
                 static_cast<uint64_t>(ehdr.e_shentsize) * static_cast<uint64_t>(ehdr.e_shnum);
    return true;
}

bool copy_payload_to_file(int src_fd, uint64_t offset, const std::string& dest_path) {
    if (::lseek(src_fd, static_cast<off_t>(offset), SEEK_SET) < 0) return false;
    int out_fd = ::open(dest_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (out_fd < 0) return false;

    uint8_t buf[65536];
    bool ok = true;
    while (true) {
        ssize_t r = ::read(src_fd, buf, sizeof(buf));
        if (r == 0) break;
        if (r < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        ssize_t written = 0;
        while (written < r) {
            ssize_t w = ::write(out_fd, buf + written, static_cast<size_t>(r - written));
            if (w <= 0) {
                if (w < 0 && errno == EINTR) continue;
                ok = false;
                break;
            }
            written += w;
        }
        if (!ok) break;
    }
    ::close(out_fd);
    return ok;
}

int run_exec(const std::vector<std::string>& args) {
    pid_t pid = ::fork();
    if (pid < 0) return 127;
    if (pid == 0) {
        std::vector<char*> c_args;
        c_args.reserve(args.size() + 1);
        for (const auto& s : args) {
            c_args.push_back(const_cast<char*>(s.c_str()));
        }
        c_args.push_back(nullptr);
        ::execvp(c_args[0], c_args.data());
        ::_exit(127);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return 1;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}

struct TempDirGuard {
    std::string path;
    ~TempDirGuard() {
        if (!path.empty()) {
            std::error_code ec;
            fs::remove_all(path, ec);
        }
    }
};

} // namespace

int main(int argc, char* argv[]) {
    std::string self_exe = "/proc/self/exe";
    char resolved_buf[4096];
    ssize_t rlen = ::readlink("/proc/self/exe", resolved_buf, sizeof(resolved_buf) - 1);
    if (rlen > 0) {
        resolved_buf[rlen] = '\0';
        self_exe = resolved_buf;
    }

    int fd = ::open(self_exe.c_str(), O_RDONLY);
    if (fd < 0) {
        std::fprintf(stderr, "[AppImage] Failed to open self executable\n");
        return 1;
    }

    uint64_t offset = 0;
    if (!compute_elf64_end(fd, offset)) {
        ::close(fd);
        std::fprintf(stderr, "[AppImage] Failed to compute ELF64 payload offset\n");
        return 1;
    }

    if (argc == 2 && std::string(argv[1]) == "--appimage-offset") {
        ::close(fd);
        std::printf("%llu\n", static_cast<unsigned long long>(offset));
        return 0;
    }

    const char* tmp_env = std::getenv("TMPDIR");
    std::string tmp_base = (tmp_env && tmp_env[0] != '\0') ? tmp_env : "/tmp";
    std::string tmpl = tmp_base + "/sentinel-appimage.XXXXXX";
    std::vector<char> tmpl_buf(tmpl.begin(), tmpl.end());
    tmpl_buf.push_back('\0');
    char* created = ::mkdtemp(tmpl_buf.data());
    if (!created) {
        ::close(fd);
        std::fprintf(stderr, "[AppImage] Failed to create temporary runtime directory\n");
        return 1;
    }

    TempDirGuard guard{created};
    std::string sqsh_file = guard.path + "/.payload.sqsh";
    if (!copy_payload_to_file(fd, offset, sqsh_file)) {
        ::close(fd);
        std::fprintf(stderr, "[AppImage] Failed to extract embedded SquashFS image\n");
        return 1;
    }
    ::close(fd);

    if (argc >= 2 && std::string(argv[1]) == "--appimage-extract") {
        int rc = run_exec({"unsquashfs", "-q", "-n", "-no-xattrs", "-f", "-d", "squashfs-root", sqsh_file});
        std::error_code ec;
        fs::remove(sqsh_file, ec);
        if (rc == 0) std::printf("squashfs-root\n");
        return rc;
    }

    std::string appdir = guard.path + "/AppDir";
    int unsq_rc = run_exec({"unsquashfs", "-q", "-n", "-no-xattrs", "-f", "-d", appdir, sqsh_file});
    {
        std::error_code ec;
        fs::remove(sqsh_file, ec);
    }
    if (unsq_rc != 0) {
        std::fprintf(stderr, "[AppImage] unsquashfs failed (exit %d)\n", unsq_rc);
        return unsq_rc;
    }

    std::error_code ec;
    std::string owd = fs::current_path(ec).string();
    ::setenv("APPIMAGE", self_exe.c_str(), 1);
    ::setenv("APPDIR", appdir.c_str(), 1);
    ::setenv("ARGV0", argv[0], 1);
    if (!owd.empty()) ::setenv("OWD", owd.c_str(), 1);

    std::vector<std::string> child_args;
    child_args.reserve(static_cast<size_t>(argc));
    child_args.push_back(appdir + "/AppRun");
    for (int i = 1; i < argc; ++i) {
        child_args.emplace_back(argv[i]);
    }
    return run_exec(child_args);
}
