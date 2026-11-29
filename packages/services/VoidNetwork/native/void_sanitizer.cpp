#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

constexpr const char* kVoidDataDir = "/data/system/voidos";
constexpr const char* kVoidKeyDir = "/data/system/voidos/keys";
constexpr int kCheckIntervalSec = 30;

void enforceStrictFileMode(const std::string& path, mode_t mode) {
    struct stat st {};
    if (lstat(path.c_str(), &st) != 0) {
        return;
    }
    if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
        return;
    }
    mode_t currentPerm = st.st_mode & 0777;
    if (currentPerm != mode) {
        chmod(path.c_str(), mode);
    }
}

void ensurePrivateDir(const std::string& path, mode_t mode) {
    struct stat st {};
    if (lstat(path.c_str(), &st) != 0) {
        if (errno == ENOENT) {
            mkdir(path.c_str(), mode);
        }
        return;
    }
    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        return;
    }
    mode_t currentPerm = st.st_mode & 0777;
    if (currentPerm != mode) {
        chmod(path.c_str(), mode);
    }
}

void sanitizeStorageTree() {
    ensurePrivateDir(kVoidDataDir, 0700);
    ensurePrivateDir(kVoidKeyDir, 0700);

    const std::vector<std::string> sensitiveFiles = {
        "/data/system/voidos/keys/node.priv",
        "/data/system/voidos/inbox.enc",
    };

    for (const auto& file : sensitiveFiles) {
        enforceStrictFileMode(file, 0600);
    }
}

}  // namespace

int main() {
    while (true) {
        sanitizeStorageTree();
        sleep(kCheckIntervalSec);
    }
    return 0;
}
