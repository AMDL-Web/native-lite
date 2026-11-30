// absolute_path.h — resolve caller-supplied directories before the guest sees them.
//
// The Android runtime treats a path that does not start with '/' as relative and
// prefixes it with "/" rather than the process working directory, so
// `base_dir = "session"` becomes `/session`.  RequestContext::init() then cannot
// create `mpl_db`, the account store and URL bag cache never come up, and the
// playback lease blocks forever in a bag fetch whose single WorkQueue worker is
// consumed by the Anisette provisioning retry it triggered (docs/linux.md,
// phase 5).  Every entry point that hands the guest a directory must therefore
// pass an absolute one.
#pragma once
#include <climits>
#include <string>
#include <unistd.h>

inline std::string absolute_dir(const std::string &path) {
    if (path.empty() || path[0] == '/') return path;
    char cwd[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd))) return path;
    return std::string(cwd) + "/" + path;
}
