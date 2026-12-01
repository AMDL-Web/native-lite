#include <chrono>
#include <cstdio>
#include <cstring>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>

extern "C" void* __loader_dlsym(void*, const char*, const void*) { return nullptr; }
void crash_probe_stage(const char*) {}
extern "C" int native_auth_code_test(const char*, int, char*, size_t);

int main() {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path dir =
        std::filesystem::temp_directory_path() / ("native-auth-proto-" + std::to_string(stamp));
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    const std::filesystem::path codePath = dir / "2fa.txt";
    std::thread writer([&]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        std::ofstream out(codePath, std::ios::binary | std::ios::trunc);
        out << "001234\n";
    });
    char value[16]{};
    int ok = native_auth_code_test(dir.c_str(), 2, value, sizeof(value));
    writer.join();
    bool valid = ok && std::strcmp(value, "001234") == 0 && !std::filesystem::exists(codePath);
    std::memset(value, 0, sizeof(value));
    std::filesystem::remove_all(dir, ec);
    std::printf("{\"testCodeReceivedCorrectly\":%s,\"accepted\":%s}\n",
                valid ? "true" : "false", ok ? "true" : "false");
    return valid ? 0 : 2;
}
