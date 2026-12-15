#include "cli_v2.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#else
#include <unistd.h>
#endif

namespace cli = native_lite::cli_v2;
namespace fs = std::filesystem;

namespace {

int g_failures = 0;

void check(bool cond, const char* expr, int line) {
    if (!cond) {
        std::fprintf(stderr, "[FAIL] line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) check((expr), #expr, __LINE__)

bool parse_vec(const std::vector<const char*>& argv, cli::CliConfig& cfg, std::string& err) {
    return cli::parse_cli_args(static_cast<int>(argv.size()), argv.data(), cfg, err);
}

void test_cli_defaults_and_help() {
    cli::CliConfig cfg;
    std::string err;

    CHECK(parse_vec({"native-lite-server"}, cfg, err));
    CHECK(!cfg.help);
    CHECK(!cfg.authenticate);
    CHECK(!cfg.login);
    CHECK(cfg.runtime_dir.empty());
    CHECK(cfg.base_dir == "data");
    CHECK(cfg.host == "127.0.0.1");
    CHECK(cfg.port == 12340);
    CHECK(cfg.proxy.empty());
    CHECK(!cfg.cors);

    CHECK(parse_vec({"native-lite-server", "--help"}, cfg, err));
    CHECK(cfg.help);

    CHECK(parse_vec({"native-lite-server", "-h"}, cfg, err));
    CHECK(cfg.help);

    const std::string usage = cli::format_usage("native-lite-server");
    CHECK(usage.find("--authenticate") != std::string::npos);
    CHECK(usage.find("--login") != std::string::npos);
    CHECK(usage.find("--runtime-dir") != std::string::npos);
    CHECK(usage.find("--base-dir") != std::string::npos);
    CHECK(usage.find("--host") != std::string::npos);
    CHECK(usage.find("--cors") != std::string::npos);
    CHECK(usage.find("--port") != std::string::npos);
    CHECK(usage.find("--serve") == std::string::npos);
    CHECK(usage.find("--code-from-file") == std::string::npos);
    CHECK(usage.find("--log-level") == std::string::npos);
}

void test_cli_valid_options() {
    cli::CliConfig cfg;
    std::string err;

    CHECK(parse_vec({
        "native-lite-server",
        "--runtime-dir", "/opt/native-runtime",
        "--base-dir", "/tmp/session-1",
        "--host", "127.0.0.1",
        "--cors",
        "--port", "23456",
        "--proxy", "http://127.0.0.1:8888",
    }, cfg, err));
    CHECK(!cfg.help);
    CHECK(!cfg.authenticate);
    CHECK(cfg.runtime_dir == "/opt/native-runtime");
    CHECK(cfg.base_dir == "/tmp/session-1");
    CHECK(cfg.host == "127.0.0.1");
    CHECK(cfg.port == 23456);
    CHECK(cfg.cors);
    CHECK(cfg.proxy == "http://127.0.0.1:8888");

    CHECK(parse_vec({
        "native-lite-server",
        "--runtime-dir", "/opt/rt",
        "--base-dir", "/tmp/sess",
        "--authenticate",
    }, cfg, err));
    CHECK(cfg.authenticate);
    CHECK(!cfg.login);
    CHECK(cfg.runtime_dir == "/opt/rt");
    CHECK(cfg.base_dir == "/tmp/sess");

    CHECK(parse_vec({
        "native-lite-server",
        "--runtime-dir", "/opt/rt",
        "--base-dir", "/tmp/sess",
        "--login",
    }, cfg, err));
    CHECK(cfg.login);
    CHECK(!cfg.authenticate);
    CHECK(cfg.runtime_dir == "/opt/rt");
    CHECK(cfg.base_dir == "/tmp/sess");
}

void test_cli_invalid_options() {
    cli::CliConfig cfg;
    std::string err;

    const std::vector<std::vector<const char*>> bad_cases = {
        {"native-lite-server", "--serve"},
        {"native-lite-server", "--serve", "/tmp/sess", "12340"},
        {"native-lite-server", "--login", "user:pass"},
        {"native-lite-server", "--login", "--authenticate"},
        {"native-lite-server", "--authenticate", "--login"},
        {"native-lite-server", "--code-from-file"},
        {"native-lite-server", "--log-level", "info"},
        {"native-lite-server", "--unknown"},
        {"native-lite-server", "/tmp/rt", "/tmp/sess"},
        {"native-lite-server", "--runtime-dir"},
        {"native-lite-server", "--runtime-dir", ""},
        {"native-lite-server", "--base-dir"},
        {"native-lite-server", "--base-dir", ""},
        {"native-lite-server", "--host"},
        {"native-lite-server", "--port"},
        {"native-lite-server", "--port", "0"},
        {"native-lite-server", "--port", "-1"},
        {"native-lite-server", "--port", "65536"},
        {"native-lite-server", "--port", "123abc"},
        {"native-lite-server", "--proxy"},
        {"native-lite-server", "--proxy", "--authenticate"},
        {"native-lite-server", "--proxy", "--login"},
        {"native-lite-server", "--host", "--help"},
        {"native-lite-server", "--host", "--cors"},
        {"native-lite-server", "--runtime-dir", "--authenticate"},
        {"native-lite-server", "--base-dir", "--login"},
        {"native-lite-server", "--base-dir", "--port", "12340"},
    };
    for (const auto& args : bad_cases) {
        CHECK(!parse_vec(args, cfg, err));
        CHECK(!err.empty());
    }
    CHECK(!parse_vec({"native-lite-server", "--login", "user:top-secret-pw"}, cfg, err));
    CHECK(err.find("interactively") != std::string::npos);
    CHECK(err.find("top-secret-pw") == std::string::npos);
}

void test_credentials_json_parsing() {
    cli::AuthCredentials creds;
    std::string err;

    // Passwords with colons, quotes, backslashes, unicode escapes, and extra fields.
    CHECK(cli::parse_auth_credentials_json(
        "  {\"username\":\"alice+tag@example.com\",\"password\":\"p@ss:with:colons\\\"\\\\\\u003a!\\u4e2d\\uD83D\\uDE00\",\"extra\":[1,true,null]}  \r\n",
        creds, err));
    CHECK(creds.username == "alice+tag@example.com");
    CHECK(creds.password == "p@ss:with:colons\"\\:!\xE4\xB8\xAD\xF0\x9F\x98\x80");

    // Stream reader handles EOF without trailing newline and strips CRLF.
    FILE* tmp = std::tmpfile();
    CHECK(tmp != nullptr);
    if (tmp) {
        const std::string payload = "{\"username\":\"bob@example.com\",\"password\":\"a:b:c\"}\r\n";
        std::fwrite(payload.data(), 1, payload.size(), tmp);
        std::rewind(tmp);
        CHECK(cli::read_auth_credentials_from_stream(tmp, creds, err));
        CHECK(creds.username == "bob@example.com");
        CHECK(creds.password == "a:b:c");
        std::fclose(tmp);
    }

    // Empty stdin fails cleanly.
    FILE* empty = std::tmpfile();
    CHECK(empty != nullptr);
    if (empty) {
        CHECK(!cli::read_auth_credentials_from_stream(empty, creds, err));
        CHECK(!err.empty());
        std::fclose(empty);
    }

    // Invalid JSON / missing fields / empty fields / wrong types / embedded NUL.
    const std::vector<std::string> bad_inputs = {
        "",
        "   ",
        "not-json",
        "[]",
        "{}",
        "{\"username\":\"a@b.com\"}",
        "{\"password\":\"secret-123\"}",
        "{\"username\":\"\",\"password\":\"secret-123\"}",
        "{\"username\":\"a@b.com\",\"password\":\"\"}",
        "{\"username\":123,\"password\":\"secret-123\"}",
        "{\"username\":\"a@b.com\",\"password\":null}",
        "{\"username\":\"a@b.com\",\"password\":\"secret-123\"} trailing",
        "{\"username\":\"a@b.com\",\"password\":\"bad\\u0000nul\"}",
        "{\"username\":\"a@b.com\",\"password\":\"raw\nnewline\"}",
    };
    for (const auto& input : bad_inputs) {
        CHECK(!cli::parse_auth_credentials_json(input, creds, err));
        CHECK(!err.empty());
        CHECK(err.find("secret-123") == std::string::npos);
        CHECK(creds.username.empty());
        CHECK(creds.password.empty());
    }
}

void test_event_formatting_and_escaping() {
    const std::string tf = cli::format_two_factor_required_event("1", 180);
    CHECK(tf == "{\"event\":\"twoFactorRequired\",\"challenge\":\"1\",\"timeoutSeconds\":180}");

    const std::string ok = cli::format_auth_result_ok_event("user@example.com", "jp");
    CHECK(ok == "{\"event\":\"authResult\",\"ok\":true,\"account\":\"user@example.com\",\"region\":\"jp\"}");

    const std::string err = cli::format_auth_result_error_event("bad \"quote\" \\ path\nline\t\x01");
    CHECK(err == "{\"event\":\"authResult\",\"ok\":false,\"reason\":\"bad \\\"quote\\\" \\\\ path\\nline\\t\\u0001\"}");

    const std::string empty_err = cli::format_auth_result_error_event("");
    CHECK(empty_err == "{\"event\":\"authResult\",\"ok\":false,\"reason\":\"authentication failed\"}");
}

void test_two_factor_file_polling_and_timeout() {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const fs::path temp_dir = fs::temp_directory_path() / ("native-lite-cli-v2-test-" + std::to_string(stamp));
    std::error_code ec;
    fs::create_directories(temp_dir, ec);
    CHECK(!ec);

    const fs::path code_path = temp_dir / "2fa.txt";

    // Case 1: stale 2fa.txt is deleted before announcing twoFactorRequired, then
    // a freshly written 2fa.txt is consumed and immediately deleted.
    {
        std::ofstream stale(code_path, std::ios::binary);
        stale << "999999\n";
    }
    CHECK(fs::exists(code_path));

    FILE* event_capture = std::tmpfile();
    CHECK(event_capture != nullptr);

    std::atomic<bool> writer_done{false};
    std::thread writer([&]() {
        // Wait briefly so wait_for_two_factor_code_file clears stale file first.
        std::this_thread::sleep_for(std::chrono::milliseconds(120));
        // Write empty file first to verify empty content is ignored, then atomic replace.
        {
            std::ofstream empty_f(code_path, std::ios::binary | std::ios::trunc);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        const fs::path tmp_code = temp_dir / "2fa.txt.tmp";
        {
            std::ofstream out(tmp_code, std::ios::binary | std::ios::trunc);
            out << "  042619 \r\n";
        }
        std::error_code ren_ec;
        fs::rename(tmp_code, code_path, ren_ec);
        writer_done.store(true);
    });

    std::string code;
    const bool got = cli::wait_for_two_factor_code_file(
        temp_dir.string(), "1", code, /*timeout_seconds=*/3, /*poll_interval_ms=*/25, event_capture);
    writer.join();

    CHECK(writer_done.load());
    CHECK(got);
    CHECK(code == "042619");
    CHECK(!fs::exists(code_path));

    if (event_capture) {
        std::rewind(event_capture);
        char buf[512]{};
        size_t n = std::fread(buf, 1, sizeof(buf) - 1, event_capture);
        std::string emitted(buf, n);
        CHECK(emitted == "{\"event\":\"twoFactorRequired\",\"challenge\":\"1\",\"timeoutSeconds\":3}\n");
        std::fclose(event_capture);
    }

    // Case 2: timeout returns false (caller maps to exit code 124).
    FILE* timeout_events = std::tmpfile();
    CHECK(timeout_events != nullptr);
    const auto t0 = std::chrono::steady_clock::now();
    std::string timed_out_code;
    const bool got_timeout = cli::wait_for_two_factor_code_file(
        temp_dir.string(), "2", timed_out_code, /*timeout_seconds=*/1, /*poll_interval_ms=*/25, timeout_events);
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    CHECK(!got_timeout);
    CHECK(timed_out_code.empty());
    CHECK(elapsed_ms >= 900);
    if (timeout_events) {
        std::rewind(timeout_events);
        char buf[512]{};
        size_t n = std::fread(buf, 1, sizeof(buf) - 1, timeout_events);
        std::string emitted(buf, n);
        CHECK(emitted == "{\"event\":\"twoFactorRequired\",\"challenge\":\"2\",\"timeoutSeconds\":1}\n");
        std::fclose(timeout_events);
    }

    fs::remove_all(temp_dir, ec);
}

void test_interactive_login_and_two_factor() {
    // 1. Credentials + subsequent 2FA read from the exact same stream without
    //    stdio over-buffering losing the 2FA line, preserving password spaces/colons,
    //    skipping blank 2FA retries, draining overlong lines, and stripping 2FA spaces.
    FILE* in = std::tmpfile();
    FILE* prompts = std::tmpfile();
    CHECK(in != nullptr);
    CHECK(prompts != nullptr);
    if (in && prompts) {
        const std::string overlong(400, 'x');
        const std::string stream_data =
            "  alice@example.com  \r\n"
            "  p@ss:with:colons and spaces \r\n"
            "\r\n"
            "   \n"
            "48291\n"
            "4829107\n"
            "48291a\n" +
            overlong + "\n"
            "  482 910 \r\n";
        std::fwrite(stream_data.data(), 1, stream_data.size(), in);
        std::rewind(in);

        cli::AuthCredentials creds;
        std::string err;
        CHECK(cli::read_auth_credentials_interactive(in, prompts, creds, err));
        CHECK(creds.username == "alice@example.com");
        CHECK(creds.password == "  p@ss:with:colons and spaces ");

        std::string code;
        const auto st = cli::wait_for_two_factor_code_interactive(
            "1", code, /*timeout_seconds=*/3, in, prompts);
        CHECK(st == cli::TwoFactorReadStatus::kOk);
        CHECK(code == "482910");

        // Next read sees EOF -> cancelled, not timeout.
        std::string code2;
        const auto st2 = cli::wait_for_two_factor_code_interactive(
            "2", code2, /*timeout_seconds=*/3, in, prompts);
        CHECK(st2 == cli::TwoFactorReadStatus::kCancelled);
        CHECK(code2.empty());

        std::rewind(prompts);
        char pbuf[1024]{};
        size_t pn = std::fread(pbuf, 1, sizeof(pbuf) - 1, prompts);
        std::string prompt_text(pbuf, pn);
        CHECK(prompt_text.find("Apple ID:") != std::string::npos);
        CHECK(prompt_text.find("Password:") != std::string::npos);
        CHECK(prompt_text.find("Enter 6-digit 2FA code:") != std::string::npos);
        CHECK(prompt_text.find("p@ss:with:colons") == std::string::npos);

        std::fclose(in);
        std::fclose(prompts);
    }

    // 2. Empty / missing password / NUL byte error paths.
    const std::vector<std::string> bad_streams = {
        "",
        "   \nsecret-pw\n",
        "alice@example.com\n",
        "alice@example.com\n\n",
    };
    for (const auto& payload : bad_streams) {
        FILE* f = std::tmpfile();
        FILE* p = std::tmpfile();
        CHECK(f != nullptr && p != nullptr);
        if (f && p) {
            if (!payload.empty()) {
                std::fwrite(payload.data(), 1, payload.size(), f);
            }
            std::rewind(f);
            cli::AuthCredentials creds;
            std::string err;
            CHECK(!cli::read_auth_credentials_interactive(f, p, creds, err));
            CHECK(!err.empty());
            CHECK(err.find("secret-pw") == std::string::npos);
            CHECK(creds.username.empty());
            CHECK(creds.password.empty());
            std::fclose(f);
            std::fclose(p);
        }
    }

    // 3. Pipe-backed 2FA timeout + delayed delivery + EOF cancel.
    int fds[2] = {-1, -1};
#if defined(_WIN32)
    CHECK(_pipe(fds, 256, _O_BINARY) == 0);
#else
    CHECK(::pipe(fds) == 0);
#endif
    if (fds[0] >= 0 && fds[1] >= 0) {
#if defined(_WIN32)
        FILE* pipe_in = _fdopen(fds[0], "rb");
#else
        FILE* pipe_in = ::fdopen(fds[0], "rb");
#endif
        FILE* pipe_prompts = std::tmpfile();
        CHECK(pipe_in != nullptr && pipe_prompts != nullptr);
        if (pipe_in && pipe_prompts) {
            // Delayed write succeeds before timeout.
            std::atomic<bool> pipe_write_ok{false};
            std::thread delayed([wfd = fds[1], &pipe_write_ok]() {
                std::this_thread::sleep_for(std::chrono::milliseconds(120));
                const char msg[] = "019 283\n";
                const size_t len = sizeof(msg) - 1;
#if defined(_WIN32)
                const int written = _write(wfd, msg, static_cast<unsigned int>(len));
                pipe_write_ok.store(written == static_cast<int>(len));
#else
                const ssize_t written = ::write(wfd, msg, len);
                pipe_write_ok.store(written == static_cast<ssize_t>(len));
#endif
            });
            std::string code;
            const auto got = cli::wait_for_two_factor_code_interactive(
                "1", code, /*timeout_seconds=*/3, pipe_in, pipe_prompts);
            delayed.join();
            CHECK(pipe_write_ok.load());
            CHECK(got == cli::TwoFactorReadStatus::kOk);
            CHECK(code == "019283");

            // No write -> times out cleanly.
            const auto t0 = std::chrono::steady_clock::now();
            std::string timed_code;
            const auto timed = cli::wait_for_two_factor_code_interactive(
                "2", timed_code, /*timeout_seconds=*/1, pipe_in, pipe_prompts);
            const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0).count();
            CHECK(timed == cli::TwoFactorReadStatus::kTimedOut);
            CHECK(timed_code.empty());
            CHECK(elapsed_ms >= 900);

            // Closing write end -> cancelled immediately.
#if defined(_WIN32)
            _close(fds[1]);
#else
            ::close(fds[1]);
#endif
            fds[1] = -1;
            std::string eof_code;
            const auto cancelled = cli::wait_for_two_factor_code_interactive(
                "3", eof_code, /*timeout_seconds=*/5, pipe_in, pipe_prompts);
            CHECK(cancelled == cli::TwoFactorReadStatus::kCancelled);
            CHECK(eof_code.empty());

            std::fclose(pipe_in);
            std::fclose(pipe_prompts);
        } else {
#if defined(_WIN32)
            _close(fds[0]);
            _close(fds[1]);
#else
            ::close(fds[0]);
            ::close(fds[1]);
#endif
        }
    }

    // 4. Success summary formatting (preserves invocation path, explicit --runtime-dir,
    //    and quotes paths containing spaces).
    FILE* summary = std::tmpfile();
    CHECK(summary != nullptr);
    if (summary) {
        cli::print_interactive_login_success(
            "alice@example.com", "jp", "/tmp/my session",
            "./native-lite-server", "/opt/my runtime", summary);
        std::rewind(summary);
        char sbuf[512]{};
        size_t sn = std::fread(sbuf, 1, sizeof(sbuf) - 1, summary);
        std::string out(sbuf, sn);
        CHECK(out.find("Login succeeded!") != std::string::npos);
        CHECK(out.find("alice@example.com") != std::string::npos);
        CHECK(out.find("jp") != std::string::npos);
        CHECK(out.find("./native-lite-server --runtime-dir \"/opt/my runtime\" --base-dir \"/tmp/my session\"") !=
              std::string::npos);
        std::fclose(summary);
    }
}

void test_executable_dir_nonempty() {
    const std::string dir = cli::executable_dir();
    CHECK(!dir.empty());
}

} // namespace

int main() {
    test_cli_defaults_and_help();
    test_cli_valid_options();
    test_cli_invalid_options();
    test_credentials_json_parsing();
    test_event_formatting_and_escaping();
    test_two_factor_file_polling_and_timeout();
    test_interactive_login_and_two_factor();
    test_executable_dir_nonempty();

    if (g_failures != 0) {
        std::fprintf(stderr, "cli_v2_tests: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("cli_v2_tests: all passed\n");
    return 0;
}
