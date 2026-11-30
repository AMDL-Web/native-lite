#include "native_server.h"
#include "native_apple_api.h"
#include "httplib.h"
#include "arm-reference/cJSON.h"
#include <mutex>
#include <fstream>
#include <sstream>
#include <vector>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <sys/stat.h>
#include <time.h>

extern "C" void* __loader_dlsym(void*, const char*, const void*);

namespace {
std::mutex playbackMutex;

std::string jsonString(cJSON* root) {
    char* text = cJSON_PrintUnformatted(root);
    std::string out = text ? text : "{}";
    if (text) free(text);
    cJSON_Delete(root);
    return out;
}
std::string jsonError(int code, const char* message) {
    cJSON* root = cJSON_CreateObject();
    cJSON_AddNumberToObject(root, "code", code);
    cJSON_AddStringToObject(root, "message", message);
    return jsonString(root);
}
std::string jsonSuccess(cJSON* data) {
    cJSON* root = cJSON_CreateObject();
    cJSON_AddNumberToObject(root, "code", 0);
    cJSON_AddItemToObject(root, "data", data);
    return jsonString(root);
}
std::string readFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream ss; ss << in.rdbuf();
    std::string value = ss.str();
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r' || value.back() == ' ' || value.back() == '\t')) value.pop_back();
    return value;
}
time_t fileTime(const std::string& path) {
    struct stat st{};
    return stat(path.c_str(), &st) == 0 ? st.st_mtime : 0;
}
std::string b64encode(const unsigned char* data, size_t len) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < len; i += 3) {
        unsigned n = data[i] << 16;
        if (i + 1 < len) n |= data[i + 1] << 8;
        if (i + 2 < len) n |= data[i + 2];
        out += tbl[(n >> 18) & 63]; out += tbl[(n >> 12) & 63];
        out += (i + 1 < len) ? tbl[(n >> 6) & 63] : '=';
        out += (i + 2 < len) ? tbl[n & 63] : '=';
    }
    return out;
}
int b64value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
bool b64decode(const std::string& in, std::vector<unsigned char>& out) {
    out.clear(); int val = 0, bits = -8;
    for (char c : in) {
        if (c == '=' || c == '\n' || c == '\r') continue;
        int v = b64value(c); if (v < 0) return false;
        val = (val << 6) | v; bits += 6;
        if (bits >= 0) { out.push_back((unsigned char)((val >> bits) & 0xff)); bits -= 8; }
    }
    return true;
}
const char* cstr(cJSON* root, const char* name) {
    return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(root, name));
}
}

int native_server_run(void* library, uintptr_t base, NativeShared, const std::string& sessionDir, int port) {
    auto play = reinterpret_cast<char*(*)(void*, unsigned long)>(base + 0xf4c0);
    auto download = reinterpret_cast<char*(*)(void*, void*, unsigned long)>(base + 0xf310);
    auto openKey = reinterpret_cast<void*(*)(const char*, const char*)>(base + 61628);
    auto nfc = reinterpret_cast<void(*)(void*, uint32_t, void*, void*, size_t)>(__loader_dlsym(library, "NfcRKVnxuKZy04KWbdFu71Ou", nullptr));
    if (!nfc) {
        std::fprintf(stderr, "native server: decrypt symbol missing\n");
        return 1;
    }

    httplib::Server server;
    server.set_read_timeout(10, 0);
    server.set_write_timeout(30, 0);
    server.set_keep_alive_max_count(256);
    server.set_keep_alive_timeout(30);
    server.set_payload_max_length(1 << 20);
    server.set_tcp_nodelay(true);

    server.Get("/status", [sessionDir](const httplib::Request&, httplib::Response& res) {
        cJSON* data = cJSON_CreateObject();
        cJSON* regions = cJSON_CreateArray();
        std::string storefront = readFile(sessionDir + "/STOREFRONT_ID");
        if (!storefront.empty()) cJSON_AddItemToArray(regions, cJSON_CreateString(storefront.c_str()));
        cJSON_AddItemToObject(data, "regions", regions);
        cJSON_AddStringToObject(data, "name", "");
        res.set_content(jsonSuccess(data), "application/json");
    });

    server.Get("/token", [sessionDir](const httplib::Request&, httplib::Response& res) {
        std::string region = readFile(sessionDir + "/STOREFRONT_ID");
        std::string music = readFile(sessionDir + "/MUSIC_TOKEN");
        if (music.empty()) {
            res.status = 503;
            res.set_content(jsonError(503, "music token not available"), "application/json");
            return;
        }
        time_t refreshed = fileTime(sessionDir + "/MUSIC_TOKEN");
        cJSON* data = cJSON_CreateObject();
        cJSON_AddStringToObject(data, "region", region.c_str());
        cJSON_AddStringToObject(data, "music_token", music.c_str());
        cJSON_AddNumberToObject(data, "refreshed_at", double(refreshed));
        cJSON_AddNumberToObject(data, "next_refresh_at", 0);
        res.set_content(jsonSuccess(data), "application/json");
    });

    server.Get("/m3u8", [base, play, download](const httplib::Request& req, httplib::Response& res) {
        std::string adamId = req.get_param_value("adamId");
        if (adamId.empty()) { res.set_content(jsonError(400, "missing adamId"), "application/json"); return; }
        unsigned long adam = strtoul(adamId.c_str(), nullptr, 10);
        if (!adam) { res.set_content(jsonError(400, "invalid adamId"), "application/json"); return; }
        std::lock_guard<std::mutex> lock(playbackMutex);
        char* m3u8 = play(reinterpret_cast<void*>(base + 0x22d40), adam);
        if (!m3u8) {
            void* object = *reinterpret_cast<void**>(base + 0x22d30);
            void* control = *reinterpret_cast<void**>(base + 0x22d38);
            if (object) m3u8 = download(object, control, adam);
        }
        if (!m3u8) { res.set_content(jsonError(404, "failed to get m3u8"), "application/json"); return; }
        cJSON* data = cJSON_CreateObject();
        cJSON_AddStringToObject(data, "adamId", adamId.c_str());
        cJSON_AddStringToObject(data, "m3u8", m3u8);
        free(m3u8);
        res.set_content(jsonSuccess(data), "application/json");
    });


    auto webTokens=[sessionDir]() {
        struct T{std::string dev,music,region; bool valid()const{return !dev.empty()&&!music.empty();}} t;
        t.dev=readFile(sessionDir+"/DEVELOPER_TOKEN");
        t.music=readFile(sessionDir+"/MUSIC_TOKEN");
        t.region=readFile(sessionDir+"/STOREFRONT_ID");
        return t;
    };

    server.Get("/lyrics", [webTokens](const httplib::Request& req, httplib::Response& res) {
        std::string adamId=req.get_param_value("adamId"), language=req.get_param_value("language"), syllable=req.get_param_value("syllable"), script=req.get_param_value("script");
        if(adamId.empty()){res.set_content(jsonError(400,"missing adamId"),"application/json");return;}
        if(language.empty())language="en";
        bool useSyllable=true;for(char& c:syllable)c=char(tolower((unsigned char)c));if(syllable=="0"||syllable=="false"||syllable=="no"||syllable=="off")useSyllable=false;
        auto tokens=webTokens();if(!tokens.valid()){res.set_content(jsonError(500,"missing music/dev token"),"application/json");return;}
        std::string lyrics=AppleApi::getLyrics(adamId,tokens.region,language,useSyllable,script,tokens.dev,tokens.music);
        if(lyrics.empty()){res.set_content(jsonError(404,"lyrics not found"),"application/json");return;}
        cJSON* data=cJSON_CreateObject();cJSON_AddStringToObject(data,"adamId",adamId.c_str());cJSON_AddStringToObject(data,"syllable",useSyllable?"true":"false");cJSON_AddStringToObject(data,"lyrics",lyrics.c_str());res.set_content(jsonSuccess(data),"application/json");
    });

    server.Get("/webplayback", [webTokens](const httplib::Request& req, httplib::Response& res) {
        std::string adamId=req.get_param_value("adamId");if(adamId.empty()){res.set_content(jsonError(400,"missing adamId"),"application/json");return;}
        auto tokens=webTokens();if(!tokens.valid()){res.set_content(jsonError(500,"missing music/dev token"),"application/json");return;}
        std::string m3u8=AppleApi::getWebPlayback(adamId,tokens.dev,tokens.music);
        if(m3u8.empty()){res.set_content(jsonError(404,"webplayback not available"),"application/json");return;}
        cJSON* data=cJSON_CreateObject();cJSON_AddStringToObject(data,"adamId",adamId.c_str());cJSON_AddStringToObject(data,"m3u8",m3u8.c_str());res.set_content(jsonSuccess(data),"application/json");
    });

    server.Post("/license", [webTokens](const httplib::Request& req, httplib::Response& res) {
        cJSON* root=cJSON_ParseWithLength(req.body.data(),req.body.size());if(!root){res.set_content(jsonError(400,"invalid JSON body"),"application/json");return;}
        const char* adam=cstr(root,"adamId");const char* challenge=cstr(root,"challenge");const char* uri=cstr(root,"uri");const char* drm=cstr(root,"drm-type");
        if(!adam||!challenge||!uri){cJSON_Delete(root);res.set_content(jsonError(400,"missing adamId, challenge, or uri"),"application/json");return;}
        std::string drmType=drm?drm:"wv";if(drmType!="wv"&&drmType!="pr"){cJSON_Delete(root);res.set_content(jsonError(400,"drm-type must be wv or pr"),"application/json");return;}
        auto tokens=webTokens();if(!tokens.valid()){cJSON_Delete(root);res.set_content(jsonError(500,"missing music/dev token"),"application/json");return;}
        std::string license;int renew=0;
        bool ok=AppleApi::getLicense(adam,challenge,uri,tokens.dev,tokens.music,drmType,license,renew);
        if(!ok){cJSON_Delete(root);res.set_content(jsonError(500,"license acquisition failed"),"application/json");return;}
        cJSON* data=cJSON_CreateObject();cJSON_AddStringToObject(data,"adamId",adam);cJSON_AddStringToObject(data,"license",license.c_str());cJSON_AddNumberToObject(data,"renew",renew);res.set_content(jsonSuccess(data),"application/json");cJSON_Delete(root);
    });

    // Explicit native backend endpoint for consumers that cannot use x86 /key
    // templates. Input and output samples are base64. Decryption follows the
    // proven cbcs audio shape: the 16-byte-aligned prefix is transformed.
    server.Post("/decrypt-sample", [openKey, nfc](const httplib::Request& req, httplib::Response& res) {
        cJSON* root = cJSON_ParseWithLength(req.body.data(), req.body.size());
        if (!root) { res.set_content(jsonError(400, "invalid JSON body"), "application/json"); return; }
        const char* adam = cstr(root, "adamId");
        const char* uri = cstr(root, "uri");
        const char* sample64 = cstr(root, "sample");
        std::vector<unsigned char> sample;
        bool valid = adam && uri && sample64 && b64decode(sample64, sample) && !sample.empty();
        if (!valid) {
            cJSON_Delete(root);
            res.set_content(jsonError(400, "missing adamId, uri, or sample"), "application/json");
            return;
        }
        size_t aligned = sample.size() & ~size_t(15);
        if (!aligned) {
            cJSON_Delete(root);
            res.set_content(jsonError(400, "sample too short"), "application/json");
            return;
        }
        std::lock_guard<std::mutex> lock(playbackMutex);
        void* slot = openKey(adam, uri);
        void* kd = slot ? *reinterpret_cast<void**>(slot) : nullptr;
        if (!kd) {
            cJSON_Delete(root);
            res.set_content(jsonError(500, "key context creation failed"), "application/json");
            return;
        }
        nfc(kd, 5, sample.data(), sample.data(), aligned);
        cJSON* data = cJSON_CreateObject();
        cJSON_AddStringToObject(data, "adamId", adam);
        cJSON_AddStringToObject(data, "keyUri", uri);
        cJSON_AddNumberToObject(data, "decryptedBytes", double(aligned));
        cJSON_AddStringToObject(data, "sample", b64encode(sample.data(), sample.size()).c_str());
        res.set_content(jsonSuccess(data), "application/json");
        cJSON_Delete(root);
    });

    server.set_error_handler([](const httplib::Request&, httplib::Response& res) {
        if (res.status == 404) res.set_content(jsonError(404, "not found"), "application/json");
    });

    std::printf("{\"event\":\"nativeServerReady\",\"port\":%d}\n", port);
    std::fflush(stdout);
    return server.listen("127.0.0.1", port) ? 0 : 1;
}
