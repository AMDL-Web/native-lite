#pragma once

#include "httplib.h"

namespace native_lite {

inline void enable_cors(httplib::Server& server) {
    server.set_default_headers({
        {"Access-Control-Allow-Origin", "*"},
        {"Access-Control-Allow-Methods", "GET, POST, OPTIONS"},
        {"Access-Control-Allow-Headers", "*"},
        {"Access-Control-Allow-Private-Network", "true"},
        {"Access-Control-Max-Age", "86400"},
    });
    server.Options(".*", [](const httplib::Request&, httplib::Response& res) {
        res.status = 204;
    });
}

} // namespace native_lite
