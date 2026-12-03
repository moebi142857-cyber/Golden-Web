#pragma once
// ═══════════════════════════════════════════════════
// transport.h — enforcing transport security
//
//   Problem: an example proxy config does no good if the code doesn't enforce it.
//   If the deployer forgets to apply it, the Authorization header flows in plaintext.
//   Writing it in a config file is not enough — the server has to refuse.
//
//   The default is "fail safe": it won't start unless security is declared explicitly.
//   Loopback binding is an exception, for development convenience.
// ═══════════════════════════════════════════════════
#include <string>
#include <cstdlib>
#include <sstream>
#include "json.h"

namespace transport {

enum class Mode {
    INSECURE_LOOPBACK,   // bound to 127.0.0.1 — for development, not exposed externally
    BEHIND_PROXY,        // behind a TLS-terminating proxy — recommended for production
    EXPLICIT_OVERRIDE,   // risk explicitly accepted — with a warning
    SIGNED_ONLY          // v171: open to the outside in plaintext, but requests carrying API keys are always refused — web nodes (only signed messages travel)
};

inline const char* modeStr(Mode m){
    switch(m){
        case Mode::INSECURE_LOOPBACK: return "INSECURE_LOOPBACK";
        case Mode::BEHIND_PROXY:      return "BEHIND_PROXY";
        case Mode::SIGNED_ONLY:       return "SIGNED_ONLY";
        default:                      return "EXPLICIT_OVERRIDE";
    }
}

struct Policy {
    Mode mode = Mode::INSECURE_LOOPBACK;
    std::string bind_addr = "127.0.0.1";
    bool require_forwarded_proto = true;   // check X-Forwarded-Proto when behind a proxy
    std::string reason;
};

struct Decision {
    bool  allowed = false;
    Mode  mode = Mode::INSECURE_LOOPBACK;
    std::string message;
    std::string bind_addr;
};

// is it a loopback address
inline bool isLoopback(const std::string& a){
    return a=="127.0.0.1" || a=="::1" || a=="localhost";
}

// ── startup decision ──
//   environment variables:
//     GW_BIND                 bind address (default 127.0.0.1)
//     GW_BEHIND_TLS_PROXY=1   declares that we are behind a TLS-terminating proxy
//     GW_PUBLIC_SIGNED_ONLY=1 (v171) open to the outside in plaintext, but always refuse requests carrying API keys (web nodes)
//     GW_ALLOW_INSECURE=I_ACCEPT_PLAINTEXT_API_KEYS   explicitly accept the risk
inline Decision evaluate(){
    Decision d;
    const char* bind  = std::getenv("GW_BIND");
    const char* proxy = std::getenv("GW_BEHIND_TLS_PROXY");
    const char* force = std::getenv("GW_ALLOW_INSECURE");

    d.bind_addr = bind ? bind : "127.0.0.1";

    // 1) opening only loopback means no external exposure — development environment
    if(isLoopback(d.bind_addr)){
        d.allowed = true;
        d.mode = Mode::INSECURE_LOOPBACK;
        d.message = "Loopback binding — not exposed externally. Production deployments need a proxy.";
        return d;
    }

    // 2) declared to be behind a proxy
    if(proxy && std::string(proxy)=="1"){
        d.allowed = true;
        d.mode = Mode::BEHIND_PROXY;
        d.message = "Behind a TLS-terminating proxy — make sure the proxy really terminates TLS.";
        return d;
    }

    // 2b) signed-only public (v171) — web nodes must talk directly to nodes on other machines. Node-to-node messages, wallet-signed transfers and public queries
    //     carry no API key (the signature is the authentication). Before, opening to the outside meant pretending to be behind a proxy (GW_BEHIND_TLS_PROXY — keys
    //     are accepted by looking only at the X-Forwarded-Proto header) or turning on "allow plaintext API keys". This mode blocks requests carrying keys with 403 regardless of headers.
    if(const char* so=std::getenv("GW_PUBLIC_SIGNED_ONLY"); so && std::string(so)=="1"){
        d.allowed = true;
        d.mode = Mode::SIGNED_ONLY;
        d.message = "Signed-only public — open in plaintext, but every request carrying an API key (Authorization, X-User-Authorization) is refused.";
        return d;
    }

    // 3) explicit risk acceptance — the phrase must be typed exactly
    if(force && std::string(force)=="I_ACCEPT_PLAINTEXT_API_KEYS"){
        d.allowed = true;
        d.mode = Mode::EXPLICIT_OVERRIDE;
        d.message = "Plaintext transport explicitly allowed. API keys are exposed as-is.";
        return d;
    }

    // 4) anything else — refuse to start
    d.allowed = false;
    std::ostringstream o;
    o << "Binding to an external address (" << d.bind_addr << ") but no transport security has been declared.\n"
      << "        Starting like this sends the Authorization header (API keys) in plaintext.\n\n"
      << "        Choose one:\n"
      << "          1) put a TLS proxy in front:  GW_BEHIND_TLS_PROXY=1\n"
      << "             (Caddy, nginx, etc. Caddy issues certificates automatically)\n"
      << "          2) open loopback only:        GW_BIND=127.0.0.1\n"
      << "          2b) web node (signed requests only, no keys): GW_PUBLIC_SIGNED_ONLY=1\n"
      << "          3) accept the risk:           GW_ALLOW_INSECURE=I_ACCEPT_PLAINTEXT_API_KEYS\n";
    d.message = o.str();
    return d;
}

// ── per-request check ──
//   Catches requests that arrive in plaintext even though we declared we're behind a proxy.
//   Connecting straight to the backend port, bypassing the proxy, is caught here.
inline bool requestIsSecure(Mode mode,
                            const std::map<std::string,std::string>& headers){
    if(mode!=Mode::BEHIND_PROXY) return true;   // other modes are not checked
    auto it=headers.find("X-Forwarded-Proto");
    if(it==headers.end()) return false;
    return it->second=="https";
}

inline Json statusJson(const Decision& d){
    Json j=Json::object();
    j["mode"]=modeStr(d.mode);
    j["bind"]=d.bind_addr;
    j["tls_terminated_upstream"]= d.mode==Mode::BEHIND_PROXY;
    j["plaintext_risk"]= d.mode==Mode::EXPLICIT_OVERRIDE;
    j["api_keys_refused"]= d.mode==Mode::SIGNED_ONLY;
    return j;
}

} // namespace transport
