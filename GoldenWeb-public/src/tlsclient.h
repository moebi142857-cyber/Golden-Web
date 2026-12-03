#pragma once
// ═══════════════════════════════════════════════════
// tlsclient.h — TLS client (OpenSSL loaded with dlopen at run time)
//
//   ★ gwnode used to have no TLS at all (httpclient.h had no TLS code). With the hub behind a TLS proxy,
//     an edge had to (a) bypass the proxy and connect to the backend port in plaintext (exposing edge and user keys; 403 since v129) or
//     (b) set up a separate tunnel (stunnel, WireGuard).
//   Now giving the address as https://name connects over TLS:
//     · certificate chain verification — system CAs, or GW_TLS_CA_FILE (private CA)
//     · host name verification (SSL_set1_host) + SNI
//     · if verification fails it does not connect (there is no option to turn this off)
//   Same approach as libsodium — no build dependency; finds libssl.so.3 / libssl.so at run time. Without it only https connections fail.
// ═══════════════════════════════════════════════════
#include <string>
#include <map>
#include <mutex>
#include <cstdint>
#include <cstdlib>
#include <algorithm>
#include <type_traits>
#include <dlfcn.h>

namespace tlsc {

struct Api {
    bool ok=false; std::string why;
    int   (*OPENSSL_init_ssl)(uint64_t, const void*)=nullptr;
    const void* (*TLS_client_method)()=nullptr;
    void* (*SSL_CTX_new)(const void*)=nullptr;
    void  (*SSL_CTX_free)(void*)=nullptr;
    int   (*SSL_CTX_set_default_verify_paths)(void*)=nullptr;
    int   (*SSL_CTX_load_verify_locations)(void*, const char*, const char*)=nullptr;
    void  (*SSL_CTX_set_verify)(void*, int, void*)=nullptr;
    long  (*SSL_CTX_ctrl)(void*, int, long, void*)=nullptr;
    void* (*SSL_new)(void*)=nullptr;
    void  (*SSL_free)(void*)=nullptr;
    int   (*SSL_set_fd)(void*, int)=nullptr;
    long  (*SSL_ctrl)(void*, int, long, void*)=nullptr;
    int   (*SSL_set1_host)(void*, const char*)=nullptr;
    int   (*SSL_connect)(void*)=nullptr;
    int   (*SSL_read)(void*, void*, int)=nullptr;
    int   (*SSL_write)(void*, const void*, int)=nullptr;
    int   (*SSL_shutdown)(void*)=nullptr;
    long  (*SSL_get_verify_result)(const void*)=nullptr;
};

inline Api& api(){
    static Api a;
    static std::once_flag once;
    std::call_once(once, []{
        void* h=nullptr;
        for(const char* n : {"libssl.so.3","libssl.so"}){ h=::dlopen(n, RTLD_NOW|RTLD_GLOBAL); if(h) break; }
        if(!h){ a.why="libssl not found (install OpenSSL 3: libssl3)"; return; }
        bool all=true;
        auto L=[&](auto& fp, const char* name){ fp=reinterpret_cast<std::remove_reference_t<decltype(fp)>>(::dlsym(h,name)); if(!fp){ all=false; a.why=std::string("libssl missing symbol ")+name; } };
        L(a.OPENSSL_init_ssl,"OPENSSL_init_ssl");   L(a.TLS_client_method,"TLS_client_method");
        L(a.SSL_CTX_new,"SSL_CTX_new");             L(a.SSL_CTX_free,"SSL_CTX_free");
        L(a.SSL_CTX_set_default_verify_paths,"SSL_CTX_set_default_verify_paths");
        L(a.SSL_CTX_load_verify_locations,"SSL_CTX_load_verify_locations");
        L(a.SSL_CTX_set_verify,"SSL_CTX_set_verify"); L(a.SSL_CTX_ctrl,"SSL_CTX_ctrl");
        L(a.SSL_new,"SSL_new");                     L(a.SSL_free,"SSL_free");
        L(a.SSL_set_fd,"SSL_set_fd");               L(a.SSL_ctrl,"SSL_ctrl");
        L(a.SSL_set1_host,"SSL_set1_host");         L(a.SSL_connect,"SSL_connect");
        L(a.SSL_read,"SSL_read");                   L(a.SSL_write,"SSL_write");
        L(a.SSL_shutdown,"SSL_shutdown");           L(a.SSL_get_verify_result,"SSL_get_verify_result");
        if(!all) return;
        a.OPENSSL_init_ssl(0, nullptr);
        a.ok=true;
    });
    return a;
}
inline bool available(){ return api().ok; }
inline std::string unavailableReason(){ return api().why; }

// One SSL_CTX per CA file (the CA store is read when it is created — creating one per request is slow). An SSL_CTX is safe for several threads to create SSLs from.
inline void* contextFor(const std::string& ca_file, std::string& err){
    static std::mutex mu; static std::map<std::string,void*> ctxs;
    auto& A=api(); if(!A.ok){ err="TLS_UNAVAILABLE: "+A.why; return nullptr; }
    std::lock_guard<std::mutex> lk(mu);
    auto it=ctxs.find(ca_file); if(it!=ctxs.end()) return it->second;
    void* ctx=A.SSL_CTX_new(A.TLS_client_method());
    if(!ctx){ err="TLS_CTX_FAIL"; return nullptr; }
    // at least TLS 1.2 (SSL_CTRL_SET_MIN_PROTO_VERSION=123, TLS1_2_VERSION=0x0303)
    A.SSL_CTX_ctrl(ctx, 123, 0x0303, nullptr);
    int loaded = ca_file.empty() ? A.SSL_CTX_set_default_verify_paths(ctx)
                                 : A.SSL_CTX_load_verify_locations(ctx, ca_file.c_str(), nullptr);
    if(loaded!=1){ A.SSL_CTX_free(ctx); err="TLS_CA_LOAD_FAIL: "+(ca_file.empty()?std::string("system store"):ca_file); return nullptr; }
    A.SSL_CTX_set_verify(ctx, 1 /*SSL_VERIFY_PEER*/, nullptr);
    ctxs[ca_file]=ctx;
    return ctx;
}

// One connection. The caller opens and closes the fd.
struct Conn {
    void* ssl=nullptr;
    // only calls SSL_free (no I/O). ★ SSL_shutdown writes close_notify to the socket, and if the caller has already closed the fd
    //   that number may have been handed to another thread's new connection — we would write to someone else's socket. Requests use Connection: close, so skipping it is fine.
    ~Conn(){ if(ssl) api().SSL_free(ssl); }
    // empty string on success
    std::string handshake(int fd, const std::string& host, const std::string& ca_file){
        std::string err; void* ctx=contextFor(ca_file, err); if(!ctx) return err;
        auto& A=api();
        ssl=A.SSL_new(ctx); if(!ssl) return "TLS_NEW_FAIL";
        A.SSL_set_fd(ssl, fd);
        A.SSL_ctrl(ssl, 55 /*SSL_CTRL_SET_TLSEXT_HOSTNAME*/, 0 /*TLSEXT_NAMETYPE_host_name*/, (void*)host.c_str());   // SNI
        if(A.SSL_set1_host(ssl, host.c_str())!=1) return "TLS_HOSTNAME_SETUP_FAIL";
        if(A.SSL_connect(ssl)!=1){
            long v=A.SSL_get_verify_result(ssl);
            return v!=0 ? "TLS_VERIFY_FAIL (code "+std::to_string(v)+") — certificate not trusted or name mismatch for "+host
                        : "TLS_HANDSHAKE_FAIL";
        }
        if(A.SSL_get_verify_result(ssl)!=0) return "TLS_VERIFY_FAIL";
        return "";
    }
    bool sendAll(const std::string& s){
        size_t off=0;
        while(off<s.size()){
            int n=api().SSL_write(ssl, s.data()+off, (int)std::min<size_t>(s.size()-off, 1<<30));
            if(n<=0) return false;
            off+=(size_t)n;
        }
        return true;
    }
    long recv(char* buf, size_t n){ return api().SSL_read(ssl, buf, (int)n); }   // ≤0 = end or error (including timeout)
};

} // namespace tlsc
