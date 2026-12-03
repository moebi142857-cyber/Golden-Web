#pragma once
// ═══════════════════════════════════════════════════
// http.h v2 — hardened version
//   fixes:
//   [C1] partial-body bug → read the full Content-Length
//   [C2] no unbounded header reads (max size limit)
//   [C3] socket send/receive timeouts (slowloris defense)
//   [C4] cap on concurrent connections (prevents thread explosion)
//   [C5] handle partial sends
//   [C6] graceful shutdown (self-pipe releases accept)
//   [C7] header names are case-insensitive
// ═══════════════════════════════════════════════════
#include <string>
#include <cstdlib>

// ── allowed CORS origin ──
//   The default is a wildcard. Handy for development since the browser UI is served from the same origin,
//   but it must be narrowed before taking real users. Set it with GW_CORS_ORIGIN.
inline const std::string& corsOrigin(){
    static std::string v = [](){
        const char* e = std::getenv("GW_CORS_ORIGIN");
        return std::string(e && *e ? e : "*");
    }();
    return v;
}
inline bool corsIsWildcard(){ return corsOrigin()=="*"; }
#include <map>
#include <functional>
#include <vector>
#include <thread>
#include <mutex>
#include <atomic>
#include <condition_variable>
#include <iostream>
#include <sstream>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <cerrno>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <signal.h>
#include <poll.h>

// case-insensitive comparator
struct CaseInsensitiveLess {
    bool operator()(const std::string& a, const std::string& b) const {
        return std::lexicographical_compare(a.begin(),a.end(),b.begin(),b.end(),
            [](char x,char y){ return std::tolower((unsigned char)x)<std::tolower((unsigned char)y); });
    }
};

struct HttpRequest {
    std::string method, path, body;
    std::map<std::string,std::string,CaseInsensitiveLess> headers;   // [C7]
    std::map<std::string,std::string> params;
    std::vector<std::string> segments;
    std::string peer;

    // ?limit= — default if not a number, clamped to 1..max (v153). Before, std::stoi was called directly, so ?limit=abc gave a 500,
    //   and public paths (/api/anchor/list) had no upper bound.
    int limit(int def, int max=1000) const {
        auto it=params.find("limit");
        if(it==params.end()) return def;
        char* end=nullptr; long v=strtol(it->second.c_str(),&end,10);
        if(it->second.empty() || !end || *end) return def;
        return v<1 ? 1 : v>max ? max : (int)v;
    }

    std::string header(const std::string& k, const std::string& def="") const {
        auto it=headers.find(k); return it==headers.end()?def:it->second;
    }

    void parse_path(){
        auto q=path.find('?');
        std::string p=path;
        if(q!=std::string::npos){
            std::string qs=path.substr(q+1); p=path.substr(0,q);
            std::istringstream ss(qs); std::string kv;
            while(std::getline(ss,kv,'&')){
                auto e=kv.find('=');
                if(e!=std::string::npos) params[kv.substr(0,e)]=kv.substr(e+1);
            }
        }
        std::istringstream ss(p); std::string s;
        while(std::getline(ss,s,'/')) if(!s.empty()) segments.push_back(s);
    }
};

struct HttpResponse {
    int status=200;
    std::string content_type="application/json";
    std::string body;
    std::map<std::string,std::string> extra;

    std::string to_string() const {
        const char* t;
        switch(status){
            case 200:t="OK";break;              case 201:t="Created";break;
            case 400:t="Bad Request";break;     case 401:t="Unauthorized";break;
            case 403:t="Forbidden";break;       case 404:t="Not Found";break;
            case 408:t="Request Timeout";break; case 409:t="Conflict";break;
            case 413:t="Payload Too Large";break;
            case 429:t="Too Many Requests";break;
            case 500:t="Internal Server Error";break;
            case 503:t="Service Unavailable";break;
            default:t="OK";break;
        }
        std::ostringstream r;
        r<<"HTTP/1.1 "<<status<<" "<<t<<"\r\n"
         <<"Content-Type: "<<content_type<<"\r\n"
         <<"Content-Length: "<<body.size()<<"\r\n"
         <<"X-Content-Type-Options: nosniff\r\n"
         // ── XSS defense ──
         //   The web UI handles the admin token. One XSS and that token leaks.
         //   CSP blocks non-inline scripts and outbound requests.
         //   The UI is a single HTML file with no external resources, so it can be this narrow.
         <<"Content-Security-Policy: default-src 'none'; "
           "script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
           "connect-src 'self'; img-src 'self' data:; form-action 'none'; "
           "frame-ancestors 'none'; base-uri 'none'\r\n"
         <<"X-Frame-Options: DENY\r\n"
         <<"Referrer-Policy: no-referrer\r\n"
         <<"Cache-Control: no-store\r\n"
         <<"Access-Control-Allow-Origin: "<<corsOrigin()<<"\r\n"
         <<"Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
         <<"Access-Control-Allow-Headers: Content-Type, Authorization, Idempotency-Key\r\n";
        for(auto&[k,v]:extra) r<<k<<": "<<v<<"\r\n";
        r<<"Connection: close\r\n\r\n"<<body;
        return r.str();
    }
    static HttpResponse json(const std::string& b,int c=200){ return {c,"application/json",b,{}}; }
    static HttpResponse error(const std::string& m,int c=400){
        std::string esc; for(char ch:m){ if(ch=='"')esc+="\\\""; else if(ch=='\\')esc+="\\\\"; else esc+=ch; }
        return {c,"application/json","{\"error\":\""+esc+"\"}",{}};
    }
};

using RouteHandler = std::function<HttpResponse(const HttpRequest&)>;

class HttpServer {
public:
    struct Limits {
        size_t max_header_bytes = 16*1024;      // [C2]
        size_t max_body_bytes   = 1*1024*1024;  // [C2]
        int    recv_timeout_ms  = 5000;         // [C3]
        int    send_timeout_ms  = 5000;
        int    max_connections  = 256;          // [C4]
        int    backlog          = 512;
    } limits;

private:
    int port_;
    int listen_fd_ = -1;
    int wake_fd_[2] = {-1,-1};                  // [C6] self-pipe
    std::atomic<bool> running_{false};
    std::atomic<int>  active_{0};               // [C4]
    std::map<std::string,RouteHandler> routes_;
    RouteHandler default_;
    std::mutex log_mu_;
    bool quiet_ = false;

    std::atomic<uint64_t> n_req_{0}, n_timeout_{0}, n_rejected_{0}, n_toolarge_{0};

public:
    explicit HttpServer(int p=8080):port_(p){}
    ~HttpServer(){ stop(); }

    void quiet(bool q){ quiet_=q; }

    // transport mode — if we declared we're behind a proxy, check every request.
    // Catches direct connections to the backend port that bypass the proxy.
    void setTransportMode(int m){ transport_mode_=m; }
    // before start(). Empty = all interfaces (test default). Production servers pass transport::evaluate()'s bind_addr.
    void setBindAddress(const std::string& a){ bind_addr_=a; }
    // the address actually bound (getsockname) — for tests and status display
    std::string boundAddress() const {
        if(listen_fd_<0) return "";
        sockaddr_in a{}; socklen_t l=sizeof(a);
        if(getsockname(listen_fd_,(sockaddr*)&a,&l)!=0) return "";
        char buf[INET_ADDRSTRLEN]={0}; inet_ntop(AF_INET,&a.sin_addr,buf,sizeof(buf)); return buf;
    }
    int  transportMode() const { return transport_mode_; }
private:
    int transport_mode_=0;   // 0=loopback 1=behind_proxy 2=override 3=signed_only (handle() enforces it on every request)
    std::string bind_addr_;  // empty = 0.0.0.0
    std::atomic<uint64_t> n_insecure_{0};   // key requests refused because they bypassed the proxy
public:
    void route(const std::string& m,const std::string& p,RouteHandler h){ routes_[m+" "+p]=h; }
    // registered handler (empty if none) — for wrapping and re-registering an earlier path (v174: account opening in web mode)
    RouteHandler handlerOf(const std::string& m,const std::string& p) const {
        auto it=routes_.find(m+" "+p); return it==routes_.end() ? RouteHandler() : it->second;
    }
    void set_default(RouteHandler h){ default_=h; }

    uint64_t requests()  const { return n_req_.load(); }
    uint64_t timeouts()  const { return n_timeout_.load(); }
    uint64_t rejected()  const { return n_rejected_.load(); }
    uint64_t tooLarge()  const { return n_toolarge_.load(); }
    int      activeConn()const { return active_.load(); }

    bool start(){
        signal(SIGPIPE,SIG_IGN);
        if(pipe(wake_fd_)<0) return false;                       // [C6]
        fcntl(wake_fd_[0],F_SETFL,O_NONBLOCK);

        listen_fd_=socket(AF_INET,SOCK_STREAM,0);
        if(listen_fd_<0) return false;
        int opt=1;
        setsockopt(listen_fd_,SOL_SOCKET,SO_REUSEADDR,&opt,sizeof(opt));

        sockaddr_in a{}; a.sin_family=AF_INET;
        a.sin_addr.s_addr=INADDR_ANY; a.sin_port=htons(port_);
        // ★ bind address (v130). Before, it always bound to all interfaces (0.0.0.0) — transport.h read GW_BIND (default 127.0.0.1)
        //   and announced "loopback — not exposed externally" while actually being open to the outside. Now it opens only the address given to setBindAddress.
        if(!bind_addr_.empty()){
            std::string b = (bind_addr_=="localhost" || bind_addr_=="::1") ? "127.0.0.1" : bind_addr_;
            if(inet_pton(AF_INET, b.c_str(), &a.sin_addr)!=1){
                std::cerr<<"[HTTP] invalid bind address: "<<bind_addr_<<" (IPv4 address expected)\n"; return false;
            }
        }
        if(bind(listen_fd_,(sockaddr*)&a,sizeof(a))<0){ perror("bind"); return false; }
        if(listen(listen_fd_,limits.backlog)<0){ perror("listen"); return false; }

        running_=true;
        log("listening on :"+std::to_string(port_));

        while(running_){
            pollfd pfds[2];
            pfds[0].fd=listen_fd_; pfds[0].events=POLLIN; pfds[0].revents=0;
            pfds[1].fd=wake_fd_[0]; pfds[1].events=POLLIN; pfds[1].revents=0;
            int pr=poll(pfds,2,500);
            if(pr<0){ if(errno==EINTR) continue; break; }
            if(!running_) break;
            if(pfds[1].revents & POLLIN) break;                   // [C6] shutdown signal
            if(!(pfds[0].revents & POLLIN)) continue;

            sockaddr_in ca{}; socklen_t cl=sizeof(ca);
            int fd=accept(listen_fd_,(sockaddr*)&ca,&cl);
            if(fd<0) continue;

            // [C4] cap on concurrent connections
            if(active_.load() >= limits.max_connections){
                n_rejected_++;
                auto s=HttpResponse::error("server busy",503).to_string();
                sendAll(fd,s); close(fd);
                continue;
            }

            char ip[INET_ADDRSTRLEN]{};
            inet_ntop(AF_INET,&ca.sin_addr,ip,sizeof(ip));
            active_++;
            std::thread([this,fd,peer=std::string(ip)](){
                handle(fd,peer);
                active_--;
            }).detach();
        }

        if(listen_fd_>=0){ close(listen_fd_); listen_fd_=-1; }
        // wait briefly for in-flight requests to finish (graceful)
        for(int i=0;i<40 && active_.load()>0;i++)
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        log("stopped (in-flight="+std::to_string(active_.load())+")");
        return true;
    }

    void stop(){
        if(!running_.exchange(false)) return;
        if(wake_fd_[1]>=0){ ssize_t r=write(wake_fd_[1],"x",1); (void)r; }   // [C6]
    }

    void log(const std::string& m){
        if(quiet_) return;
        std::lock_guard<std::mutex> lk(log_mu_);
        std::cerr<<"[HTTP] "<<m<<"\n";
    }

private:
    static void setTimeout(int fd,int ms,int which){
        timeval tv; tv.tv_sec=ms/1000; tv.tv_usec=(ms%1000)*1000;
        setsockopt(fd,SOL_SOCKET,which,&tv,sizeof(tv));
    }

    // [C5] handle partial sends
    static bool sendAll(int fd,const std::string& s){
        size_t off=0;
        while(off<s.size()){
            ssize_t n=send(fd,s.data()+off,s.size()-off,0);
            if(n<=0){ if(errno==EINTR) continue; return false; }
            off+=(size_t)n;
        }
        return true;
    }

    void handle(int fd,const std::string& peer){
        setTimeout(fd,limits.recv_timeout_ms,SO_RCVTIMEO);      // [C3]
        setTimeout(fd,limits.send_timeout_ms,SO_SNDTIMEO);
        int one=1; setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof(one));

        std::string buf;
        char tmp[8192];
        size_t header_end=std::string::npos;

        // ── 1) read the full header ──
        while(true){
            ssize_t n=recv(fd,tmp,sizeof(tmp),0);
            if(n<0){
                if(errno==EAGAIN||errno==EWOULDBLOCK){
                    n_timeout_++;
                    sendAll(fd,HttpResponse::error("request timeout",408).to_string());
                }
                close(fd); return;
            }
            if(n==0) break;
            buf.append(tmp,(size_t)n);
            header_end=buf.find("\r\n\r\n");
            if(header_end!=std::string::npos) break;
            if(buf.size()>limits.max_header_bytes){              // [C2]
                n_toolarge_++;
                sendAll(fd,HttpResponse::error("header too large",413).to_string());
                close(fd); return;
            }
        }
        if(header_end==std::string::npos){ close(fd); return; }

        // ── 2) parse request line + headers ──
        HttpRequest req; req.peer=peer;
        {
            std::istringstream hs(buf.substr(0,header_end));
            std::string line;
            if(std::getline(hs,line)){
                if(!line.empty()&&line.back()=='\r') line.pop_back();
                std::istringstream ls(line);
                ls>>req.method>>req.path;
            }
            while(std::getline(hs,line)){
                if(!line.empty()&&line.back()=='\r') line.pop_back();
                if(line.empty()) continue;
                auto c=line.find(':');
                if(c==std::string::npos) continue;
                std::string k=line.substr(0,c), v=line.substr(c+1);
                size_t b=v.find_first_not_of(" \t");
                v = (b==std::string::npos)?"":v.substr(b);
                req.headers[k]=v;
            }
        }

        // ── 3) [C1] read the body fully, up to Content-Length ──
        size_t content_len=0;
        {
            auto cl=req.header("Content-Length");
            if(!cl.empty()){
                // ★ digits only, at most 19 of them. Before, invalid values (overflow, negative, letters) were treated as 0 and the body sent was silently dropped
                bool okcl = cl.size()<=19 && cl.find_first_not_of("0123456789")==std::string::npos;
                if(!okcl){ sendAll(fd,HttpResponse::error("invalid Content-Length",400).to_string()); close(fd); return; }
                content_len=(size_t)std::stoull(cl);
            }
        }
        if(content_len>limits.max_body_bytes){                    // [C2]
            n_toolarge_++;
            sendAll(fd,HttpResponse::error("body too large",413).to_string());
            close(fd); return;
        }

        req.body = buf.substr(header_end+4);
        while(req.body.size()<content_len){                       // ← the key fix
            ssize_t n=recv(fd,tmp,std::min(sizeof(tmp),content_len-req.body.size()),0);
            if(n<0){
                if(errno==EAGAIN||errno==EWOULDBLOCK){
                    n_timeout_++;
                    sendAll(fd,HttpResponse::error("body read timeout",408).to_string());
                }
                close(fd); return;
            }
            if(n==0) break;                                       // early close
            req.body.append(tmp,(size_t)n);
        }
        if(req.body.size()>content_len) req.body.resize(content_len);
        if(req.body.size()<content_len){                          // never process an incomplete body
            sendAll(fd,HttpResponse::error("incomplete body",400).to_string());
            close(fd); return;
        }

        req.parse_path();
        n_req_++;

        // ── transport security (per request) ──
        //   ★ setTransportMode only stored the value and nobody read it — even with GW_BEHIND_TLS_PROXY=1, requests that bypassed the proxy
        //     and connected to the backend port in plaintext were processed. Now, in behind-proxy mode, requests carrying API keys must have X-Forwarded-Proto: https.
        //     Requests without keys (public queries, signed messages between web nodes) are not blocked — nodes talk directly to the backend port.
        // v171: signed-only public mode (3) — requests carrying API keys are refused regardless of headers (X-Forwarded-Proto). So keys never travel over the plaintext port.
        if(transport_mode_==3 && (!req.header("Authorization").empty() || !req.header("X-User-Authorization").empty())){
            n_insecure_++;
            sendAll(fd,HttpResponse::error("SIGNED_ONLY: this node does not accept API keys on this port - sign the request (gwwallet) or use the hub's TLS endpoint",403).to_string());
            close(fd); return;
        }
        if(transport_mode_==1){
            bool carriesKey = !req.header("Authorization").empty() || !req.header("X-User-Authorization").empty();
            std::string proto=req.header("X-Forwarded-Proto");
            for(auto& ch : proto) ch=(char)std::tolower((unsigned char)ch);
            if(carriesKey && proto!="https"){
                n_insecure_++;
                sendAll(fd,HttpResponse::error("HTTPS_REQUIRED: API keys must arrive through the TLS proxy",403).to_string());
                close(fd); return;
            }
        }

        if(req.method=="OPTIONS"){
            sendAll(fd,HttpResponse::json("",200).to_string());
            close(fd); return;
        }

        // ── 4) routing (exact match first, then longest prefix) ──
        HttpResponse resp;
        bool found=false;
        auto it=routes_.find(req.method+" "+req.path);
        if(it!=routes_.end()){ resp=safeCall(it->second,req); found=true; }
        if(!found){
            const RouteHandler* best=nullptr; size_t bestLen=0;
            for(auto&[pat,h]:routes_){
                auto sp=pat.find(' ');
                if(pat.compare(0,sp,req.method)!=0) continue;
                std::string pp=pat.substr(sp+1);
                if(req.path.compare(0,pp.size(),pp)==0 && pp.size()>bestLen){
                    best=&h; bestLen=pp.size();
                }
            }
            if(best){ resp=safeCall(*best,req); found=true; }
        }
        if(!found) resp = default_ ? safeCall(default_,req)
                                   : HttpResponse::error("Not Found",404);

        sendAll(fd,resp.to_string());
        close(fd);
        log(peer+" "+req.method+" "+req.path+" → "+std::to_string(resp.status));
    }

    // isolate handler exceptions so they can't kill the server
    HttpResponse safeCall(const RouteHandler& h,const HttpRequest& r){
        try{ return h(r); }
        catch(const std::exception& e){
            log(std::string("handler exception: ")+e.what());
            return HttpResponse::error("internal error",500);
        }
        catch(...){
            log("handler unknown exception");
            return HttpResponse::error("internal error",500);
        }
    }
};
