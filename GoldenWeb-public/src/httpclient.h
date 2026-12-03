#pragma once
// ═══════════════════════════════════════════════════
// httpclient.h — HTTP/1.1 client (POSIX, no external dependencies)
//
//   minimal client so an edge node can actually connect to the hub.
//   [C1] connect/recv timeouts — never hangs on a dead hub
//   [C2] reads the full Content-Length (same trap as on the server side)
//   [C3] handles partial sends
//   [C4] decodes chunked responses
//   [C5] TLS — give the host as https://name to connect over TLS (tlsclient.h: verifies certificate and host name, no option to turn it off)
// ═══════════════════════════════════════════════════
#include <string>
#include <map>
#include <sstream>
#include <cstring>
#include <cerrno>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include "json.h"
#include "tlsclient.h"

struct HttpClientResponse {
    int  status = 0;
    bool transport_ok = false;      // did the connection itself work (separate from status)
    std::string body;
    std::string error;
    std::map<std::string,std::string> headers;

    bool ok() const { return transport_ok && status>=200 && status<300; }
    Json json() const { return Json::tryParse(body); }
};

class HttpClient {
    std::string host_;          // name only (https:// is stripped and goes to tls_)
    int         port_;
    bool        tls_ = false;
    std::string ca_file_;       // private CA (default: GW_TLS_CA_FILE, otherwise the system store)
    int         connect_ms_ = 3000;
    int         io_ms_      = 8000;
    std::string bearer_;

    static bool sendAll(int fd, const std::string& s){
        size_t off=0;
        while(off<s.size()){
            ssize_t n=::send(fd, s.data()+off, s.size()-off, 0);
            if(n<=0){ if(errno==EINTR) continue; return false; }
            off+=(size_t)n;
        }
        return true;
    }

    // connect with a timeout
    int dial(std::string& err){
        addrinfo hints{}, *res=nullptr;
        hints.ai_family=AF_UNSPEC; hints.ai_socktype=SOCK_STREAM;
        std::string p=std::to_string(port_);
        if(::getaddrinfo(host_.c_str(), p.c_str(), &hints, &res)!=0){
            err="DNS_FAIL"; return -1;
        }
        int fd=-1;
        for(auto* ai=res; ai; ai=ai->ai_next){
            fd=::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if(fd<0) continue;
            int fl=::fcntl(fd,F_GETFL,0);
            ::fcntl(fd,F_SETFL,fl|O_NONBLOCK);
            int r=::connect(fd, ai->ai_addr, ai->ai_addrlen);
            if(r==0){ ::fcntl(fd,F_SETFL,fl); break; }
            if(errno==EINPROGRESS){
                pollfd pf{fd,POLLOUT,0};
                if(::poll(&pf,1,connect_ms_)>0){
                    int soerr=0; socklen_t l=sizeof(soerr);
                    ::getsockopt(fd,SOL_SOCKET,SO_ERROR,&soerr,&l);
                    if(soerr==0){ ::fcntl(fd,F_SETFL,fl); break; }
                }
            }
            ::close(fd); fd=-1;
        }
        ::freeaddrinfo(res);
        if(fd<0) err="CONNECT_FAIL";
        return fd;
    }

    static std::string dechunk(const std::string& in){
        std::string out; size_t i=0;
        while(i<in.size()){
            size_t e=in.find("\r\n",i);
            if(e==std::string::npos) break;
            size_t len=0;
            try{ len=(size_t)std::stoul(in.substr(i,e-i),nullptr,16); }catch(...){ break; }
            if(len==0) break;
            i=e+2;
            if(i+len>in.size()) len=in.size()-i;
            out.append(in, i, len);
            i+=len+2;
        }
        return out;
    }

public:
    HttpClient(std::string host, int port) : host_(std::move(host)), port_(port) {
        // "https://name" or "https://name:port" — the port in the address if present, otherwise the argument (443 if 0 or less)
        if(host_.rfind("https://",0)==0){
            tls_=true; host_=host_.substr(8);
            while(!host_.empty() && host_.back()=='/') host_.pop_back();
            auto c=host_.rfind(':');
            if(c!=std::string::npos && host_.find(']')==std::string::npos){ port_=std::atoi(host_.c_str()+c+1); host_=host_.substr(0,c); }
            if(port_<=0) port_=443;
            if(const char* ca=std::getenv("GW_TLS_CA_FILE")) ca_file_=ca;
        } else if(host_.rfind("http://",0)==0){
            host_=host_.substr(7);
            while(!host_.empty() && host_.back()=='/') host_.pop_back();
        }
    }
    bool tls() const { return tls_; }
    void setCaFile(const std::string& f){ ca_file_=f; }

    void setBearer(const std::string& token){ bearer_=token; }
    void setTimeouts(int connect_ms, int io_ms){ connect_ms_=connect_ms; io_ms_=io_ms; }
    const std::string& host() const { return host_; }
    int port() const { return port_; }

    HttpClientResponse request(const std::string& method, const std::string& path,
                               const std::string& body="",
                               const std::map<std::string,std::string>& extra={}){
        HttpClientResponse R;
        std::string err;
        int fd=dial(err);
        if(fd<0){ R.error=err; return R; }

        timeval tv{ io_ms_/1000, (io_ms_%1000)*1000 };
        ::setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
        ::setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
        int one=1; ::setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof(one));

        tlsc::Conn tc;
        if(tls_){
            std::string te=tc.handshake(fd, host_, ca_file_);
            if(!te.empty()){ ::close(fd); R.error=te; return R; }
        }
        auto ioSend=[&](const std::string& s){ return tls_ ? tc.sendAll(s) : sendAll(fd, s); };
        auto ioRecv=[&](char* b, size_t n)->long{ return tls_ ? tc.recv(b, n) : (long)::recv(fd, b, n, 0); };

        std::ostringstream req;
        req<<method<<" "<<path<<" HTTP/1.1\r\n"
           <<"Host: "<<host_<<((tls_&&port_==443)||(!tls_&&port_==80) ? std::string() : ":"+std::to_string(port_))<<"\r\n"
           <<"Content-Length: "<<body.size()<<"\r\n"
           <<"Content-Type: application/json\r\n"
           <<"Connection: close\r\n";
        if(!bearer_.empty()) req<<"Authorization: Bearer "<<bearer_<<"\r\n";
        for(auto&[k,v]:extra) req<<k<<": "<<v<<"\r\n";
        req<<"\r\n"<<body;

        if(!ioSend(req.str())){ ::close(fd); R.error="SEND_FAIL"; return R; }

        std::string buf; char tmp[8192];
        size_t hend=std::string::npos;
        while(true){
            long n=ioRecv(tmp,sizeof(tmp));
            if(n<0){ ::close(fd); R.error=(errno==EAGAIN)?"RECV_TIMEOUT":"RECV_FAIL"; return R; }
            if(n==0) break;
            buf.append(tmp,(size_t)n);
            hend=buf.find("\r\n\r\n");
            if(hend!=std::string::npos) break;
            if(buf.size()>65536){ ::close(fd); R.error="HEADER_TOO_LARGE"; return R; }
        }
        if(hend==std::string::npos){ ::close(fd); R.error="BAD_RESPONSE"; return R; }

        std::string head=buf.substr(0,hend);
        {
            std::istringstream hs(head); std::string line;
            if(std::getline(hs,line)) std::sscanf(line.c_str(),"HTTP/1.%*d %d",&R.status);
            while(std::getline(hs,line)){
                if(!line.empty()&&line.back()=='\r') line.pop_back();
                auto c=line.find(':');
                if(c==std::string::npos) continue;
                std::string k=line.substr(0,c), v=line.substr(c+1);
                size_t b=v.find_first_not_of(" \t");
                v=(b==std::string::npos)?"":v.substr(b);
                for(auto& ch:k) ch=(char)std::tolower((unsigned char)ch);
                R.headers[k]=v;
            }
        }

        std::string payload=buf.substr(hend+4);
        bool chunked = R.headers.count("transfer-encoding") &&
                       R.headers["transfer-encoding"].find("chunked")!=std::string::npos;
        size_t clen=0; bool has_clen=false;
        if(R.headers.count("content-length")){
            try{ clen=(size_t)std::stoul(R.headers["content-length"]); has_clen=true; }catch(...){}
        }

        while((has_clen && payload.size()<clen) || (!has_clen)){
            long n=ioRecv(tmp,sizeof(tmp));
            if(n<=0) break;
            payload.append(tmp,(size_t)n);
        }
        ::close(fd);

        R.body = chunked ? dechunk(payload)
                         : (has_clen && payload.size()>clen ? payload.substr(0,clen) : payload);
        R.transport_ok = true;
        return R;
    }

    HttpClientResponse get(const std::string& p){ return request("GET",p); }
    HttpClientResponse post(const std::string& p, const Json& j,
                            const std::map<std::string,std::string>& extra={}){
        return request("POST",p,j.dump(),extra);
    }
};
