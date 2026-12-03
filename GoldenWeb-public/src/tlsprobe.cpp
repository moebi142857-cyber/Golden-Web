// tlsprobe.cpp — small tool that checks HttpClient's TLS against a real server (for local TLS checks)
//   ./tlsprobe https://localhost:19443 [/path]   → first line: OK <status> or ERR <error>
#include <iostream>
#include "httpclient.h"

int main(int argc, char** argv){
    if(argc<2){ std::cerr<<"usage: tlsprobe https://NAME[:PORT] [/path]\n"; return 2; }
    std::string path = argc>2 ? argv[2] : "/";
    std::string a=argv[1]; int port=0;
    if(a.rfind("https://",0)!=0){                       // plaintext HOST:PORT
        auto c=a.rfind(':'); if(c==std::string::npos){ std::cerr<<"need HOST:PORT\n"; return 2; }
        port=std::atoi(a.c_str()+c+1); a=a.substr(0,c);
    }
    HttpClient c(a, port);
    c.setTimeouts(3000, 5000);
    auto r=c.get(path);
    if(!r.transport_ok){ std::cout<<"ERR "<<r.error<<"\n"; return 1; }
    std::cout<<"OK "<<r.status<<"\n";
    return 0;
}
