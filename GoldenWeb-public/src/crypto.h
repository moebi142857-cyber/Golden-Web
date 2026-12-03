#pragma once
// ═══════════════════════════════════════════════════
// crypto.h — SHA-256 + HMAC + Key derivation
// ═══════════════════════════════════════════════════
#include <string>
#include <vector>
#include <cstdint>
#include <cstring>
#include <sstream>
#include <iomanip>
#include <random>
#include <chrono>
#include <vector>
#include <dlfcn.h>
#include <stdexcept>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>

namespace crypto {

// ═══════════════════════════════════════════════════
//  libsodium loaded at run time
//
//  Home-made crypto may pass the standard vectors yet still have unverified side channels and
//  no constant-time guarantees. It is also the first thing a security audit flags.
//  We use a verified library instead, but via **run-time dlopen**, so build dependencies stay at 0.
//
//  Without libsodium it falls back to our own implementation. This keeps air-gapped deployments working;
//  backendName() tells you which path was taken.
//  In production, always confirm it is running on the library path.
// ═══════════════════════════════════════════════════
namespace sodium {

class Lib {
    void* h_ = nullptr;
    bool  ok_ = false;
    std::string err_;
    size_t hmac_state_bytes_ = 0;

public:
    int (*sodium_init)() = nullptr;
    int (*hash_sha256)(unsigned char*, const unsigned char*, unsigned long long) = nullptr;
    int (*hmac_init)(void*, const unsigned char*, size_t) = nullptr;
    int (*hmac_update)(void*, const unsigned char*, unsigned long long) = nullptr;
    int (*hmac_final)(void*, unsigned char*) = nullptr;
    void (*randombytes_buf)(void*, size_t) = nullptr;
    int (*memcmp_ct)(const void*, const void*, size_t) = nullptr;

    // for signatures (used by signing.h)
    int (*sign_keypair)(unsigned char*, unsigned char*) = nullptr;
    int (*sign_seed_keypair)(unsigned char*, unsigned char*, const unsigned char*) = nullptr;
    int (*sign_detached)(unsigned char*, unsigned long long*,
                         const unsigned char*, unsigned long long, const unsigned char*) = nullptr;
    int (*sign_verify)(const unsigned char*, const unsigned char*,
                       unsigned long long, const unsigned char*) = nullptr;

private:
    Lib(){
        static const char* cands[] = {
            "libsodium.so.23","libsodium.so.26","libsodium.so",
            "libsodium.dylib","libsodium-23.dll", nullptr };
        for(int i=0; cands[i]; i++){ h_=::dlopen(cands[i], RTLD_NOW); if(h_) break; }
        if(!h_){ err_="libsodium not found"; return; }

        auto S=[&](const char* n){ return ::dlsym(h_,n); };
        sodium_init      = (decltype(sodium_init))      S("sodium_init");
        hash_sha256      = (decltype(hash_sha256))      S("crypto_hash_sha256");
        hmac_init        = (decltype(hmac_init))        S("crypto_auth_hmacsha256_init");
        hmac_update      = (decltype(hmac_update))      S("crypto_auth_hmacsha256_update");
        hmac_final       = (decltype(hmac_final))       S("crypto_auth_hmacsha256_final");
        randombytes_buf  = (decltype(randombytes_buf))  S("randombytes_buf");
        memcmp_ct        = (decltype(memcmp_ct))        S("sodium_memcmp");
        sign_keypair     = (decltype(sign_keypair))     S("crypto_sign_keypair");
        sign_seed_keypair= (decltype(sign_seed_keypair))S("crypto_sign_seed_keypair");
        sign_detached    = (decltype(sign_detached))    S("crypto_sign_detached");
        sign_verify      = (decltype(sign_verify))      S("crypto_sign_verify_detached");

        // state size is looked up at run time — hardcoding it breaks when the version changes
        typedef size_t (*sz_t)();
        auto sb = (sz_t)S("crypto_auth_hmacsha256_statebytes");
        hmac_state_bytes_ = sb ? sb() : 0;

        if(!sodium_init || !hash_sha256 || !hmac_init || !hmac_update ||
           !hmac_final || !randombytes_buf || hmac_state_bytes_==0){
            err_="libsodium missing required symbols"; return;
        }
        if(sodium_init() < 0){ err_="sodium_init failed"; return; }
        ok_ = true;
    }
public:
    static Lib& get(){ static Lib l; return l; }
    bool ok() const { return ok_; }
    const std::string& error() const { return err_; }
    size_t hmacStateBytes() const { return hmac_state_bytes_; }
};

inline bool available(){ return Lib::get().ok(); }
inline const std::string& unavailableReason(){ return Lib::get().error(); }

} // namespace sodium

// which path we're running on — recorded in the startup log and audit
inline const char* backendName(){
    return sodium::available() ? "libsodium" : "builtin";
}


// ── SHA-256 ──
namespace detail {
static const uint32_t K[64]={
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
inline uint32_t r(uint32_t x,int n){return(x>>n)|(x<<(32-n));}
}

// SHA-256 returning the raw 32 bytes.
// HMAC must concatenate the hash output **as bytes**. Using a hex string
// gives a value different from RFC 4231. (This bug really existed.)
inline std::string sha256_raw(const std::string& in);

// own implementation (fallback). Passes standard vectors, side channels not verified.
inline std::string sha256_builtin(const std::string& in){
    using namespace detail;
    uint32_t h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,
             h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
    size_t bl=in.size()*8;
    std::vector<uint8_t> m(in.begin(),in.end());
    m.push_back(0x80);
    while(m.size()%64!=56) m.push_back(0);
    for(int i=7;i>=0;i--) m.push_back((bl>>(i*8))&0xff);
    for(size_t i=0;i<m.size();i+=64){
        uint32_t w[64];
        for(int j=0;j<16;j++) w[j]=(m[i+j*4]<<24)|(m[i+j*4+1]<<16)|(m[i+j*4+2]<<8)|m[i+j*4+3];
        for(int j=16;j<64;j++) w[j]=(r(w[j-2],17)^r(w[j-2],19)^(w[j-2]>>10))+w[j-7]+(r(w[j-15],7)^r(w[j-15],18)^(w[j-15]>>3))+w[j-16];
        uint32_t a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
        for(int j=0;j<64;j++){
            uint32_t t1=h+(r(e,6)^r(e,11)^r(e,25))+((e&f)^(~e&g))+K[j]+w[j];
            uint32_t t2=(r(a,2)^r(a,13)^r(a,22))+((a&b)^(a&c)^(b&c));
            h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
        }
        h0+=a;h1+=b;h2+=c;h3+=d;h4+=e;h5+=f;h6+=g;h7+=h;
    }
    char buf[65];
    snprintf(buf,65,"%08x%08x%08x%08x%08x%08x%08x%08x",h0,h1,h2,h3,h4,h5,h6,h7);
    return std::string(buf);
}

// hex string → raw bytes
inline std::string hex_to_bytes(const std::string& hex);

// ── SHA-256 entry point ──
//   use libsodium if present, otherwise fall back to our own implementation.
inline std::string sha256(const std::string& in){
    auto& L = sodium::Lib::get();
    if(L.ok()){
        unsigned char out[32];
        if(L.hash_sha256(out,(const unsigned char*)in.data(),
                         (unsigned long long)in.size())==0){
            static const char* H="0123456789abcdef";
            std::string s; s.reserve(64);
            for(int i=0;i<32;i++){ s.push_back(H[out[i]>>4]); s.push_back(H[out[i]&0xf]); }
            return s;
        }
    }
    return sha256_builtin(in);
}

// check that a hex string is valid (even length + only 0-9a-fA-F).
//   hex_to_bytes throws, so paths that handle external input
//   must filter with this first and return "verification failed" gracefully.
inline bool is_hex(const std::string& s){
    if(s.empty() || s.size()%2 != 0) return false;
    for(char ch : s){
        if(!((ch>='0'&&ch<='9')||(ch>='a'&&ch<='f')||(ch>='A'&&ch<='F')))
            return false;
    }
    return true;
}

inline std::string hex_to_bytes(const std::string& hex){
    std::string out;
    out.reserve(hex.size()/2);
    auto nib=[](char c)->int{
        if(c>='0'&&c<='9') return c-'0';
        if(c>='a'&&c<='f') return c-'a'+10;
        if(c>='A'&&c<='F') return c-'A'+10;
        return -1;
    };
    // ★ throws on an invalid character.
    //   It used to stop quietly and return. This function is used for signature and hash checks,
    //   and comparing truncated byte strings turns "doesn't match" into
    //   "comparing two short values", which can make the decision meaningless.
    if(hex.size() % 2 != 0)
        throw std::invalid_argument("hex_to_bytes: odd length");
    for(size_t i=0;i+1<hex.size();i+=2){
        int hi=nib(hex[i]), lo=nib(hex[i+1]);
        if(hi<0 || lo<0)
            throw std::invalid_argument("hex_to_bytes: invalid hex character");
        out.push_back((char)((hi<<4)|lo));
    }
    return out;
}

inline std::string bytes_to_hex(const std::string& raw){
    static const char* H="0123456789abcdef";
    std::string out; out.reserve(raw.size()*2);
    for(unsigned char c : raw){ out.push_back(H[c>>4]); out.push_back(H[c&0xf]); }
    return out;
}

inline std::string sha256_raw(const std::string& in){ return hex_to_bytes(sha256(in)); }

// HMAC-SHA256
// HMAC-SHA256 (RFC 2104 / RFC 4231)
//   Internal concatenation must use **raw bytes**. Concatenating hex strings
//   gives a value different from the standard and doesn't interoperate with other implementations.
// own implementation (fallback)
inline std::string hmac_sha256_builtin(const std::string& key, const std::string& msg){
    std::string k=key;
    if(k.size()>64) k=sha256_raw(k);      // ← raw
    k.resize(64,'\0');
    std::string o_pad(64,'\x5c'), i_pad(64,'\x36');
    for(int i=0;i<64;i++){
        o_pad[i]=(char)(o_pad[i]^k[i]);
        i_pad[i]=(char)(i_pad[i]^k[i]);
    }
    return sha256(o_pad + sha256_raw(i_pad+msg));   // ← raw
}

// ── HMAC-SHA256 entry point ──
inline std::string hmac_sha256(const std::string& key, const std::string& msg){
    auto& L = sodium::Lib::get();
    if(L.ok()){
        std::vector<unsigned char> st(L.hmacStateBytes());
        unsigned char out[32];
        if(L.hmac_init(st.data(),(const unsigned char*)key.data(),key.size())==0 &&
           L.hmac_update(st.data(),(const unsigned char*)msg.data(),
                         (unsigned long long)msg.size())==0 &&
           L.hmac_final(st.data(),out)==0){
            static const char* H="0123456789abcdef";
            std::string s; s.reserve(64);
            for(int i=0;i<32;i++){ s.push_back(H[out[i]>>4]); s.push_back(H[out[i]&0xf]); }
            return s;
        }
    }
    return hmac_sha256_builtin(key,msg);
}

// ═══════════════════════════════════════
//  cryptographic randomness
//
//  The old implementation used mt19937_64 seeded with the time. That is a statistical RNG,
//  not a cryptographic one. Two things were confirmed in practice:
//    · brute-forcing startup time ±1ms recovered the seed → reproduced the ADMIN key
//    · observing 40 issued keys predicted the next key exactly
//  Keys are 64 hex characters and look like 256 bits, but their real strength is bound to the seed entropy.
//
//  Now we use the OS CSPRNG (/dev/urandom). On failure it throws and stops —
//  quietly carrying on with weak randomness is the most dangerous outcome.
// ═══════════════════════════════════════
namespace detail {
inline void secure_bytes(unsigned char* out, size_t n){
    // libsodium's randombytes_buf is best — it picks the best source per platform itself
    auto& L = sodium::Lib::get();
    if(L.ok() && L.randombytes_buf){ L.randombytes_buf(out,n); return; }
#if defined(__linux__)
    // fallback without libsodium. Opens /dev/urandom.
    //   (the main path, randombytes_buf, uses getrandom(2) internally)
    static thread_local int fd = -1;
    if(fd < 0){
        fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if(fd < 0) throw std::runtime_error("CSPRNG unavailable: cannot open /dev/urandom");
    }
    size_t off=0;
    while(off<n){
        ssize_t r=::read(fd, out+off, n-off);
        if(r<=0){
            if(errno==EINTR) continue;
            throw std::runtime_error("CSPRNG read failed");
        }
        off+=(size_t)r;
    }
#else
    static thread_local std::random_device rd;
    // some platforms implement random_device deterministically, so check
    if(rd.entropy()==0)
        throw std::runtime_error("CSPRNG unavailable: random_device has no entropy");
    for(size_t i=0;i<n;i++) out[i]=(unsigned char)(rd()&0xff);
#endif
}
} // namespace detail

inline std::string random_bytes(int n){
    if(n<=0||n>4096) throw std::invalid_argument("random_bytes: bad length");
    std::string out; out.resize((size_t)n);
    detail::secure_bytes(reinterpret_cast<unsigned char*>(&out[0]), (size_t)n);
    return out;
}

inline std::string random_hex(int bytes=16){
    std::string raw=random_bytes(bytes);
    static const char* H="0123456789abcdef";
    std::string out; out.reserve(raw.size()*2);
    for(unsigned char c : raw){ out.push_back(H[c>>4]); out.push_back(H[c&0xf]); }
    return out;
}

// ── constant-time comparison ──
//   Comparing secrets with == leaks the length of the matching prefix through timing.
inline bool constant_time_equal(const std::string& a, const std::string& b){
    if(a.size()!=b.size()) return false;
    auto& L = sodium::Lib::get();
    if(L.ok() && L.memcmp_ct)
        return L.memcmp_ct(a.data(), b.data(), a.size())==0;
    unsigned char diff=0;
    for(size_t i=0;i<a.size();++i)
        diff |= (unsigned char)(a[i] ^ b[i]);
    return diff==0;
}

// key pair generation (seed based)
// KeyPair has been removed.
//   Its name suggested a public key pair, but verify() recomputed using the **private key** — it was a symmetric key.
//   Third-party verification was impossible, yet it could suggest "there is signature verification",
//   and it wasn't actually used anywhere.
//   For asymmetric signatures use sign::SignKeyPair (Ed25519) in signing.h.

// timestamp (milliseconds)
inline int64_t now_ms(){
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

// clocks for measuring intervals — the wall clock (now_ms) can go backwards (NTP correction, manual change, VM restore).
//   Code that measures timeouts as "now − earlier" with the wall clock stalls for an hour the moment the clock goes back an hour.
//   steady_ms: only ever increases (elapsed since boot). The value itself is not a date.
//   mono_ms:   wall clock at the first call + monotonic elapsed since — looks like a date but never goes backwards.
inline int64_t steady_ms(){
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}
inline int64_t mono_ms(){
    static const int64_t wall0=now_ms();
    static const int64_t steady0=steady_ms();
    return wall0 + (steady_ms()-steady0);
}

inline std::string timestamp_str(){
    auto t=std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm tm{}; ::localtime_r(&t, &tm);       // thread-safe (localtime uses a static buffer)
    char buf[32]; std::strftime(buf,sizeof(buf),"%Y-%m-%d %H:%M:%S",&tm);
    return std::string(buf);
}

} // namespace crypto
