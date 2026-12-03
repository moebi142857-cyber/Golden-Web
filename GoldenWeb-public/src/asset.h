#pragma once
// ═══════════════════════════════════════════════════
// asset.h — multiple assets
//
//   For the ledger to handle USD and GOLD together, two things are required:
//   [1] check double-entry balance per asset — otherwise a USD debit can cancel
//       a GOLD credit and pass as "balanced". Money appears out of nothing.
//   [2] each asset has its own minor unit — USD has 2 decimals, GOLD has 8
// ═══════════════════════════════════════════════════
#include <string>
#include <map>
#include <vector>
#include <stdexcept>
#include <sstream>
#include <iomanip>
#include <cstdint>
#include "money.h"

// ── asset circulation policy ──
//   INTERNAL_CREDIT (option A): only fee payment and burning. No transfers between users,
//     no exchange for the base currency, no withdrawal. Not classed as a virtual asset.
//   FREE_CIRCULATION (option B): free transfer and exchange. A virtual asset; requires VASP registration.
//
//   If it is only written down in a document, the code eventually runs ahead of it. The code has to enforce it.
enum class Circulation { INTERNAL_CREDIT, FREE_CIRCULATION };
inline const char* circulationStr(Circulation c){
    return c==Circulation::INTERNAL_CREDIT ? "INTERNAL_CREDIT" : "FREE_CIRCULATION";
}

struct AssetSpec {
    std::string code;        // "USD", "GOLD"
    std::string name;
    int         decimals;    // digits in the minor unit
    bool        fiat;        // legal tender? (subject to deposits and withdrawals)
    bool        mintable;    // can be issued? (for paying rewards)
    Circulation circulation = Circulation::FREE_CIRCULATION;
};

// ── base asset ──
//   The settlement currency of this system. Balances are held only in the hub ledger,
//   and the minor unit must match Money::SCALE.
//   To change the currency, change only this constant and the registry below.
inline constexpr const char* PRIMARY_ASSET = "USD";

class Assets;
// check base-asset scale == Money::SCALE
void assertPrimaryScaleMatches();

class Assets {
    static std::map<std::string, AssetSpec>& reg(){
        static std::map<std::string, AssetSpec> r = {
            // The base asset's minor unit must match Money::SCALE.
            // If it doesn't, the same string "1000" means different values in the two systems
            // and balances silently drift apart. (We actually hit this bug.)
            // USD has 2 cent digits, so it matches Money::SCALE(100) exactly.
            {"USD",  {"USD",  "Dollar", 2, true,  false, Circulation::FREE_CIRCULATION}},
            // ── option A chosen (pilot stage) ──
            //   GOLD is an internal credit. Only discounted fee payment and burning are allowed;
            //   the code blocks transfers between users, exchange for the base currency, and withdrawal.
            //   Option B (free circulation) will be reconsidered once real usage data exists,
            //   and switching requires VASP registration, ISMS and real-name verified accounts first.
            {"GOLD", {"GOLD", "Gold", 8, false, true,  Circulation::INTERNAL_CREDIT}},
        };
        return r;
    }
public:
    static const AssetSpec& spec(const std::string& code){
        auto it = reg().find(code);
        if(it==reg().end()) throw std::invalid_argument("unknown asset: "+code);
        return it->second;
    }
    static bool known(const std::string& c){ return reg().count(c)>0; }

    // ── circulation policy lookup ──
    static Circulation circulation(const std::string& c){ return spec(c).circulation; }
    static bool transferable(const std::string& c){
        return spec(c).circulation==Circulation::FREE_CIRCULATION;
    }
    static bool swappable(const std::string& c){
        return spec(c).circulation==Circulation::FREE_CIRCULATION;
    }
    // policy switch — moving to option B must be called explicitly.
    // A confirmation phrase is required so it can't be turned on by accident.
    static bool setCirculation(const std::string& code, Circulation c,
                               const std::string& ack){
        if(c==Circulation::FREE_CIRCULATION &&
           ack!="I_HAVE_VASP_REGISTRATION") return false;
        auto it=reg().find(code);
        if(it==reg().end()) return false;
        it->second.circulation=c;
        return true;
    }
    static void define(const AssetSpec& s){ reg()[s.code]=s; }
    static std::vector<std::string> list(){
        std::vector<std::string> v;
        for(auto&[k,_]:reg()) v.push_back(k);
        return v;
    }
    // minor-unit multiplier (USD=1, GOLD=10^8)
    static int64_t scale(const std::string& code){
        int64_t s=1;
        for(int i=0;i<spec(code).decimals;i++) s*=10;
        return s;
    }
    // "1234.5" → minor-unit integer. Never goes through floating point.
    static int64_t parse(const std::string& code, const std::string& s){
        int d = spec(code).decimals;
        if(s.empty()) throw std::invalid_argument("empty amount");
        bool neg=false; size_t i=0;
        if(s[0]=='-'){neg=true;i=1;} else if(s[0]=='+') i=1;
        int64_t major=0, minor=0; int md=0; bool dot=false, any=false;
        for(; i<s.size(); ++i){
            char c=s[i];
            if(c=='.'){ if(dot) throw std::invalid_argument("bad amount"); dot=true; continue; }
            if(c==','||c=='_') continue;
            if(c<'0'||c>'9') throw std::invalid_argument("bad amount char");
            any=true;
            if(!dot){
                if(major > (INT64_MAX-9)/10) throw std::overflow_error("amount too large");
                major=major*10+(c-'0');
            } else if(md<d){ minor=minor*10+(c-'0'); md++; }
        }
        if(!any) throw std::invalid_argument("no digits");
        while(md<d){ minor*=10; md++; }
        int64_t sc=scale(code);
        if(major > (INT64_MAX-minor)/sc) throw std::overflow_error("amount too large");
        int64_t t=major*sc+minor;
        return neg?-t:t;
    }
    static std::string format(const std::string& code, int64_t minor){
        int d = spec(code).decimals;
        int64_t sc = scale(code);
        int64_t a = minor<0?-minor:minor;
        std::ostringstream o;
        if(minor<0) o<<'-';
        o << (a/sc);
        if(d>0) o << '.' << std::setw(d) << std::setfill('0') << (a%sc);
        return o.str();
    }
};

// ── amount with an asset attached ──
struct Amount {
    std::string asset = "USD";
    int64_t     minor = 0;

    Amount() = default;
    Amount(std::string a, int64_t m) : asset(std::move(a)), minor(m) {}

    static Amount parse(const std::string& code, const std::string& s){
        return Amount(code, Assets::parse(code, s));
    }
    std::string str() const { return Assets::format(asset, minor); }
    std::string display() const { return str()+" "+asset; }

    bool isZero() const { return minor==0; }
    bool isPositive() const { return minor>0; }
    Amount negated() const { return Amount(asset, -minor); }

    void requireSame(const Amount& o) const {
        if(asset != o.asset)
            throw std::invalid_argument("asset mismatch: "+asset+" vs "+o.asset);
    }
    Amount operator+(const Amount& o) const {
        requireSame(o);
        int64_t r;
        if(__builtin_add_overflow(minor,o.minor,&r)) throw std::overflow_error("amount overflow");
        return Amount(asset,r);
    }
    Amount operator-(const Amount& o) const {
        requireSame(o);
        int64_t r;
        if(__builtin_sub_overflow(minor,o.minor,&r)) throw std::overflow_error("amount overflow");
        return Amount(asset,r);
    }
    Amount& operator+=(const Amount& o){ *this=*this+o; return *this; }
    Amount& operator-=(const Amount& o){ *this=*this-o; return *this; }
    bool operator< (const Amount& o) const { requireSame(o); return minor< o.minor; }
    bool operator<=(const Amount& o) const { requireSame(o); return minor<=o.minor; }
    bool operator> (const Amount& o) const { requireSame(o); return minor> o.minor; }
    bool operator>=(const Amount& o) const { requireSame(o); return minor>=o.minor; }
    bool operator==(const Amount& o) const { return asset==o.asset && minor==o.minor; }
    bool operator!=(const Amount& o) const { return !(*this==o); }

    // basis-point fee — integer math, half-up
    Amount feeAtBps(int64_t bps, int64_t min_minor=0) const {
        __int128 prod=(__int128)minor*bps;
        __int128 q=prod/10000, rem=prod%10000;
        if(rem*2>=10000) q+=1; else if(rem*2<=-10000) q-=1;
        int64_t f=(int64_t)q;
        if(minor>0 && f<min_minor) f=min_minor;
        return Amount(asset,f);
    }
};

// ── per-asset balance set ──
class Wallet {
    std::map<std::string,int64_t> m_;
public:
    int64_t get(const std::string& a) const {
        auto it=m_.find(a); return it==m_.end()?0:it->second;
    }
    Amount amount(const std::string& a) const { return Amount(a,get(a)); }
    void add(const Amount& x){
        int64_t& v=m_[x.asset];
        int64_t r;
        if(__builtin_add_overflow(v,x.minor,&r)) throw std::overflow_error("wallet overflow");
        v=r;
    }
    void sub(const Amount& x){ add(x.negated()); }
    bool has(const Amount& x) const { return get(x.asset) >= x.minor; }
    const std::map<std::string,int64_t>& all() const { return m_; }
    bool allZero() const { for(auto&[k,v]:m_) if(v!=0) return false; return true; }
    void clear(){ m_.clear(); }
};

// call once at startup — stop immediately if the base-asset scale disagrees with Money.
inline void assertPrimaryScaleMatches(){
    if(!Assets::known(PRIMARY_ASSET))
        throw std::logic_error("FATAL: primary asset not registered");
    if(Assets::scale(PRIMARY_ASSET) != Money::SCALE)
        throw std::logic_error("FATAL: primary asset scale != Money::SCALE — "
                               "balances would silently diverge");
}
