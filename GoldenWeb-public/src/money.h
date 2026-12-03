#pragma once
// ═══════════════════════════════════════════════════
// money.h — integer minor-unit currency (never double)
//
//   internal representation: int64_t minor units (KRW=1, USD=cent)
//   range: ±9,223,372,036,854,775,807 minor
//        = about USD 92 quadrillion at cent scale — plenty
// ═══════════════════════════════════════════════════
#include <cstdint>
#include <string>
#include <stdexcept>
#include <sstream>
#include <iomanip>
#include <cmath>
#include <limits>

class Money {
    int64_t v_ = 0;                     // minor units
public:
    static constexpr int SCALE = 100;   // 1 major = 100 minor (cent)

    Money() = default;
    explicit Money(int64_t minor) : v_(minor) {}

    static Money fromMinor(int64_t m){ return Money(m); }

    // parse "12.34" / "12" strings — never goes through floating point
    static Money parse(const std::string& s){
        if(s.empty()) throw std::invalid_argument("empty amount");
        bool neg=false; size_t i=0;
        if(s[0]=='-'){neg=true;i=1;} else if(s[0]=='+') i=1;
        int64_t major=0, minor=0; int mdigits=0; bool dot=false, any=false;
        for(; i<s.size(); ++i){
            char c=s[i];
            if(c=='.'){ if(dot) throw std::invalid_argument("bad amount"); dot=true; continue; }
            if(c==',' || c=='_') continue;
            if(c<'0'||c>'9') throw std::invalid_argument("bad amount char");
            any=true;
            if(!dot){
                if(major > (INT64_MAX-9)/10) throw std::overflow_error("amount too large");
                major = major*10 + (c-'0');
            } else {
                if(mdigits<2){ minor = minor*10 + (c-'0'); mdigits++; }
                // 3+ decimal places are truncated (bank practice: truncate below the minor unit)
            }
        }
        if(!any) throw std::invalid_argument("no digits");
        while(mdigits<2){ minor*=10; mdigits++; }
        if(major > (INT64_MAX-minor)/SCALE) throw std::overflow_error("amount too large");
        int64_t t = major*SCALE + minor;
        return Money(neg ? -t : t);
    }

    int64_t minor() const { return v_; }

    // checked arithmetic — throws on overflow
    Money operator+(Money o) const {
        int64_t r;
        if(__builtin_add_overflow(v_, o.v_, &r)) throw std::overflow_error("money add overflow");
        return Money(r);
    }
    Money operator-(Money o) const {
        int64_t r;
        if(__builtin_sub_overflow(v_, o.v_, &r)) throw std::overflow_error("money sub overflow");
        return Money(r);
    }
    Money& operator+=(Money o){ *this = *this + o; return *this; }
    Money& operator-=(Money o){ *this = *this - o; return *this; }

    bool operator< (Money o) const { return v_ <  o.v_; }
    bool operator<=(Money o) const { return v_ <= o.v_; }
    bool operator> (Money o) const { return v_ >  o.v_; }
    bool operator>=(Money o) const { return v_ >= o.v_; }
    bool operator==(Money o) const { return v_ == o.v_; }
    bool operator!=(Money o) const { return v_ != o.v_; }

    bool isZero() const { return v_==0; }
    bool isPositive() const { return v_>0; }

    // ── fee calculation: basis points (1bp = 0.01%), integer math ──
    //    rounding rule: half-up (bank practice). No floating point.
    // minimum fee — stops splitting a transfer into pieces to push the fee to 0
    Money feeAtBps(int64_t bps, Money minFee) const {
        Money f = feeAtBps(bps);
        if(v_ > 0 && f < minFee) return minFee;
        return f;
    }

    Money feeAtBps(int64_t bps) const {
        // v_ * bps / 10000, half-up
        __int128 prod = (__int128)v_ * bps;
        __int128 q = prod / 10000;
        __int128 rem = prod % 10000;
        if(rem*2 >= 10000) q += 1;
        else if(rem*2 <= -10000) q -= 1;
        if(q > (__int128)INT64_MAX || q < (__int128)INT64_MIN)
            throw std::overflow_error("fee overflow");
        return Money((int64_t)q);
    }

    // display string "12.34"
    std::string str() const {
        int64_t a = v_<0 ? -v_ : v_;
        std::ostringstream o;
        if(v_<0) o << '-';
        o << (a/SCALE) << '.' << std::setw(2) << std::setfill('0') << (a%SCALE);
        return o.str();
    }

    // JSON serialization: stored as a minor-unit integer (no information loss)
    int64_t toJson() const { return v_; }
    static Money fromJson(int64_t m){ return Money(m); }
};

inline std::ostream& operator<<(std::ostream& os, Money m){ return os << m.str(); }
