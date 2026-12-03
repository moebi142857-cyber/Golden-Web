#pragma once
// ═══════════════════════════════════════════════════
// json.h — lightweight JSON serialization/parsing (no external dependencies)
// ═══════════════════════════════════════════════════
#include <string>
#include <map>
#include <vector>
#include <sstream>
#include <stdexcept>
#include <algorithm>

class Json {
public:
    enum Type { NUL, BOOL, NUM, STR, ARR, OBJ };
    Type type = NUL;
    double num = 0;
    bool   bval = false;
    std::string str;
    std::vector<Json> arr;
    std::map<std::string,Json> obj;

    Json(){}
    Json(std::nullptr_t) : type(NUL){}
    Json(bool b) : type(BOOL), bval(b){}
    Json(int n) : type(NUM), num(n){}
    Json(int64_t n) : type(NUM), num(n){}
    Json(double n) : type(NUM), num(n){}
    Json(const std::string& s) : type(STR), str(s){}
    Json(const char* s) : type(STR), str(s){}

    static Json object(){ Json j; j.type=OBJ; return j; }
    static Json array() { Json j; j.type=ARR; return j; }

    Json& operator[](const std::string& key){
        if(type!=OBJ) { type=OBJ; obj.clear(); }
        return obj[key];
    }

    void push(const Json& v){ if(type!=ARR){type=ARR;arr.clear();} arr.push_back(v); }

    bool has(const std::string& k) const { return type==OBJ && obj.count(k); }
    std::string get_str(const std::string& k, const std::string& def="") const {
        if(!has(k)) return def;
        auto& v=obj.at(k);
        return v.type==STR?v.str:def;
    }
    double get_num(const std::string& k, double def=0) const {
        if(!has(k)) return def;
        auto& v=obj.at(k);
        return v.type==NUM?v.num:def;
    }
    // ★ converting double → int64 out of range is **undefined behavior** (x86 gives INT64_MIN, ARM saturates).
    //   Input arrives unauthenticated, so if a value like {"amount":1e300} became a different integer on different machines, nodes would reach different conclusions.
    //   Outside the exactly representable integer range (±2^53) the default is returned — callers treat that as "missing/invalid".
    static constexpr double SAFE_INT = 9007199254740992.0;     // 2^53
    int64_t get_int(const std::string& k, int64_t def=0) const {
        double d=get_num(k,(double)def);
        if(!(d>=-SAFE_INT && d<=SAFE_INT)) return def;          // NaN is caught here too
        return (int64_t)d;
    }

    // serialization
    std::string dump() const {
        std::ostringstream o;
        switch(type){
        case NUL: o<<"null"; break;
        case BOOL: o<<(bval?"true":"false"); break;
        case NUM: {
            // converting an out-of-range double to int64 is undefined behavior — check the range first
            if(num>=-9.2e18 && num<=9.2e18 && num==(double)(int64_t)num) o<<(int64_t)num;
            else { o<<std::fixed; o.precision(8); o<<num; }
            break;
        }
        case STR: o<<'"'<<escape(str)<<'"'; break;
        case ARR: {
            o<<'[';
            for(size_t i=0;i<arr.size();i++){if(i)o<<','; o<<arr[i].dump();}
            o<<']'; break;
        }
        case OBJ: {
            o<<'{'; bool first=true;
            for(auto&[k,v]:obj){if(!first)o<<',';first=false;o<<'"'<<escape(k)<<"\":"<<v.dump();}
            o<<'}'; break;
        }
        }
        return o.str();
    }

    // parsing — strict mode: corrupt input throws
    //   [J1] top level must be an object/array
    //   [J2] reject trailing characters (input with garbage appended)
    //   [J3] depth limit (prevents stack overflow)
    static Json parse(const std::string& s){
        size_t i=0; int depth=0;
        skip_ws(s,i);
        if(i>=s.size()) throw std::runtime_error("json: empty input");
        if(s[i]!='{' && s[i]!='[') throw std::runtime_error("json: top-level must be object/array");
        Json v = parse_value(s,i,depth);
        skip_ws(s,i);
        if(i!=s.size()) throw std::runtime_error("json: trailing garbage");
        return v;
    }
    // returns null instead of throwing (for places that must be tolerant)
    static Json tryParse(const std::string& s){
        try { return parse(s); } catch(...) { return Json(); }
    }

private:
    static std::string escape(const std::string& s){
        std::string r; r.reserve(s.size());
        for(char c:s){ if(c=='"')r+="\\\""; else if(c=='\\')r+="\\\\"; else if(c=='\n')r+="\\n"; else r+=c; }
        return r;
    }

    static void skip_ws(const std::string& s, size_t& i){ while(i<s.size()&&(s[i]==' '||s[i]=='\n'||s[i]=='\r'||s[i]=='\t'))i++; }

    static constexpr int MAX_DEPTH = 64;
    static Json parse_value(const std::string& s, size_t& i, int depth){
        if(depth>MAX_DEPTH) throw std::runtime_error("json: max depth exceeded");
        skip_ws(s,i);
        if(i>=s.size()) throw std::runtime_error("json: unexpected end");
        char c=s[i];
        if(c=='"') return parse_string(s,i);
        if(c=='{') return parse_object(s,i,depth+1);
        if(c=='[') return parse_array(s,i,depth+1);
        if(c=='t'){ if(s.compare(i,4,"true")!=0) throw std::runtime_error("json: bad literal"); i+=4; return Json(true); }
        if(c=='f'){ if(s.compare(i,5,"false")!=0) throw std::runtime_error("json: bad literal"); i+=5; return Json(false); }
        if(c=='n'){ if(s.compare(i,4,"null")!=0) throw std::runtime_error("json: bad literal"); i+=4; return Json(nullptr); }
        if(c=='-'||(c>='0'&&c<='9')) return parse_number(s,i);
        throw std::runtime_error("json: unexpected character");
    }

    static Json parse_string(const std::string& s, size_t& i){
        if(i>=s.size()||s[i]!='"') throw std::runtime_error("json: expected string");
        i++;
        std::string r;
        bool closed=false;
        while(i<s.size()){
            if(s[i]=='"'){ closed=true; i++; break; }
            if(s[i]=='\\'){
                i++;
                if(i>=s.size()) throw std::runtime_error("json: bad escape");
                switch(s[i]){
                    case 'n': r+='\n'; break;  case 't': r+='\t'; break;
                    case 'r': r+='\r'; break;  case 'b': r+='\b'; break;
                    case 'f': r+='\f'; break;
                    case '"': case '\\': case '/': r+=s[i]; break;
                    case 'u': {
                        if(i+4>=s.size()) throw std::runtime_error("json: bad unicode");
                        i+=4; r+='?'; break;   // simplified handling outside the BMP
                    }
                    default: throw std::runtime_error("json: unknown escape");
                }
            } else r+=s[i];
            i++;
        }
        if(!closed) throw std::runtime_error("json: unterminated string");
        return Json(r);
    }

    static Json parse_number(const std::string& s, size_t& i){
        size_t start=i;
        bool anyDigit=false;
        if(s[i]=='-') i++;
        while(i<s.size()&&(isdigit((unsigned char)s[i])||s[i]=='.')){ if(isdigit((unsigned char)s[i])) anyDigit=true; i++; }
        if(i<s.size()&&(s[i]=='e'||s[i]=='E')){i++;if(i<s.size()&&(s[i]=='+'||s[i]=='-'))i++;while(i<s.size()&&isdigit(s[i]))i++;}
        if(!anyDigit) throw std::runtime_error("json: bad number");
        try { return Json(std::stod(s.substr(start,i-start))); }
        catch(...) { throw std::runtime_error("json: number out of range"); }
    }

    static Json parse_object(const std::string& s, size_t& i, int depth){
        i++; // {
        Json j=Json::object();
        skip_ws(s,i);
        if(i<s.size()&&s[i]=='}'){i++;return j;}
        while(true){
            skip_ws(s,i);
            auto key=parse_string(s,i);
            skip_ws(s,i);
            if(i>=s.size()||s[i]!=':') throw std::runtime_error("json: expected ':'");
            i++;
            j.obj[key.str]=parse_value(s,i,depth);
            skip_ws(s,i);
            if(i<s.size()&&s[i]==','){ i++; continue; }
            if(i<s.size()&&s[i]=='}'){ i++; return j; }
            throw std::runtime_error("json: expected ',' or '}'");
        }
    }

    static Json parse_array(const std::string& s, size_t& i, int depth){
        i++; // [
        Json j=Json::array();
        skip_ws(s,i);
        if(i<s.size()&&s[i]==']'){i++;return j;}
        while(true){
            j.arr.push_back(parse_value(s,i,depth));
            skip_ws(s,i);
            if(i<s.size()&&s[i]==','){ i++; continue; }
            if(i<s.size()&&s[i]==']'){ i++; return j; }
            throw std::runtime_error("json: expected ',' or ']'");
        }
    }
};
