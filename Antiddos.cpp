// Antiddos.cpp - defensive L3/L4/L7 policy primitives (C++17).
// Embed behind a trusted edge/reverse proxy. This is not a packet filter or volumetric scrubbing service.
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace mano_guard {
using Clock=std::chrono::steady_clock;
struct Decision { bool allow; int status; const char* reason; };

class TokenBucket {
    struct Entry { double tokens; Clock::time_point touched; };
    double capacity_, refill_; std::size_t maximum_;
    std::unordered_map<std::string,Entry> entries_; std::mutex mutex_;
public:
    TokenBucket(double capacity=30,double refill=10,std::size_t maximum=50000)
      : capacity_(std::isfinite(capacity)?std::max(1.0,capacity):30.0),
        refill_(std::isfinite(refill)?std::max(0.0,refill):10.0),
        maximum_(std::max<std::size_t>(1,maximum)) {}
    bool consume(const std::string& key,double cost=1.0) {
        if(key.empty()||!std::isfinite(cost)||cost<=0||cost>capacity_) return false;
        const auto now=Clock::now(); std::lock_guard<std::mutex> lock(mutex_);
        auto it=entries_.find(key);
        if(it==entries_.end()) {
            if(entries_.size()>=maximum_) {
                const auto stale=now-std::chrono::minutes(2);
                for(auto p=entries_.begin();p!=entries_.end();) {
                    if(p->second.touched<stale) p=entries_.erase(p); else ++p;
                }
            }
            if(entries_.size()>=maximum_) return false;
            entries_.emplace(key,Entry{capacity_-cost,now}); return true;
        }
        const double elapsed=std::max(0.0,std::chrono::duration<double>(now-it->second.touched).count());
        it->second.tokens=std::min(capacity_,it->second.tokens+elapsed*refill_);
        it->second.touched=now;
        if(it->second.tokens<cost) return false;
        it->second.tokens-=cost; return true;
    }
};

struct NetworkEvent {
    std::string source, service;
    unsigned protocol=0; // IP protocol number: TCP=6, UDP=17, ICMP=1, ICMPv6=58
    bool new_connection=false, malformed=false, fragmented=false;
};
class L4Policy {
    TokenBucket global_, per_source_, per_service_;
    std::unordered_set<unsigned> protocols_;
public:
    L4Policy(double global_rate=20000,double source_rate=200,double service_rate=10000)
      : global_(global_rate,global_rate,100000),per_source_(source_rate,source_rate,50000),
        per_service_(service_rate,service_rate,100000),protocols_{1,6,17,58} {}
    Decision check(const NetworkEvent& e) {
        if(e.source.empty()||e.service.empty()) return {false,400,"missing-network-identity"};
        if(e.malformed) return {false,400,"malformed-network-event"};
        if(!protocols_.count(e.protocol)) return {false,403,"protocol-not-allowed"};
        if(!global_.consume("global") || !per_source_.consume(e.source) ||
           !per_service_.consume(e.service)) return {false,429,"network-rate-limited"};
        return {true,200,"ok"};
    }
};

struct HttpRequest {
    std::string ip,method,path,query;
    std::size_t body_bytes=0,header_count=0;
    bool transfer_encoding=false,content_length=false;
    bool duplicate_content_length=false,malformed_content_length=false;
};
class L7Policy {
    TokenBucket global_,per_ip_,per_path_;
    std::size_t max_body_,max_headers_,max_url_;
    std::unordered_set<std::string> methods_;
public:
    L7Policy(double global_rps=1200,double ip_rps=30,double path_rps=12,
             std::size_t max_body=2*1024*1024,std::size_t max_headers=64,std::size_t max_url=2048)
      : global_(global_rps,global_rps,100000),per_ip_(ip_rps,ip_rps,50000),
        per_path_(path_rps,path_rps,100000),max_body_(max_body),max_headers_(max_headers),
        max_url_(max_url),methods_{"GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS"} {}
    Decision check(const HttpRequest& r) {
        if(r.ip.empty()||r.path.empty()) return {false,400,"missing-request-identity"};
        if(!methods_.count(r.method)) return {false,405,"method-not-allowed"};
        if(r.path.size()+r.query.size()>max_url_) return {false,414,"uri-too-long"};
        if(r.header_count>max_headers_) return {false,431,"too-many-headers"};
        if(r.body_bytes>max_body_) return {false,413,"payload-too-large"};
        if(r.transfer_encoding&&r.content_length) return {false,400,"ambiguous-message-length"};
        if(r.duplicate_content_length||r.malformed_content_length) return {false,400,"invalid-content-length"};
        if(!global_.consume("global")||!per_ip_.consume(r.ip)||!per_path_.consume(r.ip+"|"+r.path))
            return {false,429,"rate-limited"};
        return {true,200,"ok"};
    }
};
} // namespace mano_guard
