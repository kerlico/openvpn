#include "tunnel_subnet.hpp"

#include <algorithm>

namespace kerlico::openvpn {

bool TunnelLeasePool::configure(const std::string& ipv4, const std::string& ipv6) {
    auto subnet = SubnetV4::parse(ipv4);
    if (!subnet) return false;
    std::optional<SubnetV6> subnet_v6;
    if (!ipv6.empty()) {
        subnet_v6 = SubnetV6::parse(ipv6);
        if (!subnet_v6) return false;
    }
    subnet_ = *subnet;
    subnet_v6_ = subnet_v6;
    leased_v4_24_.fill(0);
    leased_ips_.clear();
    return true;
}

std::optional<TunnelLease> TunnelLeasePool::acquire() {
    // Exclude the IPv4 broadcast offset. A wider IPv6 host field already
    // fits every uint32_t offset, so only shift for fewer than 32 host bits.
    uint32_t limit = subnet_.broadcast - subnet_.network;
    if (subnet_v6_ && subnet_v6_->cidr.prefix > 96) {
        const int host_bits = 128 - subnet_v6_->cidr.prefix;
        limit = std::min(limit, uint32_t{1} << host_bits);
    }
    for (uint32_t host = 2; host < limit; ++host) {
        const uint32_t ip = subnet_.network + host;
        if (subnet_.netmask == 0xFFFFFF00u) {
            auto& word = leased_v4_24_[host >> 6];
            const uint64_t bit = 1ULL << (host & 63u);
            if (word & bit) continue;
            word |= bit;
        } else if (!leased_ips_.insert(ip).second) {
            continue;
        }
        TunnelLease lease;
        lease.v4 = stack::IpAddr::from_v4_host_u32(ip);
        if (subnet_v6_) lease.v6 = subnet_v6_->client_for_host_offset(host);
        return lease;
    }
    return std::nullopt;
}

void TunnelLeasePool::release(const TunnelLease& lease) {
    if (!lease.v4.is_v4()) return;
    const uint32_t ip = lease.v4.to_v4_host_u32();
    if (subnet_.netmask == 0xFFFFFF00u) {
        const uint32_t host = ip - subnet_.network;
        if (host < 256) leased_v4_24_[host >> 6] &= ~(1ULL << (host & 63u));
    } else {
        leased_ips_.erase(ip);
    }
}

std::string TunnelLeasePool::push_addresses(const TunnelLease& lease) const {
    const auto gateway = stack::IpAddr::from_v4_host_u32(subnet_.gateway);
    const auto mask = stack::IpAddr::from_v4_host_u32(subnet_.netmask);
    std::string reply = "PUSH_REPLY,route-gateway " + gateway.to_string() +
                        ",topology subnet,ping 10,ping-restart 60,ifconfig " +
                        lease.v4.to_string() + " " + mask.to_string();
    if (subnet_v6_ && lease.v6.valid()) {
        reply += ",ifconfig-ipv6 " + lease.v6.to_string() + "/" +
                 std::to_string(subnet_v6_->cidr.prefix) + " " + subnet_v6_->gateway.to_string();
    }
    return reply;
}

}  // namespace kerlico::openvpn
