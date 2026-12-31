#pragma once

#include "ip_stack.hpp"

#include <cstdint>
#include <optional>
#include <string>

namespace kerlico::openvpn {

// IPv4 addresses use host order. The gateway takes the first usable
// address, and the session's IPv4 lease determines its optional IPv6 offset.
struct SubnetV4 {
    uint32_t network{0};
    uint32_t netmask{0};
    uint32_t broadcast{0};
    uint32_t gateway{0};

    static std::optional<SubnetV4> parse(const std::string& text) {
        auto slash = text.find('/');
        if (slash == std::string::npos) return std::nullopt;
        auto ip = stack::IpAddr::parse(text.substr(0, slash));
        if (!ip.has_value() || !ip->is_v4()) return std::nullopt;
        int prefix = -1;
        try {
            prefix = std::stoi(text.substr(slash + 1));
        } catch (...) {
            return std::nullopt;
        }
        if (prefix < 8 || prefix > 30) return std::nullopt;

        uint32_t mask = (~uint32_t(0)) << (32 - prefix);
        uint32_t net = ip->to_v4_host_u32() & mask;
        uint32_t bcast = net | ~mask;
        SubnetV4 out;
        out.network = net;
        out.netmask = mask;
        out.broadcast = bcast;
        out.gateway = net + 1;
        return out;
    }
};

struct SubnetV6 {
    stack::IpCidr cidr{};
    stack::IpAddr gateway{};

    static std::optional<SubnetV6> parse(const std::string& text) {
        auto parsed = stack::IpCidr::parse(text);
        if (!parsed.has_value() || !parsed->network.is_v6() || parsed->prefix > 120) {
            return std::nullopt;
        }
        SubnetV6 out;
        out.cidr = *parsed;
        out.gateway = out.cidr.network;
        out.gateway.bytes[15] = static_cast<uint8_t>(out.gateway.bytes[15] | 1u);
        return out;
    }

    stack::IpAddr client_for_host_offset(uint32_t host_offset) const {
        stack::IpAddr addr = cidr.network;
        uint32_t carry = host_offset;
        for (int i = 15; i >= 0 && carry > 0; --i) {
            uint32_t sum = uint32_t(addr.bytes[static_cast<size_t>(i)]) + (carry & 0xFFu);
            addr.bytes[static_cast<size_t>(i)] = static_cast<uint8_t>(sum & 0xFFu);
            carry = (carry >> 8) + (sum >> 8);
        }
        return addr;
    }
};

}  // namespace kerlico::openvpn
