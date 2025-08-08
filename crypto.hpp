#pragma once

#include <vector>
#include <cstdint>

namespace crypto
{
	std::vector<std::uint8_t> sha224_hash_bytes(const std::vector<std::uint8_t>&) noexcept;
	std::vector<std::uint8_t> sha256_hash_bytes(const std::vector<std::uint8_t>&) noexcept;
	std::vector<std::uint8_t> sha384_hash_bytes(const std::vector<std::uint8_t>&) noexcept;
	std::vector<std::uint8_t> sha512_hash_bytes(const std::vector<std::uint8_t>&) noexcept;
	std::vector<std::uint8_t> keccak256_hash_bytes(const std::vector<std::uint8_t>&) noexcept;
}