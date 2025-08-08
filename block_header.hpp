#pragma once

#include <vector>
#include <cstdint>

struct block_header
{
	std::vector<std::uint8_t> m_prevBlockHash;
	std::vector<std::uint8_t> m_message;
	std::uint64_t m_timestamp;
	std::uint64_t m_nonce;
};