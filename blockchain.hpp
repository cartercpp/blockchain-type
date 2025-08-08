#pragma once

#include <vector>
#include <map>
#include <mutex>
#include <cstddef>
#include "block_header.hpp"
#include "enums.hpp"

class blockchain
{
public:

	//CONSTRUCTORS & STUFF

	explicit blockchain(BLOCK_DIFFICULTY, HASH_FUNCTION) noexcept;

	//METHODS & STUFF

	std::size_t height() const noexcept;
	const block_header& get_block(std::size_t) const;
	const std::vector<std::uint8_t>& get_hash(std::size_t) const;
	const block_header& get_latest_block() const;
	const std::vector<std::uint8_t>& get_latest_hash() const;
	bool try_append(const block_header&);

private:

	static std::map<HASH_FUNCTION, std::map<BLOCK_DIFFICULTY, int>> s_hashToLeadingZeroes;
	static int s_blockLimitInBytes;

	static int BlockSize(const block_header&) noexcept;
	static std::vector<std::uint8_t> SerializeBlock(const block_header&) noexcept;
	std::vector<std::uint8_t> HashBlock(const block_header&) const noexcept;

	mutable std::mutex m_mtx;
	std::vector<block_header> m_headers;
	std::vector<std::vector<std::uint8_t>> m_hashes;
	int m_leadingZeroes;
	HASH_FUNCTION m_hashFunction;
};