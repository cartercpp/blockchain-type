#include "blockchain.hpp"
#include <stdexcept>
#include <vector>
#include <map>
#include <mutex>
#include <utility>
#include <cstddef>
#include "crypto.hpp"
#include "bitwise.hpp"
#include "block_header.hpp"
#include "enums.hpp"

std::map<HASH_FUNCTION, std::map<BLOCK_DIFFICULTY, int>> blockchain::s_hashToLeadingZeroes{
	{HASH_FUNCTION::SHA224, {
		{BLOCK_DIFFICULTY::EASY, 7},
		{BLOCK_DIFFICULTY::MEDIUM, 14},
		{BLOCK_DIFFICULTY::HARD, 21}
	}},
	{HASH_FUNCTION::SHA256, {
		{BLOCK_DIFFICULTY::EASY, 8},
		{BLOCK_DIFFICULTY::MEDIUM, 16},
		{BLOCK_DIFFICULTY::HARD, 24}
	}},
	{HASH_FUNCTION::SHA384, {
		{BLOCK_DIFFICULTY::EASY, 12},
		{BLOCK_DIFFICULTY::MEDIUM, 24},
		{BLOCK_DIFFICULTY::HARD, 36}
	}},
	{HASH_FUNCTION::SHA512,
	{
		{BLOCK_DIFFICULTY::EASY, 16},
		{BLOCK_DIFFICULTY::MEDIUM, 32},
		{BLOCK_DIFFICULTY::HARD, 48}
	}},
	{HASH_FUNCTION::KECCAK256,
	{
		{BLOCK_DIFFICULTY::EASY, 8},
		{BLOCK_DIFFICULTY::MEDIUM, 16},
		{BLOCK_DIFFICULTY::HARD, 24}
	}}
};

int blockchain::s_blockLimitInBytes = 10'000;

int blockchain::BlockSize(const block_header& block) noexcept
{
	return block.m_prevBlockHash.size() + block.m_message.size() + sizeof(block.m_timestamp)
		+ sizeof(block.m_nonce);
}

std::vector<std::uint8_t> blockchain::SerializeBlock(const block_header& block) noexcept
{
	std::vector<std::uint8_t> bytes, temp;
	bytes.reserve(BlockSize(block));

	bytes.insert(bytes.end(), block.m_prevBlockHash.begin(), block.m_prevBlockHash.end());
	bytes.insert(bytes.end(), block.m_message.begin(), block.m_message.end());

	temp = bitwise::to_bytes(block.m_timestamp);
	bytes.insert(bytes.end(), temp.begin(), temp.end());

	temp = bitwise::to_bytes(block.m_nonce);
	bytes.insert(bytes.end(), temp.begin(), temp.end());

	return bytes;
}

std::vector<std::uint8_t> blockchain::HashBlock(const block_header& block) const noexcept
{
	std::vector<std::uint8_t> inputBytes, outputHash;

	inputBytes = SerializeBlock(block);
	
	switch (m_hashFunction)
	{
	case HASH_FUNCTION::SHA224:
		outputHash = crypto::sha224_hash_bytes(inputBytes);
		break;
	case HASH_FUNCTION::SHA256:
		outputHash = crypto::sha256_hash_bytes(inputBytes);
		break;
	case HASH_FUNCTION::SHA384:
		outputHash = crypto::sha384_hash_bytes(inputBytes);
		break;
	case HASH_FUNCTION::SHA512:
		outputHash = crypto::sha512_hash_bytes(inputBytes);
		break;
	case HASH_FUNCTION::KECCAK256:
		outputHash = crypto::keccak256_hash_bytes(inputBytes);
		break;
	}

	return outputHash;
}

blockchain::blockchain(BLOCK_DIFFICULTY difficulty, HASH_FUNCTION function) noexcept
	: m_leadingZeroes{ s_hashToLeadingZeroes.at(function).at(difficulty) },
	m_hashFunction{ function }
{
}

std::size_t blockchain::height() const noexcept
{
	std::lock_guard<std::mutex> lck{ m_mtx };
	return m_headers.size();
}

const block_header& blockchain::get_block(std::size_t blockNumber) const
{
	std::lock_guard<std::mutex> lck{ m_mtx };

	if (blockNumber >= m_headers.size())
		throw std::out_of_range{ "Out of bounds" };

	return m_headers[blockNumber];
}

const std::vector<std::uint8_t>& blockchain::get_hash(std::size_t blockNumber) const
{
	std::lock_guard<std::mutex> lck{ m_mtx };

	if (blockNumber >= m_hashes.size())
		throw std::out_of_range{ "Out of bounds" };

	return m_hashes[blockNumber];
}

const block_header& blockchain::get_latest_block() const
{
	std::lock_guard<std::mutex> lck{ m_mtx };

	if (m_headers.empty())
		throw std::runtime_error{ "No blocks have been mined yet" };

	return m_headers.back();
}

const std::vector<std::uint8_t>& blockchain::get_latest_hash() const
{
	std::lock_guard<std::mutex> lck{ m_mtx };

	if (m_hashes.empty())
		throw std::runtime_error{ "No blocks have been mined yet" };

	return m_hashes.back();
}

bool blockchain::try_append(const block_header& block)
{
	if (BlockSize(block) > s_blockLimitInBytes)
		throw std::runtime_error{ "Cannot append blocks that exceed the block limit" };

	std::vector<std::uint8_t> blockHash = HashBlock(block);

	std::lock_guard<std::mutex> lck{ m_mtx };

	if ((bitwise::count_leading_zeroes<std::uint8_t>(blockHash) >= m_leadingZeroes)
		&& (m_hashes.empty() || ((m_hashes.back() == block.m_prevBlockHash)
			&& (block.m_timestamp > m_headers.back().m_timestamp))))
	{
		m_headers.push_back(block);
		m_hashes.emplace_back(std::move(blockHash));
		return true;
	}

	return false;
}