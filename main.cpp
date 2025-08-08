#include <iostream>
#include <string>
#include <string_view>
#include <format>
#include <stdexcept>
#include <vector>
#include <random>
#include <chrono>
#include <cstdint>
#include "blockchain.hpp"
#include "enums.hpp"

blockchain chain{BLOCK_DIFFICULTY::MEDIUM, HASH_FUNCTION::SHA256};

std::vector<std::uint8_t> ToBytes(std::string_view) noexcept;
std::uint64_t GetUnixEpoch() noexcept;
void DisplayAsHex(const std::vector<std::uint8_t>&) noexcept;

int main()
{
	std::string message;

	while (true)
	{
		try
		{
			std::cout << std::format("Block #{}:\n\n", chain.height());
			std::cout << "Message> ";
			std::getline(std::cin, message);
			if (message.empty())
				break;
			std::cout << '\n';

			std::random_device rd;
			std::mt19937_64 nonceDist(rd());

			block_header block{
				.m_prevBlockHash = (chain.height() > 0)
					? chain.get_latest_hash() : std::vector<std::uint8_t>{},
				.m_message = ToBytes(message),
				.m_timestamp = GetUnixEpoch(),
				.m_nonce = nonceDist()
			};

			const auto start = std::chrono::high_resolution_clock::now();
			while (!chain.try_append(block))
				block.m_nonce = nonceDist();
			const auto end = std::chrono::high_resolution_clock::now();
			const double secondsElapsed = static_cast<double>(
				std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count()
				/ 1'000'000'000.0
			);

			std::cout << "Prev block: ";
			DisplayAsHex(block.m_prevBlockHash);
			std::cout << '\n';

			std::cout << "Message: ";
			DisplayAsHex(block.m_message);
			std::cout << '\n';

			std::cout << std::format("Timestamp: {}\n", block.m_timestamp);
			std::cout << std::format("Nonce: {}\n", block.m_nonce);
			
			std::cout << "Hash: ";
			DisplayAsHex(chain.get_latest_hash());
			std::cout << "\n\n";

			std::cout << std::format("Mining time: {:.2f} seconds\n", secondsElapsed);
		}
		catch (const std::exception& e)
		{
			std::cout << "Error> " << e.what() << '\n';
		}

		std::cout << std::string(75, '-') << '\n';
	}

	return 0;
}