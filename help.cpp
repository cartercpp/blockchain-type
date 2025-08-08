#include <iostream>
#include <string_view>
#include <vector>
#include <chrono>
#include <cstdint>
#include <cstddef>

std::vector<std::uint8_t> ToBytes(std::string_view str) noexcept
{
	std::vector<std::uint8_t> bytes(str.size(), 0);

	for (std::size_t i = 0; i < str.size(); ++i)
		bytes[i] = static_cast<std::uint8_t>(str[i]);

	return bytes;
}

std::uint64_t GetUnixEpoch() noexcept
{
	return static_cast<std::uint64_t>(
		std::chrono::duration_cast<std::chrono::seconds>(
			std::chrono::system_clock::now().time_since_epoch()
		).count()
	);
}

void DisplayAsHex(const std::vector<std::uint8_t>& bytes) noexcept
{
	for (const std::uint8_t byte : bytes)
	{
		const std::uint8_t
			nibbleValue1 = (byte & 0xf0) >> 4,
			nibbleValue2 = byte & 0x0f;

		if (nibbleValue1 < 10)
			std::cout << char('0' + nibbleValue1);
		else
			std::cout << char('a' + (nibbleValue1 - 10));

		if (nibbleValue2 < 10)
			std::cout << char('0' + nibbleValue2);
		else
			std::cout << char('a' + (nibbleValue2 - 10));
	}
}