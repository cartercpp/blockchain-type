#pragma once

#include <stdexcept>
#include <vector>
#include <span>
#include <concepts>
#include <cstddef>
#include <cstdint>

namespace bitwise
{
	template <std::unsigned_integral numType>
	constexpr numType rotr(numType num, int count) noexcept
	{
		constexpr int numTypeBits = sizeof(numType) * 8;
		count %= numTypeBits;
		return (num >> count) | (num << (numTypeBits - count));
	}

	template <std::unsigned_integral numType>
	constexpr numType rotl(numType num, int count) noexcept
	{
		constexpr int numTypeBits = sizeof(numType) * 8;
		count %= numTypeBits;
		return (num << count) | (num >> (numTypeBits - count));
	}

	template <std::unsigned_integral numType>
	constexpr bool get_bit(numType num, int bitIndex)
	{
		constexpr int numTypeBits = sizeof(numType) * 8;
		
		if ((bitIndex < 0) || (bitIndex >= numTypeBits))
			throw std::out_of_range{ "Out of bounds" };

		numType intValue = 1;
		intValue <<= numTypeBits - bitIndex - 1;

		return (num & intValue) != 0;
	}

	template <std::unsigned_integral numType>
	constexpr std::uint8_t get_byte(numType num, int byteIndex)
	{
		if ((byteIndex < 0) || (byteIndex >= sizeof(numType)))
			throw std::out_of_range{ "Out of bounds" };

		return static_cast<std::uint8_t>(num >> ((sizeof(numType) - byteIndex - 1) * 8));
	}

	constexpr std::uint8_t reverse_endian(std::uint8_t byte) noexcept
	{
		return byte;
	}

	constexpr std::uint16_t reverse_endian(std::uint16_t word) noexcept
	{
		return
			(static_cast<std::uint16_t>(get_byte(word, 1)) << 8)
			| get_byte(word, 0);
	}

	constexpr std::uint32_t reverse_endian(std::uint32_t dWord) noexcept
	{
		return
			(static_cast<std::uint32_t>(get_byte(dWord, 3)) << 24)
			| (static_cast<std::uint32_t>(get_byte(dWord, 2)) << 16)
			| (static_cast<std::uint32_t>(get_byte(dWord, 1)) << 8)
			| get_byte(dWord, 0);
	}

	constexpr std::uint64_t reverse_endian(std::uint64_t qWord) noexcept
	{
		return
			(static_cast<std::uint64_t>(get_byte(qWord, 7)) << 56)
			| (static_cast<std::uint64_t>(get_byte(qWord, 6)) << 48)
			| (static_cast<std::uint64_t>(get_byte(qWord, 5)) << 40)
			| (static_cast<std::uint64_t>(get_byte(qWord, 4)) << 32)
			| (static_cast<std::uint64_t>(get_byte(qWord, 3)) << 24)
			| (static_cast<std::uint64_t>(get_byte(qWord, 2)) << 16)
			| (static_cast<std::uint64_t>(get_byte(qWord, 1)) << 8)
			| get_byte(qWord, 0);
	}

	template <std::unsigned_integral numType>
	std::vector<std::uint8_t> to_bytes(numType num) noexcept
	{
		std::vector<std::uint8_t> bytes(sizeof(numType), 0);

		for (int i = 0; i < sizeof(numType); ++i)
			bytes[i] = get_byte(num, i);

		return bytes;
	}

	constexpr std::uint16_t concat(std::uint8_t byte1, std::uint8_t byte2) noexcept
	{
		return
			(static_cast<std::uint16_t>(byte1) << 8)
			| byte2;
	}

	constexpr std::uint32_t concat(std::uint8_t byte1, std::uint8_t byte2,
		std::uint8_t byte3, std::uint8_t byte4) noexcept
	{
		return
			(static_cast<std::uint32_t>(byte1) << 24)
			| (static_cast<std::uint32_t>(byte2) << 16)
			| (static_cast<std::uint32_t>(byte3) << 8)
			| byte4;
	}

	constexpr std::uint32_t concat(std::uint16_t word1, std::uint16_t word2) noexcept
	{
		return
			(static_cast<std::uint32_t>(word1) << 16)
			| word2;
	}

	constexpr std::uint64_t concat(std::uint8_t byte1, std::uint8_t byte2, std::uint8_t byte3,
		std::uint8_t byte4, std::uint8_t byte5, std::uint8_t byte6, std::uint8_t byte7,
		std::uint8_t byte8) noexcept
	{
		return
			(static_cast<std::uint64_t>(byte1) << 56)
			| (static_cast<std::uint64_t>(byte2) << 48)
			| (static_cast<std::uint64_t>(byte3) << 40)
			| (static_cast<std::uint64_t>(byte4) << 32)
			| (static_cast<std::uint64_t>(byte5) << 24)
			| (static_cast<std::uint64_t>(byte6) << 16)
			| (static_cast<std::uint64_t>(byte7) << 8)
			| byte8;
	}

	constexpr std::uint64_t concat(std::uint16_t word1, std::uint16_t word2, std::uint16_t word3,
		std::uint16_t word4) noexcept
	{
		return
			(static_cast<std::uint64_t>(word1) << 48)
			| (static_cast<std::uint64_t>(word2) << 32)
			| (static_cast<std::uint64_t>(word3) << 16)
			| word4;
	}

	constexpr std::uint64_t concat(std::uint32_t dWord1, std::uint32_t dWord2) noexcept
	{
		return
			(static_cast<std::uint64_t>(dWord1) << 32)
			| dWord2;
	}

	template <std::unsigned_integral numType>
	constexpr std::size_t count_leading_zeroes(std::span<const numType> data) noexcept
	{
		constexpr int numTypeBits = sizeof(numType) * 8;

		std::size_t count = 0;
		for (const numType num : data)
		{
			numType intValue = 1;
			intValue <<= numTypeBits - 1;

			for (int i = 0; i < numTypeBits; ++i)
			{
				const bool bitValue = (num & intValue) != 0;

				if (bitValue)
					return count;

				++count;
				intValue >>= 1;
			}
		}

		return count;
	}
}