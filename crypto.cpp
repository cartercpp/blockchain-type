#include "crypto.hpp"
#include <vector>
#include <array>
#include <cstdint>
#include "bitwise.hpp"

static constexpr std::array<std::uint32_t, 64> K32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
	0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
	0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
	0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
	0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
	0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
	0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
	0xc67178f2
};

static constexpr std::array<std::uint64_t, 80> K64{
	0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
	0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
	0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
	0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
	0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
	0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
	0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
	0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
	0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
	0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
	0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
	0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
	0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
	0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
	0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
	0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
	0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
	0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
	0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
	0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

std::vector<std::uint8_t> crypto::sha224_hash_bytes(const std::vector<std::uint8_t>& bytes) noexcept
{
	const std::size_t ArraySize = bytes.size();
	const std::size_t BinarySize = ArraySize * 8;
	const std::size_t pBinarySize = [BinarySize]() {
		std::size_t size = BinarySize + 1;
		while (size % 512 != 448)
			++size;
		size += 64;

		return size;
	}();

	std::vector<std::uint8_t> preprocessedBytes(pBinarySize / 8, 0);

	for (std::size_t i = 0; i < ArraySize; ++i)
		preprocessedBytes[i] = bytes[i];
	preprocessedBytes[ArraySize] = 0x80;

	for (int i = 0; i < 8; ++i)
		preprocessedBytes[preprocessedBytes.size() - (8 - i)] = bitwise::get_byte(BinarySize, i);

	std::array<std::uint32_t, 8> H{
		0xc1059ed8u, 0x367cd507u, 0x3070dd17u, 0xf70e5939u,
		0xffc00b31u, 0x68581511u, 0x64f98fa7u, 0xbefa4fa4u
	};

	auto smallSigma0 = [](std::uint32_t x) {
		return bitwise::rotr(x, 7) ^ bitwise::rotr(x, 18) ^ (x >> 3);
		};

	auto smallSigma1 = [](std::uint32_t x) {
		return bitwise::rotr(x, 17) ^ bitwise::rotr(x, 19) ^ (x >> 10);
		};

	auto bigSigma0 = [](std::uint32_t x) {
		return bitwise::rotr(x, 2) ^ bitwise::rotr(x, 13) ^ bitwise::rotr(x, 22);
		};

	auto bigSigma1 = [](std::uint32_t x) {
		return bitwise::rotr(x, 6) ^ bitwise::rotr(x, 11) ^ bitwise::rotr(x, 25);
		};

	auto Ch = [](std::uint32_t x, std::uint32_t y, std::uint32_t z) {
		return (x & y) ^ ((~x) & z);
		};

	auto Maj = [](std::uint32_t x, std::uint32_t y, std::uint32_t z) {
		return (x & y) ^ (x & z) ^ (y & z);
		};

	for (std::size_t pIndex = 0; pIndex < pBinarySize; pIndex += 512)
	{
		const std::size_t offset = pIndex / 8;
		std::array<std::uint32_t, 64> W{};

		for (std::size_t i = 0; i < 16; ++i)
		{
			const std::uint8_t
				byte1 = preprocessedBytes[offset + i * 4],
				byte2 = preprocessedBytes[offset + i * 4 + 1],
				byte3 = preprocessedBytes[offset + i * 4 + 2],
				byte4 = preprocessedBytes[offset + i * 4 + 3];

			W[i] = bitwise::concat(byte1, byte2, byte3, byte4);
		}

		for (std::size_t i = 16; i < 64; ++i)
			W[i] = smallSigma1(W[i - 2]) + W[i - 7] + smallSigma0(W[i - 15]) + W[i - 16];

		std::uint32_t
			a = H[0],
			b = H[1],
			c = H[2],
			d = H[3],
			e = H[4],
			f = H[5],
			g = H[6],
			h = H[7];

		for (int i = 0; i < 64; ++i)
		{
			const std::uint32_t
				T1 = h + bigSigma1(e) + Ch(e, f, g) + K32[i] + W[i],
				T2 = bigSigma0(a) + Maj(a, b, c);

			h = g;
			g = f;
			f = e;
			e = d + T1;
			d = c;
			c = b;
			b = a;
			a = T1 + T2;
		}

		H[0] += a;
		H[1] += b;
		H[2] += c;
		H[3] += d;
		H[4] += e;
		H[5] += f;
		H[6] += g;
		H[7] += h;
	}

	std::vector<std::uint8_t> output;
	output.reserve(32);

	for (const std::uint32_t dWord : H)
		for (int i = 0; i < 4; ++i)
			output.emplace_back(bitwise::get_byte(dWord, i));

	output.erase(output.end() - 4, output.end());

	return output;
}

std::vector<std::uint8_t> crypto::sha256_hash_bytes(const std::vector<std::uint8_t>& bytes) noexcept
{
	const std::size_t ArraySize = bytes.size();
	const std::size_t BinarySize = ArraySize * 8;
	const std::size_t pBinarySize = [BinarySize]() {
		std::size_t size = BinarySize + 1;
		while (size % 512 != 448)
			++size;
		size += 64;

		return size;
	}();

	std::vector<std::uint8_t> preprocessedBytes(pBinarySize / 8, 0);

	for (std::size_t i = 0; i < ArraySize; ++i)
		preprocessedBytes[i] = bytes[i];
	preprocessedBytes[ArraySize] = 0x80;

	for (int i = 0; i < 8; ++i)
		preprocessedBytes[preprocessedBytes.size() - (8 - i)] = bitwise::get_byte(BinarySize, i);

	std::array<std::uint32_t, 8> H{
		0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
		0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
	};

	auto smallSigma0 = [](std::uint32_t x) {
		return bitwise::rotr(x, 7) ^ bitwise::rotr(x, 18) ^ (x >> 3);
	};

	auto smallSigma1 = [](std::uint32_t x) {
		return bitwise::rotr(x, 17) ^ bitwise::rotr(x, 19) ^ (x >> 10);
	};

	auto bigSigma0 = [](std::uint32_t x) {
		return bitwise::rotr(x, 2) ^ bitwise::rotr(x, 13) ^ bitwise::rotr(x, 22);
	};

	auto bigSigma1 = [](std::uint32_t x) {
		return bitwise::rotr(x, 6) ^ bitwise::rotr(x, 11) ^ bitwise::rotr(x, 25);
	};

	auto Ch = [](std::uint32_t x, std::uint32_t y, std::uint32_t z) {
		return (x & y) ^ ((~x) & z);
	};

	auto Maj = [](std::uint32_t x, std::uint32_t y, std::uint32_t z) {
		return (x & y) ^ (x & z) ^ (y & z);
	};

	for (std::size_t pIndex = 0; pIndex < pBinarySize; pIndex += 512)
	{
		const std::size_t offset = pIndex / 8;
		std::array<std::uint32_t, 64> W{};

		for (std::size_t i = 0; i < 16; ++i)
		{
			const std::uint8_t
				byte1 = preprocessedBytes[offset + i * 4],
				byte2 = preprocessedBytes[offset + i * 4 + 1],
				byte3 = preprocessedBytes[offset + i * 4 + 2],
				byte4 = preprocessedBytes[offset + i * 4 + 3];

			W[i] = bitwise::concat(byte1, byte2, byte3, byte4);
		}

		for (std::size_t i = 16; i < 64; ++i)
			W[i] = smallSigma1(W[i - 2]) + W[i - 7] + smallSigma0(W[i - 15]) + W[i - 16];

		std::uint32_t
			a = H[0],
			b = H[1],
			c = H[2],
			d = H[3],
			e = H[4],
			f = H[5],
			g = H[6],
			h = H[7];

		for (int i = 0; i < 64; ++i)
		{
			const std::uint32_t
				T1 = h + bigSigma1(e) + Ch(e, f, g) + K32[i] + W[i],
				T2 = bigSigma0(a) + Maj(a, b, c);

			h = g;
			g = f;
			f = e;
			e = d + T1;
			d = c;
			c = b;
			b = a;
			a = T1 + T2;
		}

		H[0] += a;
		H[1] += b;
		H[2] += c;
		H[3] += d;
		H[4] += e;
		H[5] += f;
		H[6] += g;
		H[7] += h;
	}

	std::vector<std::uint8_t> output;
	output.reserve(32);

	for (const std::uint32_t dWord : H)
		for (int i = 0; i < 4; ++i)
			output.emplace_back(bitwise::get_byte(dWord, i));

	return output;
}

std::vector<std::uint8_t> crypto::sha384_hash_bytes(const std::vector<std::uint8_t>& bytes) noexcept
{
	const std::size_t ArraySize = bytes.size();
	const std::size_t BinarySize = ArraySize * 8;
	const std::size_t pBinarySize = [BinarySize]() {
		std::size_t size = BinarySize + 1;
		while (size % 1024 != 896)
			++size;
		size += 128;

		return size;
		}();

	std::vector<std::uint8_t> preprocessedBytes(pBinarySize / 8, 0);

	for (std::size_t i = 0; i < ArraySize; ++i)
		preprocessedBytes[i] = bytes[i];
	preprocessedBytes[ArraySize] = 0x80;

	for (int i = 0; i < 8; ++i)
		preprocessedBytes[preprocessedBytes.size() - (8 - i)] = bitwise::get_byte(BinarySize, i);

	std::array<std::uint64_t, 8> H{
		0xcbbb9d5dc1059ed8ull, 0x629a292a367cd507ull, 0x9159015a3070dd17ull,
		0x152fecd8f70e5939ull, 0x67332667ffc00b31ull, 0x8eb44a8768581511ull,
		0xdb0c2e0d64f98fa7ull, 0x47b5481dbefa4fa4ull
	};

	for (std::size_t pIndex = 0; pIndex < pBinarySize; pIndex += 1024)
	{
		const std::size_t offset = pIndex / 8;
		std::array<std::uint64_t, 80> W{};

		for (std::size_t i = 0; i < 16; ++i)
		{
			const std::uint8_t
				byte1 = preprocessedBytes[offset + i * 8],
				byte2 = preprocessedBytes[offset + i * 8 + 1],
				byte3 = preprocessedBytes[offset + i * 8 + 2],
				byte4 = preprocessedBytes[offset + i * 8 + 3],
				byte5 = preprocessedBytes[offset + i * 8 + 4],
				byte6 = preprocessedBytes[offset + i * 8 + 5],
				byte7 = preprocessedBytes[offset + i * 8 + 6],
				byte8 = preprocessedBytes[offset + i * 8 + 7];

			W[i] = bitwise::concat(byte1, byte2, byte3, byte4, byte5, byte6, byte7, byte8);
		}

		for (std::size_t i = 16; i < 80; ++i)
		{
			const std::uint64_t
				s0 = bitwise::rotr(W[i - 15], 1) ^ bitwise::rotr(W[i - 15], 8) ^ (W[i - 15] >> 7),
				s1 = bitwise::rotr(W[i - 2], 19) ^ bitwise::rotr(W[i - 2], 61) ^ (W[i - 2] >> 6);

			W[i] = W[i - 16] + s0 + W[i - 7] + s1;
		}

		std::uint64_t
			a = H[0],
			b = H[1],
			c = H[2],
			d = H[3],
			e = H[4],
			f = H[5],
			g = H[6],
			h = H[7];

		for (int i = 0; i < 80; ++i)
		{
			const std::uint64_t
				S1 = bitwise::rotr(e, 14) ^ bitwise::rotr(e, 18) ^ bitwise::rotr(e, 41),
				Ch = (e & f) ^ ((~e) & g),
				temp1 = h + S1 + Ch + K64[i] + W[i];

			const std::uint64_t
				S0 = bitwise::rotr(a, 28) ^ bitwise::rotr(a, 34) ^ bitwise::rotr(a, 39),
				Maj = (a & b) ^ (a & c) ^ (b & c),
				temp2 = S0 + Maj;

			h = g;
			g = f;
			f = e;
			e = d + temp1;
			d = c;
			c = b;
			b = a;
			a = temp1 + temp2;
		}

		H[0] += a;
		H[1] += b;
		H[2] += c;
		H[3] += d;
		H[4] += e;
		H[5] += f;
		H[6] += g;
		H[7] += h;
	}

	std::vector<std::uint8_t> output;
	output.reserve(64);

	for (const std::uint64_t qWord : H)
		for (int i = 0; i < 8; ++i)
			output.emplace_back(bitwise::get_byte(qWord, i));

	output.erase(output.begin() + 48, output.end());

	return output;
}

std::vector<std::uint8_t> crypto::sha512_hash_bytes(const std::vector<std::uint8_t>& bytes) noexcept
{
	const std::size_t ArraySize = bytes.size();
	const std::size_t BinarySize = ArraySize * 8;
	const std::size_t pBinarySize = [BinarySize]() {
		std::size_t size = BinarySize + 1;
		while (size % 1024 != 896)
			++size;
		size += 128;

		return size;
	}();

	std::vector<std::uint8_t> preprocessedBytes(pBinarySize / 8, 0);

	for (std::size_t i = 0; i < ArraySize; ++i)
		preprocessedBytes[i] = bytes[i];
	preprocessedBytes[ArraySize] = 0x80;

	for (int i = 0; i < 8; ++i)
		preprocessedBytes[preprocessedBytes.size() - (8 - i)] = bitwise::get_byte(BinarySize, i);

	std::array<std::uint64_t, 8> H{
		0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
		0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
		0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
	};

	for (std::size_t pIndex = 0; pIndex < pBinarySize; pIndex += 1024)
	{
		const std::size_t offset = pIndex / 8;
		std::array<std::uint64_t, 80> W{};

		for (std::size_t i = 0; i < 16; ++i)
		{
			const std::uint8_t
				byte1 = preprocessedBytes[offset + i * 8],
				byte2 = preprocessedBytes[offset + i * 8 + 1],
				byte3 = preprocessedBytes[offset + i * 8 + 2],
				byte4 = preprocessedBytes[offset + i * 8 + 3],
				byte5 = preprocessedBytes[offset + i * 8 + 4],
				byte6 = preprocessedBytes[offset + i * 8 + 5],
				byte7 = preprocessedBytes[offset + i * 8 + 6],
				byte8 = preprocessedBytes[offset + i * 8 + 7];

			W[i] = bitwise::concat(byte1, byte2, byte3, byte4, byte5, byte6, byte7, byte8);
		}

		for (std::size_t i = 16; i < 80; ++i)
		{
			const std::uint64_t
				s0 = bitwise::rotr(W[i - 15], 1) ^ bitwise::rotr(W[i - 15], 8) ^ (W[i - 15] >> 7),
				s1 = bitwise::rotr(W[i - 2], 19) ^ bitwise::rotr(W[i - 2], 61) ^ (W[i - 2] >> 6);

			W[i] = W[i - 16] + s0 + W[i - 7] + s1;
		}

		std::uint64_t
			a = H[0],
			b = H[1],
			c = H[2],
			d = H[3],
			e = H[4],
			f = H[5],
			g = H[6],
			h = H[7];

		for (int i = 0; i < 80; ++i)
		{
			const std::uint64_t
				S1 = bitwise::rotr(e, 14) ^ bitwise::rotr(e, 18) ^ bitwise::rotr(e, 41),
				Ch = (e & f) ^ ((~e) & g),
				temp1 = h + S1 + Ch + K64[i] + W[i];

			const std::uint64_t
				S0 = bitwise::rotr(a, 28) ^ bitwise::rotr(a, 34) ^ bitwise::rotr(a, 39),
				Maj = (a & b) ^ (a & c) ^ (b & c),
				temp2 = S0 + Maj;

			h = g;
			g = f;
			f = e;
			e = d + temp1;
			d = c;
			c = b;
			b = a;
			a = temp1 + temp2;
		}

		H[0] += a;
		H[1] += b;
		H[2] += c;
		H[3] += d;
		H[4] += e;
		H[5] += f;
		H[6] += g;
		H[7] += h;
	}

	std::vector<std::uint8_t> output;
	output.reserve(64);

	for (const std::uint64_t qWord : H)
		for (int i = 0; i < 8; ++i)
			output.emplace_back(bitwise::get_byte(qWord, i));

	return output;
}

std::vector<std::uint8_t> crypto::keccak256_hash_bytes(const std::vector<std::uint8_t>& bytes) noexcept
{
	const std::size_t ArraySize = bytes.size();
	const std::size_t BinarySize = ArraySize * 8;
	const std::size_t pBinarySize = [BinarySize]() {
		const std::size_t rate = 1088;
		const std::size_t totalBits = BinarySize + 2;
		const std::size_t remainder = totalBits % rate;
		const std::size_t padding = (remainder == 0) ? 0 : (rate - remainder);

		return totalBits + padding;
	}();

	std::vector<std::uint8_t> preprocessedBytes(pBinarySize / 8, 0);

	for (std::size_t i = 0; i < ArraySize; ++i)
		preprocessedBytes[i] = bytes[i];

	preprocessedBytes[ArraySize] = 0x01;
	preprocessedBytes[preprocessedBytes.size() - 1] |= 0x80;

	std::uint64_t A[5][5]{};

	auto theta = [&]() -> void {
		std::array<std::uint64_t, 5> C{}, D{};

		for (std::size_t x = 0; x < 5; ++x)
			C[x] = A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4];

		for (std::size_t x = 0; x < 5; ++x)
			D[x] = C[(x + 4) % 5] ^ bitwise::rotl(C[(x + 1) % 5], 1);

		for (int x = 0; x < 5; ++x)
			for (int y = 0; y < 5; ++y)
				A[x][y] ^= D[x];
	};

	auto rho = [&]() -> void {
		constexpr auto rhoOffsets = []() constexpr {
			std::array<std::array<int, 5>, 5> r{};

			int x = 1,
				y = 0;

			r[0][0] = 0;

			for (int t = 0; t < 24; ++t)
			{
				r[x][y] = ((t + 1) * (t + 2) / 2) % 64;
				const int newX = y;
				const int newY = (2 * x + 3 * y) % 5;
				x = newX;
				y = newY;
			}

			return r;
		}();

		for (int x = 0; x < 5; ++x)
			for (int y = 0; y < 5; ++y)
				A[x][y] = bitwise::rotl(A[x][y], rhoOffsets[x][y]);
	};

	auto pi = [&]() -> void {
		std::uint64_t aPrime[5][5]{};

		for (int x = 0; x < 5; ++x)
			for (int y = 0; y < 5; ++y)
				aPrime[y][(2 * x + 3 * y) % 5] = A[x][y];

		for (int x = 0; x < 5; ++x)
			for (int y = 0; y < 5; ++y)
				A[x][y] = aPrime[x][y];
	};

	auto chi = [&]() -> void {
		std::uint64_t aPrime[5][5]{};

		for (int x = 0; x < 5; ++x)
			for (int y = 0; y < 5; ++y)
				aPrime[x][y] = A[x][y] ^ (~A[(x + 1) % 5][y]) & A[(x + 2) % 5][y];

		for (int x = 0; x < 5; ++x)
			for (int y = 0; y < 5; ++y)
				A[x][y] = aPrime[x][y];
	};

	auto iota = [&](int round) -> void {
		constexpr std::array<std::uint64_t, 24> RC{
			0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
			0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
			0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
			0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
			0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
			0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
			0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
			0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
		};

		A[0][0] ^= RC[round];
	};

	for (std::size_t pIndex = 0; pIndex < pBinarySize; pIndex += 1088)
	{
		const std::size_t offset = pIndex / 8;
		std::array<std::uint64_t, 17> W{};

		for (std::size_t i = 0; i < 17; ++i)
		{
			const std::uint8_t
				byte1 = preprocessedBytes[offset + i * 8],
				byte2 = preprocessedBytes[offset + i * 8 + 1],
				byte3 = preprocessedBytes[offset + i * 8 + 2],
				byte4 = preprocessedBytes[offset + i * 8 + 3],
				byte5 = preprocessedBytes[offset + i * 8 + 4],
				byte6 = preprocessedBytes[offset + i * 8 + 5],
				byte7 = preprocessedBytes[offset + i * 8 + 6],
				byte8 = preprocessedBytes[offset + i * 8 + 7];

			W[i] = bitwise::concat(byte8, byte7, byte6, byte5, byte4, byte3, byte2, byte1);
		}

		for (std::size_t i = 0; i < 17; ++i)
			A[i % 5][i / 5] ^= W[i];

		for (int round = 0; round < 24; ++round)
		{
			theta();
			rho();
			pi();
			chi();
			iota(round);
		}
	}

	const std::array<std::uint64_t, 4> H{
		bitwise::reverse_endian(A[0][0]),
		bitwise::reverse_endian(A[1][0]),
		bitwise::reverse_endian(A[2][0]),
		bitwise::reverse_endian(A[3][0])
	};

	std::vector<std::uint8_t> output;
	output.reserve(32);

	for (const std::uint64_t qWord : H)
		for (int i = 0; i < 8; ++i)
			output.emplace_back(bitwise::get_byte(qWord, i));

	return output;
}