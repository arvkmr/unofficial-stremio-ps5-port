// The headers of RAR archives (RAR 4 and RAR 5), enough to find where a file that was stored without compression lies
// in the volumes. Nothing is unpacked: video releases are stored, so the video can be read in place.
#pragma once

#include <cstdint>
#include <functional>
#include <string>

namespace usenet {

struct RarBlock {
	enum class Type { Main, File, Other, End, Encrypted } type = Type::Other;
	int64_t next = 0;  // where the block after this one (and its data) starts
	// Main
	int volume = -1;  // RAR 5: number of this volume, from 0
	// File
	std::string name;
	int64_t data_off = 0, data_size = 0;  // the piece of it in this volume
	int64_t size = 0;                     // of the whole file, unpacked
	bool split_before = false, split_after = false;
	bool stored = false, encrypted = false, directory = false;
};

// Reads n bytes at an offset of a volume; false past the end or on failure.
using RarRead = std::function<bool(int64_t off, void* buf, size_t n)>;

// 4, 5, or 0 when the first 8 bytes are not a RAR volume's.
int rar_version(const uint8_t* magic);
inline int64_t rar_first_block(int version) { return version == 5 ? 8 : 7; }

// The block at `off`. False when there is no valid header there.
bool rar_block(int version, const RarRead& read, int64_t off, RarBlock* out);

}  // namespace usenet
