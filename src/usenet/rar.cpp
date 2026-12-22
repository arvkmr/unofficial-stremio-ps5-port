#include "rar.h"

#include <cstring>
#include <vector>

#include "yenc.h"

namespace usenet {
namespace {

uint32_t le(const uint8_t* p, int n) {
	uint32_t v = 0;
	for (int i = 0; i < n; i++) v |= uint32_t(p[i]) << (8 * i);
	return v;
}

// Reads from a header in memory; anything past its end makes ok false.
struct Cursor {
	const uint8_t *p, *end;
	bool ok = true;
	uint64_t vint() {
		uint64_t v = 0;
		for (int shift = 0; shift < 64; shift += 7) {
			if (p >= end) break;
			const uint8_t b = *p++;
			v |= uint64_t(b & 0x7F) << shift;
			if (!(b & 0x80)) return v;
		}
		ok = false;
		return 0;
	}
	void skip(uint64_t n) {
		if (n > uint64_t(end - p)) ok = false;
		else p += n;
	}
};

const uint64_t kMaxSize = 1ull << 50;

bool block4(const RarRead& read, int64_t off, RarBlock* b) {
	uint8_t h[7];
	if (!read(off, h, 7)) return false;
	const int type = h[2];
	const uint32_t flags = le(h + 3, 2), size = le(h + 5, 2);
	if (size < 7 || type < 0x72 || type > 0x7B) return false;
	std::vector<uint8_t> d(size);
	if (!read(off, d.data(), size)) return false;
	if ((crc32_of(d.data() + 2, size - 2) & 0xFFFF) != le(h, 2)) return false;
	b->next = off + size;
	if (type == 0x73) {
		b->type = (flags & 0x80) ? RarBlock::Type::Encrypted : RarBlock::Type::Main;
		return true;
	}
	if (type == 0x7B) {
		b->type = RarBlock::Type::End;
		return true;
	}
	if (type == 0x74 || type == 0x7A) {
		if (size < 32) return false;
		uint64_t pack = le(&d[7], 4), unp = le(&d[11], 4);
		size_t name_at = 32;
		if (flags & 0x100) {
			if (size < 40) return false;
			pack |= uint64_t(le(&d[32], 4)) << 32;
			unp |= uint64_t(le(&d[36], 4)) << 32;
			name_at = 40;
		}
		const size_t name_len = le(&d[26], 2);
		if (pack > kMaxSize || unp > kMaxSize || name_at + name_len > size) return false;
		b->type = type == 0x74 ? RarBlock::Type::File : RarBlock::Type::Other;
		b->name.assign(reinterpret_cast<const char*>(&d[name_at]), name_len);
		b->name = b->name.substr(0, b->name.find('\0'));  // the encoded Unicode form follows the plain one
		b->data_off = off + size;
		b->data_size = int64_t(pack);
		b->size = int64_t(unp);
		b->split_before = flags & 1;
		b->split_after = flags & 2;
		b->encrypted = flags & 4;
		b->directory = (flags & 0xE0) == 0xE0;
		b->stored = d[25] == 0x30;
		b->next = b->data_off + b->data_size;
		return true;
	}
	if (flags & 0x8000) {
		if (size < 11) return false;
		b->next += le(&d[7], 4);
	}
	return true;
}

bool block5(const RarRead& read, int64_t off, RarBlock* b) {
	uint8_t h[7];
	if (!read(off, h, 7)) return false;
	Cursor s{h + 4, h + 7};
	const uint64_t size = s.vint();
	if (!s.ok || size == 0 || size > (2u << 20)) return false;
	const size_t size_len = size_t(s.p - (h + 4));
	std::vector<uint8_t> d(size_len + size);
	if (!read(off + 4, d.data(), d.size()) || crc32_of(d.data(), d.size()) != le(h, 4)) return false;
	Cursor c{d.data() + size_len, d.data() + d.size()};
	const uint64_t type = c.vint(), flags = c.vint();
	const uint64_t extra = flags & 1 ? c.vint() : 0;
	const uint64_t data = flags & 2 ? c.vint() : 0;
	if (!c.ok || data > kMaxSize || extra > size) return false;
	b->data_off = off + 4 + int64_t(d.size());
	b->data_size = int64_t(data);
	b->next = b->data_off + b->data_size;
	if (type == 1) {
		b->type = RarBlock::Type::Main;
		const uint64_t af = c.vint();
		b->volume = af & 2 ? int(c.vint()) : 0;
		return c.ok;
	}
	if (type == 4) {
		b->type = RarBlock::Type::Encrypted;
		return true;
	}
	if (type == 5) {
		b->type = RarBlock::Type::End;
		return true;
	}
	if (type != 2) return true;  // a service block (comment, recovery record): Other
	b->type = RarBlock::Type::File;
	b->split_before = flags & 8;
	b->split_after = flags & 16;
	const uint64_t ff = c.vint(), unp = c.vint();
	c.vint();  // attributes
	if (ff & 2) c.skip(4);
	if (ff & 4) c.skip(4);
	const uint64_t comp = c.vint();
	c.vint();  // system
	const uint64_t name_len = c.vint();
	if (!c.ok || unp > kMaxSize || name_len > uint64_t(c.end - c.p)) return false;
	b->name.assign(reinterpret_cast<const char*>(c.p), size_t(name_len));
	b->size = int64_t(unp);
	b->directory = ff & 1;
	b->stored = ((comp >> 7) & 7) == 0;
	// The extra area ends the header; an encryption record in it means the data is encrypted.
	Cursor x{d.data() + d.size() - extra, d.data() + d.size()};
	while (x.ok && x.p < x.end) {
		const uint64_t len = x.vint();
		if (!x.ok || len > uint64_t(x.end - x.p)) break;
		Cursor r{x.p, x.p + len};
		if (r.vint() == 1 && r.ok) b->encrypted = true;
		x.skip(len);
	}
	return true;
}

}  // namespace

int rar_version(const uint8_t* m) {
	if (memcmp(m, "Rar!\x1a\x07", 6)) return 0;
	return m[6] == 0 ? 4 : m[6] == 1 && m[7] == 0 ? 5 : 0;
}

bool rar_block(int version, const RarRead& read, int64_t off, RarBlock* out) {
	*out = RarBlock();
	return (version == 5 ? block5(read, off, out) : block4(read, off, out)) && out->next > off;
}

}  // namespace usenet
