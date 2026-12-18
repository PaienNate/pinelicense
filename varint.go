package pinelicense

import (
	"errors"
	"io"
)

var (
	errVarintOverflow = errors.New("pinelicense: varint overflow")
	errTruncatedData  = errors.New("pinelicense: unexpected end of payload")
)

// appendUvarint 使用无符号 LEB128 编码写入 uint64。
func appendUvarint(dst []byte, v uint64) []byte {
	for {
		b := byte(v & 0x7F)
		v >>= 7
		if v != 0 {
			dst = append(dst, b|0x80)
		} else {
			return append(dst, b)
		}
	}
}

// appendSvarint 使用 ZigZag + LEB128 编码写入 int64（-1 仅占 1 字节 0x01）。
func appendSvarint(dst []byte, v int64) []byte {
	zz := uint64((v << 1) ^ (v >> 63))
	return appendUvarint(dst, zz)
}

// appendString 写入长度前缀字符串。
func appendString(dst []byte, s string) []byte {
	dst = appendUvarint(dst, uint64(len(s)))
	return append(dst, s...)
}

type payloadReader struct {
	buf []byte
	pos int
}

func (r *payloadReader) readUvarint() (uint64, error) {
	var result uint64
	var shift uint
	for {
		if r.pos >= len(r.buf) {
			return 0, errTruncatedData
		}
		b := r.buf[r.pos]
		r.pos++
		if shift >= 64 || (shift == 63 && b > 1) {
			return 0, errVarintOverflow
		}
		result |= uint64(b&0x7F) << shift
		if b&0x80 == 0 {
			return result, nil
		}
		shift += 7
	}
}

func (r *payloadReader) readSvarint() (int64, error) {
	u, err := r.readUvarint()
	if err != nil {
		return 0, err
	}
	return int64((u >> 1) ^ -(u & 1)), nil
}

func (r *payloadReader) readString() (string, error) {
	n, err := r.readUvarint()
	if err != nil {
		return "", err
	}
	if n > uint64(len(r.buf)-r.pos) {
		return "", io.ErrUnexpectedEOF
	}
	s := string(r.buf[r.pos : r.pos+int(n)])
	r.pos += int(n)
	return s, nil
}
