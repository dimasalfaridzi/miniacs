package usp

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Protobuf wire types (proto3).
const (
	wireVarint  = 0
	wireFixed64 = 1
	wireBytes   = 2
	wireFixed32 = 5
)

var errTruncatedProto = errors.New("truncated protobuf payload")

func appendTag(b []byte, num int, wt int) []byte {
	return appendVarint(b, uint64(num<<3|wt))
}

func appendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func appendBoolField(b []byte, num int, v bool) []byte {
	if !v {
		return b
	}
	b = appendTag(b, num, wireVarint)
	return append(b, 1)
}

func appendUint64Field(b []byte, num int, v uint64) []byte {
	if v == 0 {
		return b
	}
	b = appendTag(b, num, wireVarint)
	return appendVarint(b, v)
}

func appendEnumField(b []byte, num int, v int32) []byte {
	if v == 0 {
		return b
	}
	b = appendTag(b, num, wireVarint)
	return appendVarint(b, uint64(uint32(v)))
}

func appendFixed32Field(b []byte, num int, v uint32) []byte {
	if v == 0 {
		return b
	}
	b = appendTag(b, num, wireFixed32)
	var raw [4]byte
	binary.LittleEndian.PutUint32(raw[:], v)
	return append(b, raw[:]...)
}

func appendStringField(b []byte, num int, s string) []byte {
	if s == "" {
		return b
	}
	return appendBytesField(b, num, []byte(s))
}

func appendBytesField(b []byte, num int, v []byte) []byte {
	if len(v) == 0 {
		return b
	}
	b = appendTag(b, num, wireBytes)
	b = appendVarint(b, uint64(len(v)))
	return append(b, v...)
}

func appendMessageField(b []byte, num int, sub []byte, emitEmpty bool) []byte {
	if len(sub) == 0 && !emitEmpty {
		return b
	}
	b = appendTag(b, num, wireBytes)
	b = appendVarint(b, uint64(len(sub)))
	return append(b, sub...)
}

func appendMapStringString(b []byte, num int, m map[string]string) []byte {
	for k, v := range m {
		var entry []byte
		entry = appendStringField(entry, 1, k)
		entry = appendStringField(entry, 2, v)
		b = appendMessageField(b, num, entry, true)
	}
	return b
}

func consumeVarint(b []byte) (uint64, int, error) {
	var v uint64
	var shift uint
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		v |= uint64(c&0x7F) << shift
		if c < 0x80 {
			return v, i + 1, nil
		}
		shift += 7
	}
	return 0, 0, errTruncatedProto
}

func consumeField(b []byte) (num int, wt int, rest []byte, valBytes []byte, valUint uint64, err error) {
	key, n, err := consumeVarint(b)
	if err != nil {
		return 0, 0, nil, nil, 0, err
	}
	b = b[n:]
	num = int(key >> 3)
	wt = int(key & 0x07)
	if num <= 0 {
		return 0, 0, nil, nil, 0, fmt.Errorf("invalid protobuf field number %d", num)
	}
	switch wt {
	case wireVarint:
		v, m, err := consumeVarint(b)
		if err != nil {
			return 0, 0, nil, nil, 0, err
		}
		return num, wt, b[m:], nil, v, nil
	case wireFixed64:
		if len(b) < 8 {
			return 0, 0, nil, nil, 0, errTruncatedProto
		}
		v := binary.LittleEndian.Uint64(b[:8])
		return num, wt, b[8:], b[:8], v, nil
	case wireBytes:
		l, m, err := consumeVarint(b)
		if err != nil {
			return 0, 0, nil, nil, 0, err
		}
		b = b[m:]
		if uint64(len(b)) < l {
			return 0, 0, nil, nil, 0, errTruncatedProto
		}
		return num, wt, b[l:], b[:l], 0, nil
	case wireFixed32:
		if len(b) < 4 {
			return 0, 0, nil, nil, 0, errTruncatedProto
		}
		v := binary.LittleEndian.Uint32(b[:4])
		return num, wt, b[4:], b[:4], uint64(v), nil
	default:
		return 0, 0, nil, nil, 0, fmt.Errorf("unsupported protobuf wire type %d", wt)
	}
}

func parseMapEntry(b []byte) (string, string, error) {
	var k, v string
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return "", "", err
		}
		b = rest
		if wt != wireBytes {
			continue
		}
		switch num {
		case 1:
			k = string(vb)
		case 2:
			v = string(vb)
		}
	}
	return k, v, nil
}
