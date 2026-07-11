package authx

import (
	"encoding/binary"
	"errors"
	"math"
)

var errCBOR = errors.New("authx: invalid cbor")

type cborDecoder struct {
	b     []byte
	off   int
	depth int
	items int
}

func decodeCBOR(b []byte) (any, error) {
	d := cborDecoder{b: b}
	v, err := d.value()
	if err != nil || d.off != len(b) {
		return nil, errCBOR
	}
	return v, nil
}
func (d *cborDecoder) value() (any, error) {
	if d.depth > 32 || d.items > 4096 || d.off >= len(d.b) {
		return nil, errCBOR
	}
	d.items++
	initial := d.b[d.off]
	d.off++
	major := initial >> 5
	ai := initial & 31
	n, err := d.length(ai)
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		return n, nil
	case 1:
		if n > math.MaxInt64 {
			return nil, errCBOR
		}
		return -1 - int64(n), nil
	case 2:
		if n > uint64(len(d.b)-d.off) {
			return nil, errCBOR
		}
		v := append([]byte(nil), d.b[d.off:d.off+int(n)]...)
		d.off += int(n)
		return v, nil
	case 3:
		if n > uint64(len(d.b)-d.off) {
			return nil, errCBOR
		}
		v := string(d.b[d.off : d.off+int(n)])
		d.off += int(n)
		return v, nil
	case 4:
		if n > 1024 {
			return nil, errCBOR
		}
		d.depth++
		out := make([]any, int(n))
		for i := range out {
			out[i], err = d.value()
			if err != nil {
				return nil, err
			}
		}
		d.depth--
		return out, nil
	case 5:
		if n > 1024 {
			return nil, errCBOR
		}
		d.depth++
		out := make(map[any]any, int(n))
		for i := uint64(0); i < n; i++ {
			k, e := d.value()
			if e != nil {
				return nil, e
			}
			v, e := d.value()
			if e != nil {
				return nil, e
			}
			switch k.(type) {
			case string, int64, uint64:
			default:
				return nil, errCBOR
			}
			out[k] = v
		}
		d.depth--
		return out, nil
	case 6:
		d.depth++
		v, e := d.value()
		d.depth--
		return v, e
	case 7:
		switch ai {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22, 23:
			return nil, nil
		default:
			return nil, errCBOR
		}
	default:
		return nil, errCBOR
	}
}
func (d *cborDecoder) length(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		if d.off+1 > len(d.b) {
			return 0, errCBOR
		}
		v := uint64(d.b[d.off])
		d.off++
		return v, nil
	case ai == 25:
		if d.off+2 > len(d.b) {
			return 0, errCBOR
		}
		v := uint64(binary.BigEndian.Uint16(d.b[d.off:]))
		d.off += 2
		return v, nil
	case ai == 26:
		if d.off+4 > len(d.b) {
			return 0, errCBOR
		}
		v := uint64(binary.BigEndian.Uint32(d.b[d.off:]))
		d.off += 4
		return v, nil
	case ai == 27:
		if d.off+8 > len(d.b) {
			return 0, errCBOR
		}
		v := binary.BigEndian.Uint64(d.b[d.off:])
		d.off += 8
		return v, nil
	default:
		return 0, errCBOR
	}
}
func cborMap(v any) (map[any]any, bool) { m, ok := v.(map[any]any); return m, ok }
func cborInt(m map[any]any, key int64) (int64, bool) {
	v, ok := m[key]
	if !ok {
		v, ok = m[uint64(key)]
	}
	switch x := v.(type) {
	case int64:
		return x, ok
	case uint64:
		if x <= math.MaxInt64 {
			return int64(x), ok
		}
	}
	return 0, false
}
func cborBytes(m map[any]any, key int64) ([]byte, bool) {
	v, ok := m[key]
	if !ok {
		v, ok = m[uint64(key)]
	}
	b, ok2 := v.([]byte)
	return b, ok && ok2
}
